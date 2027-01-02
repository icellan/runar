import RunarVerification.Stack.CompSim.StatefulEndToEnd
import RunarVerification.Stack.CompSim.PushTxProof
import RunarVerification.Stack.CompSim.Dispatch

/-!
# Compositional Simulation — Multi-Method Stateful Dispatch & Low-S `OP_PUSH_TX` (`CompSim.StatefulDispatch`)

Wave 3b capstone for:
1. **Unparameterized Single-Method Stateful Soundness (`compileSafe_compSim_stateful_acceptAgrees_lowS`):**
   Composes `StatefulEndToEnd.compileSafe_compSim_stateful_acceptAgrees` with
   `PushTxProof.pushTxBindingSound_lowS` to eliminate the opaque `PushTxBindingSound`
   hypothesis completely (leaving only `PushTxOracleConsistent`).
2. **Multi-Method Stateful Dispatch Soundness (`compileSafe_compSim_statefulDispatch_acceptAgrees_lowS`
   and `compileSafe_compSim_statefulDispatch_invalid_selector_rejects`):**
   Lifts per-method stateful verification (`checkStatefulMethodLowS`) and stateless
   method verification (`checkDispatchPublicMethod`) across arbitrary `n`-method
   dispatch contracts (`2 ≤ n ≤ 17`):
   - Every valid selector `0 ≤ sel < pubMethods.length` selecting a stateful arm
     routes directly to that arm's canonicalized body and agrees with
     `ANF.Eval.evalBindingsPS` under `acceptAgrees` on every symbolic `StatefulEntryInv`
     state (parameterized ONLY on `PushTxOracleConsistent` for the selected arm's flag).
   - Every out-of-range selector (`sel < 0 ∨ sel ≥ pubMethods.length`) unconditionally
     rejects with `scriptAccepts = false` (zero oracle hypotheses!).

Zero `sorry`, zero `native_decide`, zero new axioms.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script
open RunarVerification.Script.Parse

/-! ## 1. Decidable Low-S Flag Gate & Single-Method Corollary -/

/-- Wave 106 (F4): Decidable check restricting `OP_PUSH_TX` sighash flags to the exact 6 legal
BSV BIP-143 sighash modes `{0x41, 0x42, 0x43, 0xc1, 0xc2, 0xc3}` (matching
`packages/runar-compiler/src/ir/anf-required-fields.ts`; rejects undefined base type `0x40`!). -/
def validPushTxFlagByteB (b : UInt8) : Bool :=
  b == 0x41 || b == 0x42 || b == 0x43 || b == 0xc1 || b == 0xc2 || b == 0xc3

private theorem bindingVariant_eq_lowS_of_beq {bv : BindingVariant}
    (h : (bv == .lowS) = true) : bv = .lowS := by
  cases bv with
  | lowS => rfl
  | all => cases h

theorem validPushTxFlagByte_of_B {b : UInt8} (h : validPushTxFlagByteB b = true) :
    validPushTxFlagByte b := by
  unfold validPushTxFlagByteB at h
  simp only [Bool.or_eq_true, beq_iff_eq] at h
  rcases h with ((((rfl | rfl) | rfl) | rfl) | rfl) | rfl <;> (unfold validPushTxFlagByte; decide)

/-- Decidable check that a public method `m` is a valid low-S `OP_PUSH_TX` stateful
method passing `checkStatefulMethodFullFuel` (arbitrary-depth chained private helpers). -/
def checkStatefulMethodLowSFuel (p : ANFProgram) (m : ANFMethod) : Bool :=
  match splitStatefulBody m.body with
  | none => false
  | some sp =>
      (sp.bv == .lowS) &&
      validPushTxFlagByteB (pushTxFlagByte sp.flag) &&
      checkStatefulMethodFullFuel p m

/-- Wave 95 (F7): Binding-variant-parametric check that a public method `m` is a valid
`OP_PUSH_TX` stateful method (`bv = .lowS` or `bv = .all`) passing `checkStatefulMethodFull`. -/
def checkStatefulMethodFor (bv : BindingVariant) (p : ANFProgram) (m : ANFMethod) : Bool :=
  match splitStatefulBody m.body with
  | none => false
  | some sp =>
      (sp.bv == bv) &&
      validPushTxFlagByteB (pushTxFlagByte sp.flag) &&
      checkStatefulMethodFull p m

/-- Decidable check that a public method `m` is a valid low-S `OP_PUSH_TX` stateful
method passing `checkStatefulMethodFull` with a valid 1-byte sighash flag push. -/
def checkStatefulMethodLowS (p : ANFProgram) (m : ANFMethod) : Bool :=
  match splitStatefulBody m.body with
  | none => false
  | some sp =>
      (sp.bv == .lowS) &&
      validPushTxFlagByteB (pushTxFlagByte sp.flag) &&
      checkStatefulMethodFull p m

private theorem checkStatefulMethodLowS_to_fuel {p : ANFProgram} {m : ANFMethod}
    (h : checkStatefulMethodLowS p m = true) : checkStatefulMethodLowSFuel p m = true := by
  unfold checkStatefulMethodLowS at h
  unfold checkStatefulMethodLowSFuel
  cases hSp : splitStatefulBody m.body with
  | none => simp [hSp] at h
  | some sp =>
      simp only [hSp, Bool.and_eq_true] at h ⊢
      unfold checkStatefulMethodFull at h
      simp only [Bool.and_eq_true] at h
      exact ⟨h.1, h.2.2⟩

/-- Decidable gate for single-method stateful contracts using the 422-byte low-S
`OP_PUSH_TX` binding blob. -/
def compSimStatefulLowSVerifiedB (p : ANFProgram) : Bool :=
  if !(WF.programIsWF p) then false else
  match p.methods.filter (·.isPublic) with
  | [m] => checkStatefulMethodLowS p m
  | _ => false

/-- Decidable gate for single-method stateful contracts with arbitrary-depth chained
private helpers using the 422-byte low-S `OP_PUSH_TX` binding blob. -/
def compSimStatefulLowSFuelVerifiedB (p : ANFProgram) : Bool :=
  if !(WF.programIsWF p) then false else
  match p.methods.filter (·.isPublic) with
  | [m] => checkStatefulMethodLowSFuel p m
  | _ => false

/-- **Wave 8 Single-Method Stateful Nested-Call Headline Theorem (`compileSafe_compSim_stateful_nestedCall_acceptAgrees_lowS`).** -/
theorem compileSafe_compSim_stateful_nestedCall_acceptAgrees_lowS
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimStatefulLowSFuelVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m)
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (ANF.Eval.evalBindingsPSFuel p.properties (methodUsesCodePart p.methods p.properties m)
        codePart Lower.defaultInlineBudget p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  unfold compSimStatefulLowSFuelVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hVer
      unfold checkStatefulMethodLowSFuel at hVer
      simp only [hSplit, Bool.and_eq_true] at hVer
      obtain ⟨⟨hBvB, hFlagB⟩, hFull⟩ := hVer
      have hBv : sp.bv = .lowS := bindingVariant_eq_lowS_of_beq hBvB
      have hVerBase : compSimStatefulFuelVerifiedB p = true := by
        unfold compSimStatefulFuelVerifiedB
        simp [hWF, hPub, hFull]
      have hPushTx : PushTxBindingSoundFor initialStack.preimage
          (Lower.checkPreimageBindingBytesFor sp.flag sp.bv)
          (pushTxLowSOps (pushTxFlagByte sp.flag)) := by
        rw [hBv]
        exact pushTxBindingSoundFor_lowS initialStack.preimage sp.flag (validPushTxFlagByte_of_B hFlagB) hOracle
      exact compileSafe_compSim_stateful_nestedCall_acceptAgrees p m Γ0 codePart bytes sp
        (pushTxLowSOps (pushTxFlagByte sp.flag)) initialAnf initialStack
        hVerBase hPub hSplit hΓ0 hComp hPushTx hEntry

/-- **Wave 3b Single-Method Headline Theorem (`compileSafe_compSim_stateful_acceptAgrees_lowS`).**

Discharges `PushTxBindingSound` directly via `pushTxBindingSound_lowS` for any
single-method stateful contract accepted by `compSimStatefulLowSVerifiedB`:
parameterized ONLY on `PushTxOracleConsistent` (zero opaque blob assumptions!). -/
theorem compileSafe_compSim_stateful_acceptAgrees_lowS
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimStatefulLowSVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m)
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m)
        codePart p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  unfold compSimStatefulLowSVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hVer
      unfold checkStatefulMethodLowS at hVer
      simp only [hSplit, Bool.and_eq_true] at hVer
      obtain ⟨⟨hBvB, hFlagB⟩, hFull⟩ := hVer
      have hBv : sp.bv = .lowS := bindingVariant_eq_lowS_of_beq hBvB
      have hVerBase : compSimStatefulVerifiedB p = true := by
        unfold compSimStatefulVerifiedB
        simp [hWF, hPub, hFull]
      have hPushTx : PushTxBindingSoundFor initialStack.preimage
          (Lower.checkPreimageBindingBytesFor sp.flag sp.bv)
          (pushTxLowSOps (pushTxFlagByte sp.flag)) := by
        rw [hBv]
        exact pushTxBindingSoundFor_lowS initialStack.preimage sp.flag (validPushTxFlagByte_of_B hFlagB) hOracle
      exact compileSafe_compSim_stateful_acceptAgrees p m Γ0 codePart bytes sp
        (pushTxLowSOps (pushTxFlagByte sp.flag)) initialAnf initialStack
        hVerBase hPub hSplit hΓ0 hComp hPushTx hEntry

/-! ## 2. Per-Arm Expansion for Multi-Method Dispatch (No Oracle Required) -/

private theorem emitOps_append_sd : ∀ (xs ys : List StackOp),
    Emit.emitOps (xs ++ ys) = Emit.emitOps xs ++ Emit.emitOps ys
  | [], ys => by simp [Emit.emitOps, ByteArray.empty_append]
  | x :: xs, ys => by
      simp only [List.cons_append, Emit.emitOps, emitOps_append_sd xs ys, ByteArray.append_assoc]

private theorem compEmittableOpsExt_append_sd : ∀ (xs ys : List StackOp),
    compEmittableOpsExt (xs ++ ys) = (compEmittableOpsExt xs && compEmittableOpsExt ys)
  | [], ys => by simp [compEmittableOpsExt]
  | x :: xs, ys => by
      simp only [List.cons_append, compEmittableOpsExt, compEmittableOpsExt_append_sd xs ys,
        Bool.and_assoc]

/-- Purely syntactic expansion of a single public method's peepholed ops:
- if `m` is a low-S stateful method (`checkStatefulMethodLowS p m = true`), replace its
  single top-level `.rawBytes blob` with `pushTxLowSOps (pushTxFlagByte sp.flag)` and
  fold `pre`/`post`;
- otherwise (stateless public arm), apply `foldPushRollPick`. -/
def expandDispatchArmOps (p : ANFProgram) (m : ANFMethod) : List StackOp :=
  let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  match splitStatefulBody m.body with
  | some sp =>
      match splitAtRawBytes finalOps with
      | some (peepPre, _, peepPost) =>
          match structureFlatIfs peepPre, structureFlatIfs peepPost with
          | some peepPreS, some peepPostS =>
              foldPushRollPick peepPreS ++
              pushTxLowSOps (pushTxFlagByte sp.flag) ++
              foldPushRollPick peepPostS
          | _, _ => foldPushRollPick finalOps
      | none => foldPushRollPick finalOps
  | none => foldPushRollPick finalOps

private theorem checkStatefulMethodLowSFuel_expand_emit (p : ANFProgram) (m : ANFMethod)
    (hLowS : checkStatefulMethodLowSFuel p m = true) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    Emit.emitOps (expandDispatchArmOps p m) = Emit.emitOps finalOps ∧
    compEmittableOpsExt (expandDispatchArmOps p m) = true ∧
    Parse.parseScript (Emit.emitOpsFast finalOps) = .ok (canonOpsExt (expandDispatchArmOps p m)) := by
  dsimp only
  unfold checkStatefulMethodLowSFuel at hLowS
  cases hSplit : splitStatefulBody m.body with
  | none => simp [hSplit] at hLowS
  | some sp =>
      simp only [hSplit, Bool.and_eq_true] at hLowS
      obtain ⟨⟨hBvB, hFlagB⟩, hFull⟩ := hLowS
      have hBv : sp.bv = .lowS := bindingVariant_eq_lowS_of_beq hBvB
      have hFlag := validPushTxFlagByte_of_B hFlagB
      unfold checkStatefulMethodFullFuel checkStatefulMethodFullOps at hFull
      cases hChkM : checkStatefulMethod p m with
      | none => simp [hChkM] at hFull
      | some quint =>
          rcases quint with ⟨sp', rawPreS, sAuthS0, rawTailS0, initTypes⟩
          have hSpEq : sp' = sp := checkStatefulMethod_split_eq hChkM hSplit
          subst sp'
          simp only [hChkM] at hFull
          let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
          cases hSplitRaw : splitAtRawBytes finalOps with
          | none => simp [finalOps, hSplitRaw] at hFull
          | some tri =>
              rcases tri with ⟨peepPre, blob', peepPost⟩
              simp only [finalOps, hSplitRaw] at hFull
              let blob := Lower.checkPreimageBindingBytesFor sp.flag sp.bv
              cases hBlobEqB : (blob'.data == blob.data) with
              | false =>
                  have hB' := hBlobEqB; dsimp only [blob] at hB'
                  simp [hB'] at hFull
              | true =>
                  have hBlobEq : blob' = blob := by
                    cases blob' with | mk d' =>
                    cases hB : blob with | mk d =>
                    simp only [hB, beq_iff_eq] at hBlobEqB
                    subst hBlobEqB; rfl
                  subst hBlobEq
                  dsimp only [blob] at hFull
                  simp only [beq_self_eq_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hFull
                  cases hSPeepPre : structureFlatIfs peepPre with
                  | none => simp [hSPeepPre] at hFull
                  | some peepPreS =>
                      cases hSPeepPost : structureFlatIfs peepPost with
                      | none => simp [hSPeepPre, hSPeepPost] at hFull
                      | some peepPostS =>
                          cases hMid : checkStackTypesIf rawPreS (initTypes, []) with
                          | none => simp [hSPeepPre, hSPeepPost, hMid] at hFull
                          | some midSt =>
                              rcases midSt with ⟨midStk, midAlt⟩
                              cases midStk with
                              | nil => simp [hSPeepPre, hSPeepPost, hMid] at hFull
                              | cons topTy midTail =>
                                  cases topTy with
                                  | tInt | tBool => simp [hSPeepPre, hSPeepPost, hMid] at hFull
                                  | tBytes =>
                                      cases midAlt with
                                      | cons _ _ => simp [hSPeepPre, hSPeepPost, hMid] at hFull
                                      | nil =>
                                          simp only [hSPeepPre, hSPeepPost, hMid, Bool.and_eq_true] at hFull
                                          obtain ⟨⟨⟨⟨⟨⟨_, _⟩, _⟩, hEmitPre⟩, hEmitPost⟩, _⟩, _⟩ := hFull
                                          have hExpEq : expandDispatchArmOps p m =
                                              foldPushRollPick peepPreS ++
                                              pushTxLowSOps (pushTxFlagByte sp.flag) ++
                                              foldPushRollPick peepPostS := by
                                            unfold expandDispatchArmOps
                                            simp [finalOps, hSplit, hSplitRaw, hSPeepPre, hSPeepPost]
                                          rw [hExpEq]
                                          have hEmitBlob : Emit.emitOps (pushTxLowSOps (pushTxFlagByte sp.flag)) =
                                              Lower.checkPreimageBindingBytesFor sp.flag sp.bv := by
                                            rw [hBv]
                                            exact emitOps_pushTxLowSOps_for sp.flag hFlag
                                          have hEmitEq : Emit.emitOps (foldPushRollPick peepPreS ++
                                              pushTxLowSOps (pushTxFlagByte sp.flag) ++
                                              foldPushRollPick peepPostS) = Emit.emitOps finalOps := by
                                            rw [splitAtRawBytes_eq hSplitRaw]
                                            simp only [emitOps_append_sd]
                                            have hRaw : Emit.emitOps [.rawBytes (Lower.checkPreimageBindingBytesFor sp.flag sp.bv)] =
                                                Lower.checkPreimageBindingBytesFor sp.flag sp.bv := by
                                              simp [Emit.emitOps, Emit.emitStackOp, ByteArray.append_empty]
                                            rw [hRaw, ← emitOps_structureFlatIfs hSPeepPre,
                                              ← emitOps_structureFlatIfs hSPeepPost,
                                              emitOps_foldPushRollPick peepPreS,
                                              emitOps_foldPushRollPick peepPostS, hEmitBlob]
                                          have hAllEmit : compEmittableOpsExt (foldPushRollPick peepPreS ++
                                              pushTxLowSOps (pushTxFlagByte sp.flag) ++
                                              foldPushRollPick peepPostS) = true := by
                                            simp only [compEmittableOpsExt_append_sd,
                                              hEmitPre, compEmittableOpsExt_pushTxLowSOps _ hFlag, hEmitPost]
                                            rfl
                                          refine ⟨hEmitEq, hAllEmit, ?_⟩
                                          have hFastEq : Emit.emitOpsFast finalOps =
                                              Emit.emitOpsFast (foldPushRollPick peepPreS ++
                                                pushTxLowSOps (pushTxFlagByte sp.flag) ++
                                                foldPushRollPick peepPostS) := by
                                            rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast,
                                              ← Emit.EmitFastProof.emitOps_eq_emitOpsFast, hEmitEq]
                                          rw [hFastEq]
                                          exact parseScript_emitOpsFast_of_compEmittableExt _ hAllEmit

theorem checkStatefulMethodLowS_expand_emit (p : ANFProgram) (m : ANFMethod)
    (hLowS : checkStatefulMethodLowS p m = true) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    Emit.emitOps (expandDispatchArmOps p m) = Emit.emitOps finalOps ∧
    compEmittableOpsExt (expandDispatchArmOps p m) = true ∧
    Parse.parseScript (Emit.emitOpsFast finalOps) = .ok (canonOpsExt (expandDispatchArmOps p m)) :=
  checkStatefulMethodLowSFuel_expand_emit p m (checkStatefulMethodLowS_to_fuel hLowS)

private theorem checkDispatchPublicMethodFuel_expand_emit (p : ANFProgram) (m : ANFMethod)
    (hStateless : checkDispatchPublicMethodFuel p.methods p.properties m = true)
    (hNoSplit : splitStatefulBody m.body = none) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    Emit.emitOps (expandDispatchArmOps p m) = Emit.emitOps finalOps ∧
    compEmittableOpsExt (expandDispatchArmOps p m) = true := by
  dsimp only
  have hExpEq : expandDispatchArmOps p m =
      foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops) := by
    unfold expandDispatchArmOps; simp [hNoSplit]
  rw [hExpEq]
  refine ⟨emitOps_foldPushRollPick _, ?_⟩
  unfold checkDispatchPublicMethodFuel at hStateless
  cases hc : (m.name == "constructor") with
  | true => simp [hc] at hStateless
  | false =>
      simp only [hc, Bool.false_eq_true, ↓reduceIte] at hStateless
      cases hd : dispatchDistinctNames (m.params.map (·.name)) with
      | false => simp [hd] at hStateless
      | true =>
          simp only [hd, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hStateless
          cases he : checkExtMethodFuel p.methods p.properties m with
          | false => simp [he] at hStateless
          | true =>
              simp only [he, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hStateless
              cases hg : initialParamTypes? m.params with
              | none => simp [hg] at hStateless
              | some _ =>
                  simp only [hg, Bool.and_eq_true] at hStateless
                  exact hStateless.1.2

private theorem checkDispatchPublicMethod_expand_emit (p : ANFProgram) (m : ANFMethod)
    (hStateless : checkDispatchPublicMethod p.methods p.properties m = true)
    (hNoSplit : splitStatefulBody m.body = none) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    Emit.emitOps (expandDispatchArmOps p m) = Emit.emitOps finalOps ∧
    compEmittableOpsExt (expandDispatchArmOps p m) = true := by
  dsimp only
  have hExpEq : expandDispatchArmOps p m =
      foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops) := by
    unfold expandDispatchArmOps; simp [hNoSplit]
  rw [hExpEq]
  refine ⟨emitOps_foldPushRollPick _, ?_⟩
  unfold checkDispatchPublicMethod at hStateless
  cases hc : (m.name == "constructor") with
  | true => simp [hc] at hStateless
  | false =>
      simp only [hc, Bool.false_eq_true, ↓reduceIte] at hStateless
      cases hd : dispatchDistinctNames (m.params.map (·.name)) with
      | false => simp [hd] at hStateless
      | true =>
          simp only [hd, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hStateless
          cases he : checkExtMethod p.methods p.properties m with
          | false => simp [he] at hStateless
          | true =>
              simp only [he, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hStateless
              cases hg : initialParamTypes? m.params with
              | none => simp [hg] at hStateless
              | some _ =>
                  simp only [hg, Bool.and_eq_true] at hStateless
                  exact hStateless.1.2

/-- Replacing every method's ops with a byte-equivalent op list preserves
`Emit.emitOps (dispatchOps i ms)`. -/
private theorem emitOps_dispatchOps_congr :
    ∀ (ms1 ms2 : List StackMethod) (i : Nat),
      ms1.length = ms2.length →
      (∀ (k : Nat) (h1 : k < ms1.length) (h2 : k < ms2.length),
        Emit.emitOps ms1[k].ops = Emit.emitOps ms2[k].ops) →
      Emit.emitOps (dispatchOps i ms1) = Emit.emitOps (dispatchOps i ms2)
  | [], [], _, _, _ => rfl
  | [m1], [m2], i, _, hEq => by
      simp only [dispatchOps, emitOps_append_sd]
      have h0 := hEq 0 (by simp) (by simp)
      simp only [List.getElem_cons_zero] at h0
      rw [h0]
  | m1 :: m1' :: r1, m2 :: m2' :: r2, i, hLen, hEq => by
      have ih := emitOps_dispatchOps_congr (m1' :: r1) (m2' :: r2) (i + 1)
        (by simp only [List.length_cons] at hLen ⊢; omega)
        (fun k h1 h2 => hEq (k + 1) (by simp at h1 ⊢; omega) (by simp at h2 ⊢; omega))
      have h0 := hEq 0 (by simp) (by simp)
      simp only [List.getElem_cons_zero] at h0
      have hNe1 : ∃ op ops', dispatchOps (i + 1) (m1' :: r1) = op :: ops' := by
        cases r1 with
        | nil => exact ⟨.push (.bigint (Int.ofNat (i + 1))), .opcode "OP_NUMEQUALVERIFY" :: m1'.ops, rfl⟩
        | cons m1'' rs1 =>
            exact ⟨.dup, [.push (.bigint (Int.ofNat (i + 1))), .opcode "OP_NUMEQUAL",
              .ifOp (.drop :: m1'.ops) (some (dispatchOps (i + 2) (m1'' :: rs1)))], rfl⟩
      have hNe2 : ∃ op ops', dispatchOps (i + 1) (m2' :: r2) = op :: ops' := by
        cases r2 with
        | nil => exact ⟨.push (.bigint (Int.ofNat (i + 1))), .opcode "OP_NUMEQUALVERIFY" :: m2'.ops, rfl⟩
        | cons m2'' rs2 =>
            exact ⟨.dup, [.push (.bigint (Int.ofNat (i + 1))), .opcode "OP_NUMEQUAL",
              .ifOp (.drop :: m2'.ops) (some (dispatchOps (i + 2) (m2'' :: rs2)))], rfl⟩
      obtain ⟨op1, ops1, h1⟩ := hNe1
      obtain ⟨op2, ops2, h2⟩ := hNe2
      simp only [dispatchOps, Emit.emitOps, ByteArray.append_empty]
      have hIf1 :
          Emit.emitStackOp (.ifOp (.drop :: m1.ops) (some (dispatchOps (i + 1) (m1' :: r1)))) =
          ByteArray.mk #[0x63] ++ (Emit.emitStackOp .drop ++ Emit.emitOps m1.ops) ++
            (ByteArray.mk #[0x67] ++ Emit.emitOps (dispatchOps (i + 1) (m1' :: r1))) ++
            ByteArray.mk #[0x68] := by
        rw [h1]; simp only [Emit.emitStackOp, Emit.emitOps]
      have hIf2 :
          Emit.emitStackOp (.ifOp (.drop :: m2.ops) (some (dispatchOps (i + 1) (m2' :: r2)))) =
          ByteArray.mk #[0x63] ++ (Emit.emitStackOp .drop ++ Emit.emitOps m2.ops) ++
            (ByteArray.mk #[0x67] ++ Emit.emitOps (dispatchOps (i + 1) (m2' :: r2))) ++
            ByteArray.mk #[0x68] := by
        rw [h2]; simp only [Emit.emitStackOp, Emit.emitOps]
      rw [hIf1, hIf2, h0, ih]
  | [], _ :: _, _, hLen, _ => by simp at hLen
  | _ :: _, [], _, hLen, _ => by simp at hLen
  | [_], _ :: _ :: _, _, hLen, _ => by simp at hLen
  | _ :: _ :: _, [_], _, hLen, _ => by simp at hLen

/-! ## 3. Multi-Method Stateful Dispatch Verification Gate (`compSimStatefulDispatchVerifiedB`) -/

/-- Decidable check for a single public arm inside a multi-method stateful contract:
either a verified low-S stateful method (`checkStatefulMethodLowS`), or (when it has
no `check_preimage` split) a verified stateless method (`checkDispatchPublicMethod`). -/
def checkStatefulDispatchArm (p : ANFProgram) (m : ANFMethod) : Bool :=
  match splitStatefulBody m.body with
  | some _ => checkStatefulMethodLowS p m
  | none => checkDispatchPublicMethod p.methods p.properties m

/-- **Decidable Wave 3b static verification gate for multi-method stateful contracts.**

Returns `true` when `p` is a well-formed contract with `2 ≤ pubMethods.length ≤ 17`,
at least one stateful public arm (`checkStatefulMethodLowS`), and EVERY public method
passing `checkStatefulDispatchArm`. -/
def compSimStatefulDispatchVerifiedB (p : ANFProgram) : Bool :=
  if !(WF.programIsWF p) then false else
  let pubMethods := p.methods.filter (·.isPublic)
  if pubMethods.length < 2 || pubMethods.length > 17 then false
  else
    pubMethods.any (checkStatefulMethodLowS p) &&
    pubMethods.all (checkStatefulDispatchArm p)

theorem parseScript_compileSafe_statefulDispatch
    (p : ANFProgram) (bytes : ByteArray)
    (hVer : compSimStatefulDispatchVerifiedB p = true)
    (hComp : Pipeline.compileSafe p = .ok bytes) :
    let pubAnf := p.methods.filter (·.isPublic)
    let expandedMs := pubAnf.map (fun m =>
      { Lower.lowerMethod p.methods p.properties m with ops := expandDispatchArmOps p m })
    2 ≤ pubAnf.length ∧ pubAnf.length ≤ 17 ∧
    parseScript bytes =
      .ok (dispatchOps 0 (expandedMs.map (fun m => { m with ops := canonOpsExt m.ops }))) := by
  dsimp only
  let pubAnf := p.methods.filter (·.isPublic)
  let expandedMs := pubAnf.map (fun m =>
    { Lower.lowerMethod p.methods p.properties m with ops := expandDispatchArmOps p m })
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
          obtain ⟨_, hAllArm⟩ := hVer
          have hBounds : 2 ≤ pubAnf.length ∧ pubAnf.length ≤ 17 := by
            simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not] at hRng
            omega
          have hNoCtor : ∀ x ∈ pubAnf, x.name ≠ "constructor" := by
            intro x hx
            have hArm := hAllArm x hx
            unfold checkStatefulDispatchArm at hArm
            cases hSp : splitStatefulBody x.body with
            | some sp =>
                simp only [hSp] at hArm
                unfold checkStatefulMethodLowS at hArm
                simp only [hSp, Bool.and_eq_true] at hArm
                exact checkStatefulMethodFull_name_ne_constructor hArm.2
            | none =>
                simp only [hSp] at hArm
                intro heq; unfold checkDispatchPublicMethod at hArm; simp [heq] at hArm
          have hBytesEq : bytes = Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) := by
            unfold Pipeline.compileSafe at hComp
            cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
            | error e => simp [hVal, Bind.bind, Except.bind] at hComp
            | ok _ => simp [hVal, Bind.bind, Except.bind] at hComp; exact hComp.symm
          let pubStack := pubAnf.map (fun x =>
            let sm := Lower.lowerMethod p.methods p.properties x
            { sm with ops := Pipeline.peepholeMethodOps sm.ops })
          have hPubStackEq : Emit.publicMethodsOf (Pipeline.peepholeProgram (Lower.lower p)) = pubStack :=
            peepholeProgram_publicMethodsOf_eq p hNoCtor
          have hPerArm : ∀ x ∈ pubAnf,
              Emit.emitOps (expandDispatchArmOps p x) =
                Emit.emitOps (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties x).ops) ∧
              compEmittableOpsExt (expandDispatchArmOps p x) = true := by
            intro x hx
            have hArm := hAllArm x hx
            unfold checkStatefulDispatchArm at hArm
            cases hSp : splitStatefulBody x.body with
            | some sp =>
                simp only [hSp] at hArm
                have hE := checkStatefulMethodLowS_expand_emit p x hArm
                exact ⟨hE.1, hE.2.1⟩
            | none =>
                simp only [hSp] at hArm
                exact checkDispatchPublicMethod_expand_emit p x hArm hSp
          have hEmitEq : bytes = Emit.emitOpsFast (dispatchOps 0 expandedMs) := by
            rw [hBytesEq, ← Emit.emit_eq_emitFast]
            unfold Emit.emit
            rw [hPubStackEq]
            have hNePub : pubStack ≠ [] := by
              intro hNil
              have hL := congrArg List.length hNil
              simp only [pubStack, List.length_map, List.length_nil] at hL
              omega
            cases hPS : pubStack with
            | nil => exact absurd hPS hNePub
            | cons m0 r0 =>
                cases r0 with
                | nil =>
                    have hLen1 := congrArg List.length hPS
                    simp only [pubStack, List.length_map, List.length_cons, List.length_nil] at hLen1
                    omega
                | cons m1 rest =>
                    dsimp only
                    rw [← hPS, ← emitOps_dispatchOps_eq_emitDispatch pubStack hNePub]
                    have hCongr : Emit.emitOps (dispatchOps 0 expandedMs) = Emit.emitOps (dispatchOps 0 pubStack) := by
                      apply emitOps_dispatchOps_congr expandedMs pubStack 0 (by simp [expandedMs, pubStack])
                      intro k hk1 hk2
                      have hk : k < pubAnf.length := by simp [expandedMs] at hk1; exact hk1
                      have hMem : pubAnf[k] ∈ pubAnf := List.getElem_mem hk
                      simpa [expandedMs, pubStack] using (hPerArm pubAnf[k] hMem).1
                    rw [← hCongr]
                    exact Emit.EmitFastProof.emitOps_eq_emitOpsFast _
          have hAllEmit : ∀ sm ∈ expandedMs, compEmittableOpsExt sm.ops = true := by
            intro sm hsm
            obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hsm
            exact (hPerArm x hx).2
          have hCompDisp := compEmittableOpsExt_dispatchOps expandedMs 0
            (by simp [expandedMs]; omega) hAllEmit
          refine ⟨hBounds.1, hBounds.2, ?_⟩
          rw [hEmitEq, parseScript_emitOpsFast_of_compEmittableExt _ hCompDisp]
          rw [canonOpsExt_dispatchOps expandedMs 0 (by simp [expandedMs]; omega)]

/-! ## 4. Headline Wave 3b Multi-Method Stateful Dispatch Theorems -/

/-- **Wave 3b Headline Theorem: Universal End-to-End Multi-Method Stateful Dispatch
Soundness (`compileSafe_compSim_statefulDispatch_acceptAgrees_lowS`).**

For ANY multi-method stateful contract `p` accepted by `compSimStatefulDispatchVerifiedB`,
compiled via `Pipeline.compileSafe p = .ok bytes`, and ANY valid selector
`sel < pubMethods.length` selecting a stateful public method `m = pubMethods[sel]`
(with `splitStatefulBody m.body = some sp`), given ONLY `PushTxOracleConsistent` for
`m`'s sighash flag byte:
on EVERY symbolic well-typed entry state `(initialAnf, initialStack)` satisfying
`StatefulEntryInv`, executing the compiled Bitcoin Script bytes with selector `sel`
on top of `initialStack` agrees with `ANF.Eval.evalBindingsPS` under `acceptAgrees`.

Zero `sorry`, zero `native_decide`, zero new axioms. -/
theorem compileSafe_compSim_statefulDispatch_acceptAgrees_lowS
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimStatefulDispatchVerifiedB p = true)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p ((p.methods.filter (·.isPublic))[sel]'hSel)
      (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (ANF.Eval.evalBindingsPS p.properties
        (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
        codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  let pubAnf := p.methods.filter (·.isPublic)
  let m := pubAnf[sel]'hSel
  obtain ⟨_, _, hParse⟩ := parseScript_compileSafe_statefulDispatch p bytes hVer hComp
  -- Extract `checkStatefulMethodLowS p m = true` from `hVer`.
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
  -- Route selector `sel` through `dispatchOps`.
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
  rw [hRoute]
  -- Extract `sp.bv = .lowS`, `validPushTxFlagByte`, and `checkStatefulMethodFull p m = true`.
  have hLowS' := hLowS
  unfold checkStatefulMethodLowS at hLowS'
  have hSplitM : splitStatefulBody m.body = some sp := hSplit
  rw [hSplitM] at hLowS'
  simp only [Bool.and_eq_true] at hLowS'
  obtain ⟨⟨hBvB, hFlagB⟩, hFull⟩ := hLowS'
  have hBv : sp.bv = .lowS := bindingVariant_eq_lowS_of_beq hBvB
  have hPushTx : PushTxBindingSoundFor initialStack.preimage
      (Lower.checkPreimageBindingBytesFor sp.flag sp.bv)
      (pushTxLowSOps (pushTxFlagByte sp.flag)) := by
    rw [hBv]
    exact pushTxBindingSoundFor_lowS initialStack.preimage sp.flag (validPushTxFlagByte_of_B hFlagB) hOracle
  exact statefulMethod_core_acceptAgrees p m Γ0 codePart sp
    (pushTxLowSOps (pushTxFlagByte sp.flag)) initialAnf initialStack
    hFull hSplit hΓ0 hPushTx hEntry

private theorem stackMatchesTypes_of_entry_sd
    (params : List ANFParam) (Γ0 : List (String × ValType))
    (anf : ANF.Eval.State) (stk : StackState)
    (hΓ0 : initialParamTypes? params = some Γ0)
    (hDist : dispatchDistinctNames (params.map (·.name)) = true)
    (hInv : StackInv (params.map (fun q => some q.name)).reverse anf stk)
    (hT : TypedEnv Γ0 anf) :
    StackMatchesTypes stk.stack (Γ0.map Prod.snd).reverse := by
  have hLenΓ : Γ0.length = params.length := by
    clear hDist hInv hT
    induction params generalizing Γ0 with
    | nil => simp [initialParamTypes?] at hΓ0; subst hΓ0; rfl
    | cons p ps ih =>
        unfold initialParamTypes? at hΓ0
        simp only [List.mapM_cons, Bind.bind, Option.bind] at hΓ0
        cases h1 : anfTypeToValType p.type with
        | none => rw [h1] at hΓ0; cases hΓ0
        | some t =>
            simp only [h1, Option.map_some] at hΓ0
            cases hr : ps.mapM (fun q => (anfTypeToValType q.type).map (q.name, ·)) with
            | none => rw [hr] at hΓ0; cases hΓ0
            | some gr =>
                rw [hr] at hΓ0; simp only [Pure.pure, Option.some.injEq] at hΓ0
                subst hΓ0; simp [ih gr hr]
  have hLookup : ∀ (ps : List ANFParam) (Γ : List (String × ValType)),
      initialParamTypes? ps = some Γ →
      dispatchDistinctNames (ps.map (·.name)) = true →
      ∀ (i : Nat) (q : ANFParam) (t : ValType),
        ps[i]? = some q → (Γ.map Prod.snd)[i]? = some t → lookupType Γ q.name = some t := by
    intro ps
    induction ps with
    | nil => intro _ _ _ _ _ _ hq _; cases hq
    | cons p ps ih =>
        intro Γ h hD i q t hq ht
        unfold initialParamTypes? at h
        simp only [List.mapM_cons, Bind.bind, Option.bind] at h
        cases h1 : anfTypeToValType p.type with
        | none => rw [h1] at h; cases h
        | some t0 =>
            simp only [h1, Option.map_some] at h
            cases hr : ps.mapM (fun q => (anfTypeToValType q.type).map (q.name, ·)) with
            | none => rw [hr] at h; cases h
            | some gr =>
                rw [hr] at h; simp only [Pure.pure, Option.some.injEq] at h; subst h
                simp only [List.map_cons, dispatchDistinctNames, Bool.and_eq_true, Bool.not_eq_true'] at hD
                cases i with
                | zero =>
                    simp only [List.map_cons, List.getElem?_cons_zero, Option.some.injEq] at hq ht
                    subst hq; subst ht; simp [lookupType]
                | succ j =>
                    simp only [List.map_cons, List.getElem?_cons_succ] at hq ht
                    have hMem : q.name ∈ ps.map (·.name) := List.mem_map.mpr ⟨q, List.mem_of_getElem? hq, rfl⟩
                    have hNe : p.name ≠ q.name := by
                      intro heq
                      have hC : (ps.map (·.name)).contains q.name = true := List.contains_iff_mem.mpr hMem
                      rw [heq, hC] at hD; cases hD.1
                    have hBeqF : (p.name == q.name) = false := beq_false_of_ne hNe
                    have hRec := ih gr hr hD.2 j q t hq ht
                    unfold lookupType at hRec ⊢; simp [hBeqF, hRec]
  have hAll : ∀ (vs : List Value) (ts : List ValType),
      vs.length = ts.length →
      (∀ (i : Nat) (t : ValType), ts[i]? = some t → ∃ v, vs[i]? = some v ∧ valMatchesType v t) →
      StackMatchesTypes vs ts := by
    intro vs; induction vs with
    | nil => intro ts hL _; cases ts with | nil => trivial | cons _ _ => simp at hL
    | cons v vs ih =>
        intro ts hL hA; cases ts with
        | nil => simp at hL
        | cons t ts =>
            obtain ⟨v0, hv0, hm0⟩ := hA 0 t rfl
            simp only [List.getElem?_cons_zero, Option.some.injEq] at hv0; subst hv0
            exact ⟨hm0, ih ts (Nat.succ.inj hL) (fun i ti hti => hA (i + 1) ti hti)⟩
  apply hAll stk.stack (Γ0.map Prod.snd).reverse (by rw [hInv.lenEq]; simp [hLenΓ])
  intro i t ht
  have hLtRev : i < (Γ0.map Prod.snd).reverse.length := (List.getElem?_eq_some_iff.mp ht).1
  have hIdxLt : params.length - 1 - i < params.length := by simp [hLenΓ] at hLtRev; omega
  have hRevT : (Γ0.map Prod.snd).reverse[i]? = (Γ0.map Prod.snd)[params.length - 1 - i]? := by
    rw [List.getElem?_reverse (by simpa [hLenΓ] using hLtRev)]; simp [hLenΓ]
  rw [hRevT] at ht
  let q := params[params.length - 1 - i]
  have hq : params[params.length - 1 - i]? = some q := List.getElem?_eq_getElem hIdxLt
  have hLook := hLookup params Γ0 hΓ0 hDist (params.length - 1 - i) q t hq ht
  obtain ⟨v, hRes, hMatchV⟩ := hT q.name t hLook
  have hSmSlot : (params.map (fun x => some x.name)).reverse[i]? = some (some q.name) := by
    rw [List.getElem?_reverse (by simp [hLenΓ] at hLtRev ⊢; omega)]
    simp only [List.length_map, List.getElem?_map, hq, Option.map_some]
  exact ⟨v, by rw [hInv.slotEq i q.name hSmSlot, hRes], hMatchV⟩

private theorem topTruthy_eq_of_canonStateRel_sd {tags altTags : List CanonTag} {sP sO : StackState}
    (h : CanonStateRel tags altTags sP sO) :
    Stack.Eval.topTruthy sP.stack = Stack.Eval.topTruthy sO.stack := by
  obtain ⟨hStk, _⟩ := h
  cases tags with
  | nil =>
      cases h1 : sP.stack <;> cases h2 : sO.stack <;> simp [CanonListRel, h1, h2] at hStk ⊢
  | cons t ts =>
      cases h1 : sP.stack with
      | nil => simp [CanonListRel, h1] at hStk
      | cons vP rP =>
          cases h2 : sO.stack with
          | nil => simp [CanonListRel, h1, h2] at hStk
          | cons vO rO =>
              simp only [CanonListRel, h1, h2] at hStk
              simp only [Stack.Eval.topTruthy_cons, asBool?_eq_of_canonValRel hStk.1]

private theorem scriptAccepts_canonOpsExt_eq_of_checkCanonMethod_sd
    (ops : List StackOp) (nParams : Nat)
    (hCanon : checkCanonMethod ops nParams = true)
    (s : StackState) (hLen : s.stack.length = nParams) (hAlt : s.altstack = []) :
    scriptAccepts (runOps (canonOpsExt ops) s) = scriptAccepts (runOps ops s) := by
  unfold checkCanonMethod at hCanon
  rw [Bool.or_eq_true] at hCanon
  rcases hCanon with hChk | hFixed
  · rw [Option.isSome_iff_exists] at hChk
    obtain ⟨⟨tags', altTags'⟩, hC⟩ := hChk
    have hRel0 : CanonStateRel (List.replicate nParams .exact) [] s s := by
      refine ⟨?_, ?_, rfl, rfl, rfl⟩
      · have hRep : ∀ (xs : List Value), CanonListRel (List.replicate xs.length .exact) xs xs := by
          intro xs; induction xs with | nil => trivial | cons x xr ih => exact ⟨rfl, ih⟩
        rw [← hLen]; exact hRep s.stack
      · simp [hAlt, CanonListRel]
    have hRes := runOps_canonOpsExt_of_checkCanonOps ops (List.replicate nParams .exact) []
      tags' altTags' s s hC hRel0
    cases h1 : runOps (canonOpsExt ops) s <;> cases h2 : runOps ops s <;>
      simp only [h1, h2, CanonResultRel, scriptAccepts] at hRes ⊢
    exact topTruthy_eq_of_canonStateRel_sd hRes
  · rw [canonOpsExt_eq_self_of_fixed ops hFixed]

/-- **Wave 3b Stateless-Arm Multi-Method Dispatch Theorem
(`compileSafe_compSim_statefulDispatch_statelessArm_acceptAgrees`).**

For ANY multi-method stateful dispatch contract `p` accepted by
`compSimStatefulDispatchVerifiedB` (mixed stateful + stateless public methods),
ANY valid selector `sel < pubMethods.length` selecting a stateless arm
(`splitStatefulBody m.body = none`), and EVERY symbolic well-typed entry state
`(initialAnf, initialStack)` matching `m.params` and `p.properties`:
executing the compiled Bitcoin Script bytes with selector `sel` on top of
`initialStack` agrees with `ANF.Eval.evalBindingsP` under `acceptAgrees`
(zero oracle hypotheses!). -/
theorem compileSafe_compSim_statefulDispatch_statelessArm_acceptAgrees
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimStatefulDispatchVerifiedB p = true)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hNoSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = none)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  let pubAnf := p.methods.filter (·.isPublic)
  let m := pubAnf[sel]'hSel
  obtain ⟨_, _, hParse⟩ := parseScript_compileSafe_statefulDispatch p bytes hVer hComp
  have hStateless : checkDispatchPublicMethod p.methods p.properties m = true := by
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
            have hNoSplitM : splitStatefulBody m.body = none := hNoSplit
            rw [hNoSplitM] at hArm
            exact hArm
  -- Route selector `sel` through `dispatchOps`.
  let expandedMs := pubAnf.map (fun x =>
    { Lower.lowerMethod p.methods p.properties x with ops := expandDispatchArmOps p x })
  let canonMs := expandedMs.map (fun x => { x with ops := canonOpsExt x.ops })
  have hSelCanon : sel < canonMs.length := by simp [canonMs, expandedMs]; exact hSel
  let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  let foldedOps := foldPushRollPick finalOps
  have hExpM : expandDispatchArmOps p m = foldedOps := by
    unfold expandDispatchArmOps
    have hNoSplitM : splitStatefulBody m.body = none := hNoSplit
    simp [hNoSplitM, foldedOps, finalOps]
  have hRoute :
      Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } =
      runOps (canonOpsExt foldedOps) initialStack := by
    unfold Pipeline.Soundness.runParsedBytes
    rw [hParse]; dsimp only
    change runOps (dispatchOps 0 canonMs)
      { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = _
    have hR := runOps_dispatchOps_valid canonMs 0 sel hSelCanon initialStack.stack initialStack
    simp only [Nat.zero_add] at hR
    rw [hR]
    have hOpsAt : canonMs[sel].ops = canonOpsExt foldedOps := by
      simp [canonMs, expandedMs, m, hExpM]
    rw [hOpsAt]
  -- Extract checks from `checkDispatchPublicMethod`.
  unfold checkDispatchPublicMethod at hStateless
  cases hCtor : (m.name == "constructor") with
  | true => simp [hCtor] at hStateless
  | false =>
      simp only [hCtor, Bool.false_eq_true, ↓reduceIte] at hStateless
      cases hDist : dispatchDistinctNames (m.params.map (·.name)) with
      | false => simp [hDist] at hStateless
      | true =>
          simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hStateless
          cases hExt : checkExtMethod p.methods p.properties m with
          | false => simp [hExt] at hStateless
          | true =>
              simp only [hExt, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hStateless
              have hΓ0' : initialParamTypes? m.params = some Γ0 := hΓ0
              rw [hΓ0'] at hStateless
              simp only [Bool.and_eq_true] at hStateless
              obtain ⟨⟨hPeepOK, _⟩, hCanonOK⟩ := hStateless
              have hLen0 : initialStack.stack.length = m.params.length := by
                rw [hInv.lenEq]; simp [m, pubAnf]
              have hCanonAcc :
                  scriptAccepts (runOps (canonOpsExt foldedOps) initialStack) =
                  scriptAccepts (runOps foldedOps initialStack) :=
                scriptAccepts_canonOpsExt_eq_of_checkCanonMethod_sd foldedOps m.params.length hCanonOK initialStack hLen0 hAlt0
              have hFoldRun : runOps foldedOps initialStack = runOps finalOps initialStack :=
                runOps_foldPushRollPick finalOps initialStack
              have hMatch0 := stackMatchesTypes_of_entry_sd m.params Γ0 initialAnf initialStack
                hΓ0' hDist hInv hT
              have hPeepEq :
                  runOps finalOps initialStack =
                  runOps (Lower.lowerMethod p.methods p.properties m).ops initialStack :=
                peepholeMethodOps_runOps_eq_of_ifTypesOK
                  (Lower.lowerMethod p.methods p.properties m).ops (Γ0.map Prod.snd).reverse
                  initialStack hMatch0 hAlt0 hPeepOK
              have hSim := sim_lowerMethod_ext p m initialAnf initialStack Γ0
                hΓ0' hExt hInv hT hProps hParams
              unfold acceptAgrees at hSim ⊢
              rw [hRoute, hCanonAcc, hFoldRun, hPeepEq]
              exact hSim

/-- **Wave 3b Invalid-Selector Rejection Theorem (`compileSafe_compSim_statefulDispatch_invalid_selector_rejects`).**

For ANY multi-method stateful contract `p` accepted by `compSimStatefulDispatchVerifiedB`,
compiled via `Pipeline.compileSafe p = .ok bytes`, ANY out-of-range selector
`sel < 0 ∨ sel ≥ pubMethods.length` is unconditionally rejected with `scriptAccepts = false`
(zero oracle hypotheses!). -/
theorem compileSafe_compSim_statefulDispatch_invalid_selector_rejects
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Int)
    (hOut : sel < 0 ∨ sel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length)
    (initialStack : StackState)
    (hVer : compSimStatefulDispatchVerifiedB p = true)
    (hComp : Pipeline.compileSafe p = .ok bytes) :
    scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint sel :: initialStack.stack }) = false := by
  let pubAnf := p.methods.filter (·.isPublic)
  obtain ⟨hGe2, _, hParse⟩ := parseScript_compileSafe_statefulDispatch p bytes hVer hComp
  let expandedMs := pubAnf.map (fun x =>
    { Lower.lowerMethod p.methods p.properties x with ops := expandDispatchArmOps p x })
  let canonMs := expandedMs.map (fun x => { x with ops := canonOpsExt x.ops })
  have hNe : canonMs ≠ [] := by
    intro hNil
    have hL := congrArg List.length hNil
    simp only [canonMs, expandedMs, List.length_map, List.length_nil] at hL
    have hGe2' : 2 ≤ pubAnf.length := hGe2
    omega
  have hOut' : sel < Int.ofNat 0 ∨ sel ≥ Int.ofNat (0 + canonMs.length) := by
    simp only [canonMs, expandedMs, List.length_map, Nat.zero_add]
    exact hOut
  unfold Pipeline.Soundness.runParsedBytes
  rw [hParse]; dsimp only
  change scriptAccepts (runOps (dispatchOps 0 canonMs)
    { initialStack with stack := .vBigint sel :: initialStack.stack }) = false
  rw [runOps_dispatchOps_invalid canonMs 0 hNe sel hOut' initialStack.stack initialStack]
  rfl

/-! ## 5. Wave 8 Nested-Call Multi-Method Stateful Dispatch Gate & Theorems -/

def checkStatefulDispatchArmFuel (p : ANFProgram) (m : ANFMethod) : Bool :=
  match splitStatefulBody m.body with
  | some _ => checkStatefulMethodLowSFuel p m
  | none => checkDispatchPublicMethodFuel p.methods p.properties m

def compSimStatefulDispatchFuelVerifiedB (p : ANFProgram) : Bool :=
  if !(WF.programIsWF p) then false else
  let pubMethods := p.methods.filter (·.isPublic)
  if pubMethods.length < 2 || pubMethods.length > 17 then false
  else
    pubMethods.any (checkStatefulMethodLowSFuel p) &&
    pubMethods.all (checkStatefulDispatchArmFuel p)

theorem parseScript_compileSafe_statefulDispatch_fuel
    (p : ANFProgram) (bytes : ByteArray)
    (hVer : compSimStatefulDispatchFuelVerifiedB p = true)
    (hComp : Pipeline.compileSafe p = .ok bytes) :
    let pubAnf := p.methods.filter (·.isPublic)
    let expandedMs := pubAnf.map (fun m =>
      { Lower.lowerMethod p.methods p.properties m with ops := expandDispatchArmOps p m })
    2 ≤ pubAnf.length ∧ pubAnf.length ≤ 17 ∧
    parseScript bytes =
      .ok (dispatchOps 0 (expandedMs.map (fun m => { m with ops := canonOpsExt m.ops }))) := by
  dsimp only
  let pubAnf := p.methods.filter (·.isPublic)
  let expandedMs := pubAnf.map (fun m =>
    { Lower.lowerMethod p.methods p.properties m with ops := expandDispatchArmOps p m })
  unfold compSimStatefulDispatchFuelVerifiedB at hVer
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
          obtain ⟨_, hAllArm⟩ := hVer
          have hBounds : 2 ≤ pubAnf.length ∧ pubAnf.length ≤ 17 := by
            simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not] at hRng
            omega
          have hNoCtor : ∀ x ∈ pubAnf, x.name ≠ "constructor" := by
            intro x hx
            have hArm := hAllArm x hx
            unfold checkStatefulDispatchArmFuel at hArm
            cases hSp : splitStatefulBody x.body with
            | some sp =>
                simp only [hSp] at hArm
                unfold checkStatefulMethodLowSFuel at hArm
                simp only [hSp, Bool.and_eq_true] at hArm
                exact checkStatefulMethodFullFuel_name_ne_constructor hArm.2
            | none =>
                simp only [hSp] at hArm
                intro heq; unfold checkDispatchPublicMethodFuel at hArm; simp [heq] at hArm
          have hBytesEq : bytes = Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) := by
            unfold Pipeline.compileSafe at hComp
            cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
            | error e => simp [hVal, Bind.bind, Except.bind] at hComp
            | ok _ => simp [hVal, Bind.bind, Except.bind] at hComp; exact hComp.symm
          let pubStack := pubAnf.map (fun x =>
            let sm := Lower.lowerMethod p.methods p.properties x
            { sm with ops := Pipeline.peepholeMethodOps sm.ops })
          have hPubStackEq : Emit.publicMethodsOf (Pipeline.peepholeProgram (Lower.lower p)) = pubStack :=
            peepholeProgram_publicMethodsOf_eq p hNoCtor
          have hPerArm : ∀ x ∈ pubAnf,
              Emit.emitOps (expandDispatchArmOps p x) =
                Emit.emitOps (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties x).ops) ∧
              compEmittableOpsExt (expandDispatchArmOps p x) = true := by
            intro x hx
            have hArm := hAllArm x hx
            unfold checkStatefulDispatchArmFuel at hArm
            cases hSp : splitStatefulBody x.body with
            | some sp =>
                simp only [hSp] at hArm
                have hE := checkStatefulMethodLowSFuel_expand_emit p x hArm
                exact ⟨hE.1, hE.2.1⟩
            | none =>
                simp only [hSp] at hArm
                exact checkDispatchPublicMethodFuel_expand_emit p x hArm hSp
          have hEmitEq : bytes = Emit.emitOpsFast (dispatchOps 0 expandedMs) := by
            rw [hBytesEq, ← Emit.emit_eq_emitFast]
            unfold Emit.emit
            rw [hPubStackEq]
            have hNePub : pubStack ≠ [] := by
              intro hNil
              have hL := congrArg List.length hNil
              simp only [pubStack, List.length_map, List.length_nil] at hL
              omega
            cases hPS : pubStack with
            | nil => exact absurd hPS hNePub
            | cons m0 r0 =>
                cases r0 with
                | nil =>
                    have hLen1 := congrArg List.length hPS
                    simp only [pubStack, List.length_map, List.length_cons, List.length_nil] at hLen1
                    omega
                | cons m1 rest =>
                    dsimp only
                    rw [← hPS, ← emitOps_dispatchOps_eq_emitDispatch pubStack hNePub]
                    have hCongr : Emit.emitOps (dispatchOps 0 expandedMs) = Emit.emitOps (dispatchOps 0 pubStack) := by
                      apply emitOps_dispatchOps_congr expandedMs pubStack 0 (by simp [expandedMs, pubStack])
                      intro k hk1 hk2
                      have hk : k < pubAnf.length := by simp [expandedMs] at hk1; exact hk1
                      have hMem : pubAnf[k] ∈ pubAnf := List.getElem_mem hk
                      simpa [expandedMs, pubStack] using (hPerArm pubAnf[k] hMem).1
                    rw [← hCongr]
                    exact Emit.EmitFastProof.emitOps_eq_emitOpsFast _
          have hAllEmit : ∀ sm ∈ expandedMs, compEmittableOpsExt sm.ops = true := by
            intro sm hsm
            obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hsm
            exact (hPerArm x hx).2
          have hCompDisp := compEmittableOpsExt_dispatchOps expandedMs 0
            (by simp [expandedMs]; omega) hAllEmit
          refine ⟨hBounds.1, hBounds.2, ?_⟩
          rw [hEmitEq, parseScript_emitOpsFast_of_compEmittableExt _ hCompDisp]
          rw [canonOpsExt_dispatchOps expandedMs 0 (by simp [expandedMs]; omega)]

/-- **Wave 8 Headline Theorem: Multi-Method Stateful Dispatch Soundness with Chained Private Helpers.** -/
theorem compileSafe_compSim_statefulDispatch_nestedCall_acceptAgrees_lowS
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimStatefulDispatchFuelVerifiedB p = true)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p ((p.methods.filter (·.isPublic))[sel]'hSel)
      (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (ANF.Eval.evalBindingsPSFuel p.properties
        (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
        codePart Lower.defaultInlineBudget p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  let pubAnf := p.methods.filter (·.isPublic)
  let m := pubAnf[sel]'hSel
  obtain ⟨_, _, hParse⟩ := parseScript_compileSafe_statefulDispatch_fuel p bytes hVer hComp
  have hLowS : checkStatefulMethodLowSFuel p m = true := by
    unfold compSimStatefulDispatchFuelVerifiedB at hVer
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
            unfold checkStatefulDispatchArmFuel at hArm
            have hSplitM : splitStatefulBody m.body = some sp := hSplit
            rw [hSplitM] at hArm
            exact hArm
  have ⟨_, _, hParseArm⟩ := checkStatefulMethodLowSFuel_expand_emit p m hLowS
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
  rw [hRoute]
  have hLowS' := hLowS
  unfold checkStatefulMethodLowSFuel at hLowS'
  have hSplitM : splitStatefulBody m.body = some sp := hSplit
  rw [hSplitM] at hLowS'
  simp only [Bool.and_eq_true] at hLowS'
  obtain ⟨⟨hBvB, hFlagB⟩, hFull⟩ := hLowS'
  have hBv : sp.bv = .lowS := bindingVariant_eq_lowS_of_beq hBvB
  have hPushTx : PushTxBindingSoundFor initialStack.preimage
      (Lower.checkPreimageBindingBytesFor sp.flag sp.bv)
      (pushTxLowSOps (pushTxFlagByte sp.flag)) := by
    rw [hBv]
    exact pushTxBindingSoundFor_lowS initialStack.preimage sp.flag (validPushTxFlagByte_of_B hFlagB) hOracle
  exact statefulMethod_core_acceptAgrees_fuel p m Γ0 codePart sp
    (pushTxLowSOps (pushTxFlagByte sp.flag)) initialAnf initialStack
    hFull hSplit hΓ0 hPushTx hEntry

/-- **Wave 8 Stateless-Arm Multi-Method Dispatch Theorem (Chained Private Helpers).** -/
theorem compileSafe_compSim_statefulDispatch_nestedCall_statelessArm_acceptAgrees
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimStatefulDispatchFuelVerifiedB p = true)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hNoSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = none)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf
        ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  let pubAnf := p.methods.filter (·.isPublic)
  let m := pubAnf[sel]'hSel
  obtain ⟨_, _, hParse⟩ := parseScript_compileSafe_statefulDispatch_fuel p bytes hVer hComp
  have hStateless : checkDispatchPublicMethodFuel p.methods p.properties m = true := by
    unfold compSimStatefulDispatchFuelVerifiedB at hVer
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
            unfold checkStatefulDispatchArmFuel at hArm
            have hNoSplitM : splitStatefulBody m.body = none := hNoSplit
            rw [hNoSplitM] at hArm
            exact hArm
  let expandedMs := pubAnf.map (fun x =>
    { Lower.lowerMethod p.methods p.properties x with ops := expandDispatchArmOps p x })
  let canonMs := expandedMs.map (fun x => { x with ops := canonOpsExt x.ops })
  have hSelCanon : sel < canonMs.length := by simp [canonMs, expandedMs]; exact hSel
  let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  let foldedOps := foldPushRollPick finalOps
  have hExpM : expandDispatchArmOps p m = foldedOps := by
    unfold expandDispatchArmOps
    have hNoSplitM : splitStatefulBody m.body = none := hNoSplit
    simp [hNoSplitM, foldedOps, finalOps]
  have hRoute :
      Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } =
      runOps (canonOpsExt foldedOps) initialStack := by
    unfold Pipeline.Soundness.runParsedBytes
    rw [hParse]; dsimp only
    change runOps (dispatchOps 0 canonMs)
      { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } = _
    have hR := runOps_dispatchOps_valid canonMs 0 sel hSelCanon initialStack.stack initialStack
    simp only [Nat.zero_add] at hR
    rw [hR]
    have hOpsAt : canonMs[sel].ops = canonOpsExt foldedOps := by
      simp [canonMs, expandedMs, m, hExpM]
    rw [hOpsAt]
  unfold checkDispatchPublicMethodFuel at hStateless
  cases hCtor : (m.name == "constructor") with
  | true => simp [hCtor] at hStateless
  | false =>
      simp only [hCtor, Bool.false_eq_true, ↓reduceIte] at hStateless
      cases hDist : dispatchDistinctNames (m.params.map (·.name)) with
      | false => simp [hDist] at hStateless
      | true =>
          simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hStateless
          cases hExt : checkExtMethodFuel p.methods p.properties m with
          | false => simp [hExt] at hStateless
          | true =>
              simp only [hExt, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hStateless
              have hΓ0' : initialParamTypes? m.params = some Γ0 := hΓ0
              rw [hΓ0'] at hStateless
              simp only [Bool.and_eq_true] at hStateless
              obtain ⟨⟨hPeepOK, _⟩, hCanonOK⟩ := hStateless
              have hLen0 : initialStack.stack.length = m.params.length := by
                rw [hInv.lenEq]; simp [m, pubAnf]
              have hCanonAcc :
                  scriptAccepts (runOps (canonOpsExt foldedOps) initialStack) =
                  scriptAccepts (runOps foldedOps initialStack) :=
                scriptAccepts_canonOpsExt_eq_of_checkCanonMethod_sd foldedOps m.params.length hCanonOK initialStack hLen0 hAlt0
              have hFoldRun : runOps foldedOps initialStack = runOps finalOps initialStack :=
                runOps_foldPushRollPick finalOps initialStack
              have hMatch0 := stackMatchesTypes_of_entry_sd m.params Γ0 initialAnf initialStack
                hΓ0' hDist hInv hT
              have hPeepEq :
                  runOps finalOps initialStack =
                  runOps (Lower.lowerMethod p.methods p.properties m).ops initialStack :=
                peepholeMethodOps_runOps_eq_of_ifTypesOK
                  (Lower.lowerMethod p.methods p.properties m).ops (Γ0.map Prod.snd).reverse
                  initialStack hMatch0 hAlt0 hPeepOK
              have hSim := sim_lowerMethod_ext_fuel p m initialAnf initialStack Γ0
                hΓ0' hExt hInv hT hProps hParams
              unfold acceptAgrees at hSim ⊢
              rw [hRoute, hCanonAcc, hFoldRun, hPeepEq]
              exact hSim

/-- **Wave 8 Invalid-Selector Rejection Theorem for Nested-Call Stateful Dispatch.** -/
theorem compileSafe_compSim_statefulDispatch_nestedCall_invalid_selector_rejects
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Int)
    (hOut : sel < 0 ∨ sel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length)
    (initialStack : StackState)
    (hVer : compSimStatefulDispatchFuelVerifiedB p = true)
    (hComp : Pipeline.compileSafe p = .ok bytes) :
    scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint sel :: initialStack.stack }) = false := by
  let pubAnf := p.methods.filter (·.isPublic)
  obtain ⟨hGe2, _, hParse⟩ := parseScript_compileSafe_statefulDispatch_fuel p bytes hVer hComp
  let expandedMs := pubAnf.map (fun x =>
    { Lower.lowerMethod p.methods p.properties x with ops := expandDispatchArmOps p x })
  let canonMs := expandedMs.map (fun x => { x with ops := canonOpsExt x.ops })
  have hNe : canonMs ≠ [] := by
    intro hNil
    have hL := congrArg List.length hNil
    simp only [canonMs, expandedMs, List.length_map, List.length_nil] at hL
    have hGe2' : 2 ≤ pubAnf.length := hGe2
    omega
  have hOut' : sel < Int.ofNat 0 ∨ sel ≥ Int.ofNat (0 + canonMs.length) := by
    simp only [canonMs, expandedMs, List.length_map, Nat.zero_add]
    exact hOut
  unfold Pipeline.Soundness.runParsedBytes
  rw [hParse]; dsimp only
  change scriptAccepts (runOps (dispatchOps 0 canonMs)
    { initialStack with stack := .vBigint sel :: initialStack.stack }) = false
  rw [runOps_dispatchOps_invalid canonMs 0 hNe sel hOut' initialStack.stack initialStack]
  rfl

end CompSim
end RunarVerification.Stack
