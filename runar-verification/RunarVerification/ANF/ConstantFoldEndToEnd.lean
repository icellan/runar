import RunarVerification.ANF.ConstantFoldPruneInst
import RunarVerification.ANF.ConstantFoldNested
import RunarVerification.Stack.CompSim.EndToEnd
import RunarVerification.AxiomAuditCmd

/-!
# End-to-End Fold-ON Compiler Soundness (`ConstantFoldEndToEnd`)

Composes the zero-axiom semantic preservation of Pass 4.25
(`foldConstantsAndPrune`, proved in `ConstantFoldProof` + `ConstantFoldPruneInst`)
with all 7 end-to-end `Stack.CompSim` compiler soundness theorems in
`Stack.CompSim.EndToEnd`:

1. `compileSafe_foldOn_compSim_straightLine_acceptAgrees`
2. `compileSafe_foldOn_compSim_cf_acceptAgrees`
3. `compileSafe_foldOn_compSim_dispatch_acceptAgrees`
4. `compileSafe_foldOn_compSim_dispatch_invalid_selector_rejects`
5. `compileSafe_foldOn_compSim_wotsTail_acceptAgrees`
6. `compileSafe_foldOn_compSim_stateful_acceptAgrees_lowS`
7. `compileSafe_foldOn_compSim_statefulDispatch_acceptAgrees_lowS`
8. `compileSafe_foldOn_compSim_rawScript_acceptAgrees`

Every theorem states that for any contract `p` passing `checkFoldPruneSafeB p = true`
whose folded program `pFold := foldConstantsAndPrune p` passes the corresponding
`CompSim` static gate and `Pipeline.compileSafe pFold = .ok bytes`, executing
the parsed compiled Bitcoin Script bytes agrees with evaluating the **ORIGINAL
(unfolded)** ANF contract `p` under consensus-faithful `acceptAgrees`.

Zero `sorry`, zero `native_decide`, zero compiler axioms (`#audit_axioms`-gated).
-/

namespace RunarVerification.ANF
namespace ConstantFold

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState scriptAccepts acceptAgrees)
open RunarVerification.Stack.CompSim

/-! ## Structural Correspondence Between `p` and `foldConstantsAndPrune p` -/

theorem foldConstantsAndPrune_properties (p : ANFProgram) :
    (foldConstantsAndPrune p).properties = p.properties := rfl

private theorem foldConstants_public_eq (ms : List ANFMethod) :
    (ms.map foldMethod).filter (·.isPublic) = (ms.filter (·.isPublic)).map foldMethod := by
  induction ms with
  | nil => rfl
  | cons m rest ih =>
      simp only [List.map_cons, List.filter_cons]
      have hp : (foldMethod m).isPublic = m.isPublic := rfl
      rw [hp]
      cases m.isPublic <;> simp [ih]

/-- Pointwise relation between two lists of identical length (avoids Mathlib dependency). -/
private inductive ListRel {α β : Type} (R : α → β → Prop) : List α → List β → Prop where
  | nil : ListRel R [] []
  | cons {a b xs ys} : R a b → ListRel R xs ys → ListRel R (a :: xs) (b :: ys)

private theorem listRel_length {α β : Type} {R : α → β → Prop} :
    ∀ {xs : List α} {ys : List β}, ListRel R xs ys → xs.length = ys.length
  | _, _, .nil => rfl
  | _, _, .cons _ h => congrArg Nat.succ (listRel_length h)

private theorem listRel_map_left {α β γ : Type} {R : β → γ → Prop} {f : α → β} :
    ∀ {xs : List α} {ys : List γ}, ListRel R (xs.map f) ys → ListRel (fun a c => R (f a) c) xs ys
  | [], [], .nil => .nil
  | _ :: _, _ :: _, .cons hH hT => .cons hH (listRel_map_left hT)

/-- `eliminateDeadBindingsAmong` preserves `name`, `params`, and `isPublic` of every method
in lockstep with the input method list. -/
private def SameMethodSig (m1 m2 : ANFMethod) : Prop :=
  m1.name = m2.name ∧ m1.params = m2.params ∧ m1.isPublic = m2.isPublic

private theorem sameMethodSig_elimGo :
    ∀ (ms : List ANFMethod) (cands : List (List String)),
      ListRel SameMethodSig ms (eliminateDeadBindingsAmong.go ms cands)
  | [], _ => .nil
  | _ :: ms, [] => .cons ⟨rfl, rfl, rfl⟩ (sameMethodSig_elimGo ms [])
  | _ :: ms, _ :: cs => .cons ⟨rfl, rfl, rfl⟩ (sameMethodSig_elimGo ms cs)

private theorem sameMethodSig_foldConstantsAndPrune (p : ANFProgram) :
    ListRel SameMethodSig (foldConstants p).methods (foldConstantsAndPrune p).methods :=
  sameMethodSig_elimGo (foldConstants p).methods _

/-- Filtering two `ListRel` method lists with matching `isPublic` preserves `ListRel`
and `checkPruneMethodsB`. -/
private theorem filter_public_pair :
    ∀ {ms1 ms2 : List ANFMethod},
      ListRel SameMethodSig ms1 ms2 →
      checkPruneMethodsB ms1 ms2 = true →
      ListRel (fun m1 m2 => SameMethodSig m1 m2 ∧ checkPruneMethodB m1 m2 = true)
        (ms1.filter (·.isPublic)) (ms2.filter (·.isPublic))
  | [], [], .nil, _ => .nil
  | m1 :: _, _ :: _, .cons hS hSR, hPr => by
      simp only [checkPruneMethodsB, Bool.and_eq_true] at hPr
      simp only [List.filter_cons, ← hS.2.2]
      cases m1.isPublic with
      | false => exact filter_public_pair hSR hPr.2
      | true => exact .cons ⟨hS, hPr.1⟩ (filter_public_pair hSR hPr.2)

private theorem foldConstantsAndPrune_public_rel (p : ANFProgram)
    (hPrune : checkFoldPruneSafeB p = true) :
    ListRel
      (fun m mFold => SameMethodSig (foldMethod m) mFold ∧ checkPruneMethodB (foldMethod m) mFold = true)
      (p.methods.filter (·.isPublic))
      ((foldConstantsAndPrune p).methods.filter (·.isPublic)) := by
  unfold checkFoldPruneSafeB checkPruneProgB at hPrune
  simp only [Bool.and_eq_true] at hPrune
  have hF := filter_public_pair (sameMethodSig_foldConstantsAndPrune p) hPrune.2
  have hMap : (foldConstants p).methods.filter (·.isPublic) =
      (p.methods.filter (·.isPublic)).map foldMethod :=
    foldConstants_public_eq p.methods
  rw [hMap] at hF
  exact listRel_map_left hF

theorem foldConstantsAndPrune_public_length (p : ANFProgram)
    (hPrune : checkFoldPruneSafeB p = true) :
    ((foldConstantsAndPrune p).methods.filter (·.isPublic)).length =
    (p.methods.filter (·.isPublic)).length :=
  (listRel_length (foldConstantsAndPrune_public_rel p hPrune)).symm

private theorem listRel_singleton_left {α β : Type} {R : α → β → Prop} {a : α} :
    ∀ {ys : List β}, ListRel R [a] ys → ∃ b, ys = [b] ∧ R a b
  | [], h => nomatch h
  | b :: ys, .cons hH hT =>
      match ys, hT with
      | [], .nil => ⟨b, rfl, hH⟩

theorem foldConstantsAndPrune_single_public (p : ANFProgram) (m : ANFMethod)
    (hPrune : checkFoldPruneSafeB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m]) :
    ∃ mFold,
      (foldConstantsAndPrune p).methods.filter (·.isPublic) = [mFold] ∧
      mFold.name = m.name ∧
      mFold.params = m.params ∧
      mFold.isPublic = m.isPublic ∧
      checkPruneMethodB (foldMethod m) mFold = true := by
  have hF := foldConstantsAndPrune_public_rel p hPrune
  rw [hPub] at hF
  obtain ⟨mFold, hEq, hHead⟩ := listRel_singleton_left hF
  exact ⟨mFold, hEq, hHead.1.1.symm, hHead.1.2.1.symm, hHead.1.2.2.symm, hHead.2⟩

private theorem listRel_getElem {α β : Type} {R : α → β → Prop} :
    ∀ {xs : List α} {ys : List β}, ListRel R xs ys →
      ∀ (i : Nat) (h1 : i < xs.length) (h2 : i < ys.length), R (xs[i]'h1) (ys[i]'h2)
  | [], [], .nil, _, h1, _ => absurd h1 (Nat.not_lt_zero _)
  | _ :: _, _ :: _, .cons hH _, 0, _, _ => hH
  | _ :: _, _ :: _, .cons _ hT, i + 1, h1, h2 =>
      listRel_getElem hT i (Nat.lt_of_succ_lt_succ h1) (Nat.lt_of_succ_lt_succ h2)

theorem foldConstantsAndPrune_public_getElem (p : ANFProgram)
    (hPrune : checkFoldPruneSafeB p = true)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length) :
    let hSelF : sel < ((foldConstantsAndPrune p).methods.filter (·.isPublic)).length := by
      rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel
    let m := (p.methods.filter (·.isPublic))[sel]'hSel
    let mFold := ((foldConstantsAndPrune p).methods.filter (·.isPublic))[sel]'hSelF
    mFold.name = m.name ∧
    mFold.params = m.params ∧
    mFold.isPublic = m.isPublic ∧
    checkPruneMethodB (foldMethod m) mFold = true := by
  have hF := foldConstantsAndPrune_public_rel p hPrune
  have hSelF : sel < ((foldConstantsAndPrune p).methods.filter (·.isPublic)).length := by
    rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel
  have hEl := listRel_getElem hF sel hSel hSelF
  exact ⟨hEl.1.1.symm, hEl.1.2.1.symm, hEl.1.2.2.symm, hEl.2⟩

/-! ## Combined Fold+Prune Semantic Preservation Bridges -/

/-- **Combined Fold+Prune Preservation (Stateless `evalBindingsP`).** -/
theorem evalBindingsP_foldConstantsAndPrune_isSome_eq
    (p : ANFProgram) (m mFold : ANFMethod) (s : State)
    (hPrune : checkFoldPruneSafeB p = true)
    (hM : checkPruneMethodB (foldMethod m) mFold = true) :
    (evalBindingsP p.methods s m.body).toOption.isSome =
    (evalBindingsP (foldConstantsAndPrune p).methods s mFold.body).toOption.isSome := by
  unfold checkFoldPruneSafeB checkPruneProgB at hPrune
  simp only [Bool.and_eq_true] at hPrune
  have hBody := (checkPruneMethodB_spec hM).2.2.2
  rw [← evalBindingsP_foldConstants_eq p m s]
  exact evalBindingsP_prune_isSome (foldConstants p).methods (foldConstantsAndPrune p).methods
    hPrune.2 (foldMethod m).body mFold.body hBody s

/-- **Combined Fold+Prune Preservation (Stateful `evalBindingsPS`).** -/
theorem evalBindingsPS_foldConstantsAndPrune_isSome_eq
    (props : List ANFProperty) (uc : Bool) (cp : ByteArray)
    (p : ANFProgram) (m mFold : ANFMethod) (s : State)
    (hPrune : checkFoldPruneSafeB p = true)
    (hM : checkPruneMethodB (foldMethod m) mFold = true) :
    (evalBindingsPS props uc cp p.methods s m.body).toOption.isSome =
    (evalBindingsPS props uc cp (foldConstantsAndPrune p).methods s mFold.body).toOption.isSome := by
  unfold checkFoldPruneSafeB checkPruneProgB at hPrune
  simp only [Bool.and_eq_true] at hPrune
  have hBody := (checkPruneMethodB_spec hM).2.2.2
  rw [← evalBindingsPS_foldConstants_eq props uc cp p m s]
  exact evalBindingsPS_prune_isSome props uc cp
    (foldConstants p).methods (foldConstantsAndPrune p).methods
    hPrune.2 (foldMethod m).body mFold.body hBody s

private theorem acceptAgrees_of_isSome_eq {a1 a2 : EvalResult State} {r : EvalResult StackState}
    (hEq : a1.toOption.isSome = a2.toOption.isSome)
    (hAcc : acceptAgrees a2 r) :
    acceptAgrees a1 r := by
  unfold acceptAgrees at hAcc ⊢
  rw [hEq]
  exact hAcc

/-! ## End-to-End Fold-ON Compiler Soundness Theorems -/

/-- **1. Fold-ON Straight-Line End-to-End Compiler Soundness.** -/
theorem compileSafe_foldOn_compSim_straightLine_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : compSimStraightLineVerifiedB (foldConstantsAndPrune p) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (foldConstantsAndPrune p) = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨mFold, hPubF, _, hParamsEq, _, hMFold⟩ :=
    foldConstantsAndPrune_single_public p m hPrune hPub
  have hBase := compileSafe_compSim_straightLine_acceptAgrees
    (foldConstantsAndPrune p) mFold Γ0 bytes initialAnf initialStack
    hVer hPubF (by rw [hParamsEq]; exact hΓ0) hComp
    (by rw [hParamsEq]; exact hInv) hT hProps (by rw [hParamsEq]; exact hParams)
  exact acceptAgrees_of_isSome_eq
    (evalBindingsP_foldConstantsAndPrune_isSome_eq p m mFold initialAnf hPrune hMFold) hBase

/-- **2. Fold-ON Control-Flow / Loops / Private Methods / Crypto End-to-End Soundness.** -/
theorem compileSafe_foldOn_compSim_cf_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : compSimCFVerifiedB (foldConstantsAndPrune p) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (foldConstantsAndPrune p) = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨mFold, hPubF, _, hParamsEq, _, hMFold⟩ :=
    foldConstantsAndPrune_single_public p m hPrune hPub
  have hBase := compileSafe_compSim_cf_acceptAgrees
    (foldConstantsAndPrune p) mFold Γ0 bytes initialAnf initialStack
    hVer hPubF (by rw [hParamsEq]; exact hΓ0) hComp
    (by rw [hParamsEq]; exact hInv) hAlt0 hT hProps (by rw [hParamsEq]; exact hParams)
  exact acceptAgrees_of_isSome_eq
    (evalBindingsP_foldConstantsAndPrune_isSome_eq p m mFold initialAnf hPrune hMFold) hBase

/-- **3. Fold-ON Multi-Method Dispatch End-to-End Compiler Soundness.** -/
theorem compileSafe_foldOn_compSim_dispatch_acceptAgrees
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : compSimDispatchVerifiedB (foldConstantsAndPrune p) = true)
    (hComp : Pipeline.compileSafe (foldConstantsAndPrune p) = .ok bytes)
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
  have hSelF : sel < ((foldConstantsAndPrune p).methods.filter (·.isPublic)).length := by
    rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel
  obtain ⟨_, hParamsEq, _, hMFold⟩ := foldConstantsAndPrune_public_getElem p hPrune sel hSel
  have hBase := compileSafe_compSim_dispatch_acceptAgrees
    (foldConstantsAndPrune p) bytes sel hSelF Γ0 initialAnf initialStack
    hVer hComp (by rw [hParamsEq]; exact hΓ0) (by rw [hParamsEq]; exact hInv)
    hAlt0 hT hProps (by rw [hParamsEq]; exact hParams)
  exact acceptAgrees_of_isSome_eq
    (evalBindingsP_foldConstantsAndPrune_isSome_eq p _ _ initialAnf hPrune hMFold) hBase

/-- **4. Fold-ON Multi-Method Dispatch Invalid-Selector Rejection.** -/
theorem compileSafe_foldOn_compSim_dispatch_invalid_selector_rejects
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Int) (hOut : sel < 0 ∨ sel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length)
    (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : compSimDispatchVerifiedB (foldConstantsAndPrune p) = true)
    (hComp : Pipeline.compileSafe (foldConstantsAndPrune p) = .ok bytes) :
    scriptAccepts
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint sel :: initialStack.stack }) = false := by
  have hOutF : sel < 0 ∨ sel ≥ Int.ofNat ((foldConstantsAndPrune p).methods.filter (·.isPublic)).length := by
    rw [foldConstantsAndPrune_public_length p hPrune]; exact hOut
  exact compileSafe_compSim_dispatch_invalid_selector_rejects
    (foldConstantsAndPrune p) bytes sel hOutF initialStack hVer hComp

/-- **5. Fold-ON WOTS+ Tail End-to-End Compiler Soundness.** -/
theorem compileSafe_foldOn_compSim_wotsTail_acceptAgrees
    (hSha32 : ∀ b, (ANF.Eval.Crypto.sha256 b).size = 32)
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : compSimWotsTailVerifiedB (foldConstantsAndPrune p) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (foldConstantsAndPrune p) = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨mFold, hPubF, _, hParamsEq, _, hMFold⟩ :=
    foldConstantsAndPrune_single_public p m hPrune hPub
  have hBase := compileSafe_compSim_wotsTail_acceptAgrees hSha32
    (foldConstantsAndPrune p) mFold Γ0 bytes initialAnf initialStack
    hVer hPubF (by rw [hParamsEq]; exact hΓ0) hComp
    (by rw [hParamsEq]; exact hInv) hAlt0 hT hProps (by rw [hParamsEq]; exact hParams)
  exact acceptAgrees_of_isSome_eq
    (evalBindingsP_foldConstantsAndPrune_isSome_eq p m mFold initialAnf hPrune hMFold) hBase

/-- **6. Fold-ON Stateful Single-Method (Low-S) End-to-End Compiler Soundness.** -/
theorem compileSafe_foldOn_compSim_stateful_acceptAgrees_lowS
    (p : ANFProgram) (m mFold : ANFMethod) (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : compSimStatefulLowSVerifiedB (foldConstantsAndPrune p) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hPubF : (foldConstantsAndPrune p).methods.filter (·.isPublic) = [mFold])
    (hSplit : splitStatefulBody mFold.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (foldConstantsAndPrune p) = .ok bytes)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (foldConstantsAndPrune p) mFold
      (methodUsesCodePart (foldConstantsAndPrune p).methods p.properties mFold)
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (ANF.Eval.evalBindingsPS p.properties
        (methodUsesCodePart (foldConstantsAndPrune p).methods p.properties mFold)
        codePart p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨mFold', hPubF', _, hParamsEq', _, hMFold'⟩ :=
    foldConstantsAndPrune_single_public p m hPrune hPub
  rw [hPubF] at hPubF'
  injection hPubF' with hEqM
  subst hEqM
  have hBase := compileSafe_compSim_stateful_acceptAgrees_lowS
    (foldConstantsAndPrune p) mFold Γ0 codePart bytes sp initialAnf initialStack
    hVer hPubF hSplit (by rw [hParamsEq']; exact hΓ0) hComp hOracle hEntry
  exact acceptAgrees_of_isSome_eq
    (evalBindingsPS_foldConstantsAndPrune_isSome_eq p.properties
      (methodUsesCodePart (foldConstantsAndPrune p).methods p.properties mFold)
      codePart p m mFold initialAnf hPrune hMFold') hBase

/-- **7. Fold-ON Stateful Multi-Method Dispatch (Low-S) End-to-End Compiler Soundness.** -/
theorem compileSafe_foldOn_compSim_statefulDispatch_acceptAgrees_lowS
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : compSimStatefulDispatchVerifiedB (foldConstantsAndPrune p) = true)
    (hComp : Pipeline.compileSafe (foldConstantsAndPrune p) = .ok bytes)
    (hSplit : splitStatefulBody
      (((foldConstantsAndPrune p).methods.filter (·.isPublic))[sel]'(by
        rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel)).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (foldConstantsAndPrune p)
      (((foldConstantsAndPrune p).methods.filter (·.isPublic))[sel]'(by
        rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel))
      (methodUsesCodePart (foldConstantsAndPrune p).methods p.properties
        (((foldConstantsAndPrune p).methods.filter (·.isPublic))[sel]'(by
          rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel)))
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (ANF.Eval.evalBindingsPS p.properties
        (methodUsesCodePart (foldConstantsAndPrune p).methods p.properties
          (((foldConstantsAndPrune p).methods.filter (·.isPublic))[sel]'(by
            rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel)))
        codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  have hSelF : sel < ((foldConstantsAndPrune p).methods.filter (·.isPublic)).length := by
    rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel
  obtain ⟨_, hParamsEq, _, hMFold⟩ := foldConstantsAndPrune_public_getElem p hPrune sel hSel
  have hBase := compileSafe_compSim_statefulDispatch_acceptAgrees_lowS
    (foldConstantsAndPrune p) bytes sel hSelF Γ0 codePart sp initialAnf initialStack
    hVer hComp hSplit (by rw [hParamsEq]; exact hΓ0) hOracle hEntry
  exact acceptAgrees_of_isSome_eq
    (evalBindingsPS_foldConstantsAndPrune_isSome_eq p.properties _ codePart
      p _ _ initialAnf hPrune hMFold) hBase

/-- **8. Fold-ON Verbatim `raw_script` End-to-End Compiler Soundness.** -/
theorem compileSafe_foldOn_compSim_rawScript_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : compSimRawScriptVerifiedB (foldConstantsAndPrune p) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hComp : Pipeline.compileSafe (foldConstantsAndPrune p) = .ok bytes) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨mFold, hPubF, _, _, _, hMFold⟩ :=
    foldConstantsAndPrune_single_public p m hPrune hPub
  have hBase := compileSafe_compSim_rawScript_acceptAgrees
    (foldConstantsAndPrune p) mFold bytes initialAnf initialStack
    hVer hPubF hComp
  exact acceptAgrees_of_isSome_eq
    (evalBindingsP_foldConstantsAndPrune_isSome_eq p m mFold initialAnf hPrune hMFold) hBase

/-! ## Machine-Checked Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms compileSafe_foldOn_compSim_straightLine_acceptAgrees
#audit_axioms compileSafe_foldOn_compSim_cf_acceptAgrees
#audit_axioms compileSafe_foldOn_compSim_dispatch_acceptAgrees
#audit_axioms compileSafe_foldOn_compSim_dispatch_invalid_selector_rejects
#audit_axioms compileSafe_foldOn_compSim_wotsTail_acceptAgrees
#audit_axioms compileSafe_foldOn_compSim_stateful_acceptAgrees_lowS
#audit_axioms compileSafe_foldOn_compSim_statefulDispatch_acceptAgrees_lowS
#audit_axioms compileSafe_foldOn_compSim_rawScript_acceptAgrees

/-! ## Wave 8 Fold-ON Nested-Call End-to-End Compiler Soundness Theorems -/

/-- **9. Fold-ON Complex Control-Flow & Chained Private Helpers (`evalBindingsPFuel`).** -/
theorem compileSafe_foldOn_compSim_cf_nestedCall_acceptAgrees
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : compSimCFFuelVerifiedB (foldConstantsAndPrune p) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (foldConstantsAndPrune p) = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨mFold, hPubF, _, hParamsEq, _, hMFold⟩ :=
    foldConstantsAndPrune_single_public p m hPrune hPub
  have hBase := compileSafe_compSim_cf_nestedCall_acceptAgrees
    (foldConstantsAndPrune p) mFold Γ0 bytes initialAnf initialStack
    hVer hPubF (by rw [hParamsEq]; exact hΓ0) hComp
    (by rw [hParamsEq]; exact hInv) hAlt0 hT hProps (by rw [hParamsEq]; exact hParams)
  exact acceptAgrees_of_isSome_eq
    (evalBindingsPFuel_foldConstantsAndPrune_isSome_eq Lower.defaultInlineBudget p m mFold initialAnf hPrune hMFold) hBase

/-- **10. Fold-ON Multi-Method Dispatch with Chained Private Helpers (`evalBindingsPFuel`).** -/
theorem compileSafe_foldOn_compSim_dispatch_nestedCall_acceptAgrees
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : compSimDispatchFuelVerifiedB (foldConstantsAndPrune p) = true)
    (hComp : Pipeline.compileSafe (foldConstantsAndPrune p) = .ok bytes)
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
  have hSelF : sel < ((foldConstantsAndPrune p).methods.filter (·.isPublic)).length := by
    rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel
  obtain ⟨_, hParamsEq, _, hMFold⟩ := foldConstantsAndPrune_public_getElem p hPrune sel hSel
  have hBase := compileSafe_compSim_dispatch_nestedCall_acceptAgrees
    (foldConstantsAndPrune p) bytes sel hSelF Γ0 initialAnf initialStack
    hVer hComp (by rw [hParamsEq]; exact hΓ0)
    (by rw [hParamsEq]; exact hInv) hAlt0 hT hProps (by rw [hParamsEq]; exact hParams)
  exact acceptAgrees_of_isSome_eq
    (evalBindingsPFuel_foldConstantsAndPrune_isSome_eq Lower.defaultInlineBudget p _ _ initialAnf hPrune hMFold) hBase

/-- **11. Fold-ON Single-Method Stateful (Low-S) with Chained Private Helpers (`evalBindingsPSFuel`).** -/
theorem compileSafe_foldOn_compSim_stateful_nestedCall_acceptAgrees_lowS
    (p : ANFProgram) (m mFold : ANFMethod) (Γ0 : List (String × ValType))
    (codePart bytes : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : compSimStatefulLowSFuelVerifiedB (foldConstantsAndPrune p) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hPubF : (foldConstantsAndPrune p).methods.filter (·.isPublic) = [mFold])
    (hSplit : splitStatefulBody mFold.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe (foldConstantsAndPrune p) = .ok bytes)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (foldConstantsAndPrune p) mFold
      (methodUsesCodePart (foldConstantsAndPrune p).methods p.properties mFold)
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (ANF.Eval.evalBindingsPSFuel p.properties
        (methodUsesCodePart (foldConstantsAndPrune p).methods p.properties mFold)
        codePart Lower.defaultInlineBudget p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  obtain ⟨mFold', hPubF', _, hParamsEq', _, hMFold'⟩ :=
    foldConstantsAndPrune_single_public p m hPrune hPub
  rw [hPubF] at hPubF'
  injection hPubF' with hEqM
  subst hEqM
  have hBase := compileSafe_compSim_stateful_nestedCall_acceptAgrees_lowS
    (foldConstantsAndPrune p) mFold Γ0 codePart bytes sp initialAnf initialStack
    hVer hPubF hSplit (by rw [hParamsEq']; exact hΓ0) hComp hOracle hEntry
  exact acceptAgrees_of_isSome_eq
    (evalBindingsPSFuel_foldConstantsAndPrune_isSome_eq p.properties
      (methodUsesCodePart (foldConstantsAndPrune p).methods p.properties mFold)
      codePart Lower.defaultInlineBudget p m mFold initialAnf hPrune hMFold') hBase

/-- **12. Fold-ON Stateful Multi-Method Dispatch (Low-S) with Chained Private Helpers (`evalBindingsPSFuel`).** -/
theorem compileSafe_foldOn_compSim_statefulDispatch_nestedCall_acceptAgrees_lowS
    (p : ANFProgram) (bytes : ByteArray)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : compSimStatefulDispatchFuelVerifiedB (foldConstantsAndPrune p) = true)
    (hComp : Pipeline.compileSafe (foldConstantsAndPrune p) = .ok bytes)
    (hSplit : splitStatefulBody
      (((foldConstantsAndPrune p).methods.filter (·.isPublic))[sel]'(by
        rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel)).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (foldConstantsAndPrune p)
      (((foldConstantsAndPrune p).methods.filter (·.isPublic))[sel]'(by
        rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel))
      (methodUsesCodePart (foldConstantsAndPrune p).methods p.properties
        (((foldConstantsAndPrune p).methods.filter (·.isPublic))[sel]'(by
          rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel)))
      codePart Γ0 initialAnf initialStack) :
    acceptAgrees
      (ANF.Eval.evalBindingsPSFuel p.properties
        (methodUsesCodePart (foldConstantsAndPrune p).methods p.properties
          (((foldConstantsAndPrune p).methods.filter (·.isPublic))[sel]'(by
            rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel)))
        codePart Lower.defaultInlineBudget p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes bytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) := by
  have hSelF : sel < ((foldConstantsAndPrune p).methods.filter (·.isPublic)).length := by
    rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel
  obtain ⟨_, hParamsEq, _, hMFold⟩ := foldConstantsAndPrune_public_getElem p hPrune sel hSel
  have hBase := compileSafe_compSim_statefulDispatch_nestedCall_acceptAgrees_lowS
    (foldConstantsAndPrune p) bytes sel hSelF Γ0 codePart sp initialAnf initialStack
    hVer hComp hSplit (by rw [hParamsEq]; exact hΓ0) hOracle hEntry
  exact acceptAgrees_of_isSome_eq
    (evalBindingsPSFuel_foldConstantsAndPrune_isSome_eq p.properties _ codePart
      Lower.defaultInlineBudget p _ _ initialAnf hPrune hMFold) hBase

#audit_axioms compileSafe_foldOn_compSim_cf_nestedCall_acceptAgrees
#audit_axioms compileSafe_foldOn_compSim_dispatch_nestedCall_acceptAgrees
#audit_axioms compileSafe_foldOn_compSim_stateful_nestedCall_acceptAgrees_lowS
#audit_axioms compileSafe_foldOn_compSim_statefulDispatch_nestedCall_acceptAgrees_lowS

/-! ## Anti-Vacuity Guards Exercising Actual Constant Folding + Orphan Pruning -/

/-- Synthetic contract exercising arithmetic + unary + builtin (`pow`, `sqrt`, `gcd`,
`log2`, `clamp`, `mulDiv`) constant folding and orphan pruning (reduces 18 bindings → 5!). -/
private def foldMathGuardProg : ANFProgram :=
  { contractName := "FoldMathGuard"
    properties := []
    methods :=
      [ { name := "verify"
          params := [ { name := "x", type := .bigint } ]
          body :=
            [ ⟨"t0", .loadConst (.int 3), none⟩
            , ⟨"t1", .loadConst (.int 4), none⟩
            , ⟨"t2", .call "pow" ["t0", "t1"], none⟩      -- 81
            , ⟨"t3", .call "sqrt" ["t2"], none⟩           -- 9
            , ⟨"t4", .loadConst (.int 15), none⟩
            , ⟨"t5", .call "gcd" ["t3", "t4"], none⟩      -- 3
            , ⟨"t6", .loadConst (.int 8), none⟩
            , ⟨"t7", .call "log2" ["t6"], none⟩           -- 3
            , ⟨"t8", .binOp "+" "t5" "t7" none, none⟩     -- 6
            , ⟨"t9", .unaryOp "-" "t8" none, none⟩        -- -6
            , ⟨"t10", .loadConst (.int (-10)), none⟩
            , ⟨"t11", .loadConst (.int 0), none⟩
            , ⟨"t12", .call "clamp" ["t9", "t10", "t11"], none⟩ -- -6
            , ⟨"t13", .loadConst (.refAlias "t12"), none⟩ -- alias to -6 (N-397)
            , ⟨"t14", .loadParam "x", none⟩
            , ⟨"t15", .binOp "===" "t14" "t13" none, none⟩
            , ⟨"t16", .assert "t15", none⟩ ]
          isPublic := true } ] }

#guard checkFoldPruneSafeB foldMathGuardProg == true
#guard compSimCFVerifiedB (foldConstantsAndPrune foldMathGuardProg) == true
#guard (Pipeline.compileSafe (foldConstantsAndPrune foldMathGuardProg)).isOk == true
#guard ((foldConstantsAndPrune foldMathGuardProg).methods.head!.body.length <
        foldMathGuardProg.methods.head!.body.length) == true

/-- Synthetic contract exercising nested orphan pruning inside `if` arms (N-446)
and rebinding invalidation (N-064). -/
private def foldNestedIfGuardProg : ANFProgram :=
  { contractName := "FoldNestedIfGuard"
    properties := []
    methods :=
      [ { name := "check"
          params := [ { name := "cond", type := .bool }, { name := "x", type := .bigint } ]
          body :=
            [ ⟨"t0", .loadParam "cond", none⟩
            , ⟨"t1", .loadConst (.int 5), none⟩
            , ⟨"t2", .ifVal "t0"
                [ ⟨"t3", .unaryOp "-" "t1" none, none⟩
                , ⟨"t4", .loadParam "x", none⟩
                , ⟨"t5", .binOp ">" "t4" "t3" none, none⟩
                , ⟨"t6", .assert "t5", none⟩ ]
                [ ⟨"t7", .loadConst (.int 2), none⟩
                , ⟨"t8", .binOp "*" "t1" "t7" none, none⟩
                , ⟨"t9", .loadParam "x", none⟩
                , ⟨"t10", .binOp "<" "t9" "t8" none, none⟩
                , ⟨"t11", .assert "t10", none⟩ ]
                [], none⟩ ]
          isPublic := true } ] }

#guard checkFoldPruneSafeB foldNestedIfGuardProg == true
#guard compSimCFVerifiedB (foldConstantsAndPrune foldNestedIfGuardProg) == true
#guard (Pipeline.compileSafe (foldConstantsAndPrune foldNestedIfGuardProg)).isOk == true

end ConstantFold
end RunarVerification.ANF
