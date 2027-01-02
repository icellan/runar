import RunarVerification.Stack.CompSim.ParametricCtor
import RunarVerification.Stack.CompSim.ParametricCtorStateful
import RunarVerification.Stack.CompSim.WotsHook
import RunarVerification.Stack.CompSim.CleanStackParsed
import RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone
import RunarVerification.ANF.ConstantFoldEndToEnd
import RunarVerification.AxiomAuditCmd

/-!
# Wave 90: Complete Universal `parametric-ctor` Certification (WOTS+, Fold-ON, Universal `CLEANSTACK`, & `sdkGetLockingScript` Composition)

Closes all remaining gaps in universal parametric constructor-template certification:

1. **Wave 90a (5th/Final Fold-OFF `canonical-ctor` Fixture — `post-quantum-wots-plus`):**
   - `parametricCtorWotsTailVerifiedB` & **`parametricCtor_wotsTail_splice_acceptAgrees`**:
     Universally certifies WOTS+-tail templates (e.g. `PostQuantumWOTSPlusWallet`) over
     **ALL** well-typed readonly constructor arguments spliced into `.placeholder` slots,
     in O(1) proof time without unfolding the 30,257-op `wotsPlusBodyOpsTail`.
     Together with Wave 90a's `EmitParseExt`, `ParametricPeephole`, and `ParametricCtor`
     extensions, this brings the conformance suite to **103/103 = 100.0%** universal
     certification (**54 `direct` + 49 `parametric-ctor` + 0 `canonical-ctor`**)!

2. **Wave 90b (Fold-ON Universal `parametric-ctor`):**
   - Composes `ANF.ConstantFold.checkFoldPruneSafeB` (Pass 4.25 semantic preservation)
     with every universal `parametric-ctor` capstone (`cf`, `cf_nestedCall`, `wotsTail`,
     `dispatch`, `dispatch_nestedCall`, `stateful_lowS`, `stateful_nestedCall_lowS`,
     `statefulDispatch_lowS`, `statefulDispatch_nestedCall_lowS`, and out-of-range
     selector rejection) — upgrading Fold-ON from `0/49` to **49/49 = 100.0%**
     universal `parametric-ctor`!

3. **Wave 90c (Universal `SCRIPT_VERIFY_CLEANSTACK` & Post-Genesis `OP_RETURN` Composition):**
   - `stepShapeOps_mono_subst` & `stepShapeOps_canonOpsExt_le`: proves that
     `CleanStackParsed.checkCleanStackParsed` (which already abstracts `.placeholder _ _`
     to `none`, the top of the `SlotRel` lattice) is monotone under arbitrary placeholder
     substitution AND `canonOpsExt`, certifying `s'.stack.length = 1 ∧ s'.altstack = []`
     uniformly across **ALL** well-typed constructor arguments!
   - `parametricCtor_cf_splice_acceptAgreesClean` and
     `parametricCtor_stateful_postGenesis_opReturn_acceptAgrees`: compose universal
     `parametric-ctor` directly with `scriptAcceptsClean` (`CLEANSTACK`) and
     `runPostGenesisBytes` (post-Genesis `OP_RETURN <stateTail>`).

Zero compiler axioms, zero `sorry`, zero `native_decide` (`native_decide in TCB: false`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace ParametricCtorComplete

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.ANF.ConstantFold
open RunarVerification.Stack
open RunarVerification.Stack.Lower (StackMap)
open RunarVerification.Stack.Eval (StackState runOps stepNonIf runOpcode scriptAccepts acceptAgrees)
open RunarVerification.Stack.WotsPlus
open RunarVerification.Stack.WotsPlusEndToEnd
open RunarVerification.Script
open RunarVerification.Script.Parse
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ParametricPeephole
open RunarVerification.Stack.CompSim.ParametricCtor
open RunarVerification.Stack.CompSim.ParametricCtorStateful
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.CleanStackParsed
open RunarVerification.Stack.CompSim.DeploymentSplicing
open RunarVerification.Stack.CompSim.CompileHexSafeCapstone
open RunarVerification.Stack.CompSim.BsvConsensusSemantics
open RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone

/-! ## Section 1 (Wave 90a): Universal `parametric-ctor` Certification for WOTS+-Tail Contracts -/

private theorem hasPlaceholderOps_flatMap {α : Type} (xs : List α) (f : α → List StackOp)
    (hf : ∀ x ∈ xs, hasPlaceholderOps (f x) = false) :
    hasPlaceholderOps (xs.flatMap f) = false := by
  induction xs with
  | nil => rfl
  | cons x rest ih =>
      simp only [List.flatMap_cons, hasPlaceholderOps_append,
        hf x (by simp), ih (fun y hy => hf y (by simp [hy])), Bool.or_self]

private theorem opsMinimalSafe_append_pc {a b : List StackOp}
    (ha : opsMinimalSafe a = true) (hb : opsMinimalSafe b = true) :
    opsMinimalSafe (a ++ b) = true := by
  induction a with
  | nil => exact hb
  | cons op rest ih =>
      simp only [List.cons_append, opsMinimalSafe, Bool.and_eq_true] at ha ⊢
      exact ⟨ha.1, ih ha.2⟩

private theorem opsMinimalSafe_flatMap_pc {α : Type} (xs : List α) (f : α → List StackOp)
    (hf : ∀ x ∈ xs, opsMinimalSafe (f x) = true) :
    opsMinimalSafe (xs.flatMap f) = true := by
  induction xs with
  | nil => rfl
  | cons x rest ih =>
      simp only [List.flatMap_cons]
      exact opsMinimalSafe_append_pc (hf x (by simp)) (ih (fun y hy => hf y (by simp [hy])))

private theorem hasPlaceholderOps_chainStep (step : Nat) :
    hasPlaceholderOps (WotsPlus.chainStep step) = false := by
  unfold WotsPlus.chainStep
  split <;> rfl

private theorem hasPlaceholderOps_chain (c : Nat) :
    hasPlaceholderOps (WotsPlus.chain c) = false := by
  unfold WotsPlus.chain
  simp only [hasPlaceholderOps_append]
  have h1 : hasPlaceholderOps ((List.range 15).flatMap WotsPlus.chainStep) = false :=
    hasPlaceholderOps_flatMap _ _ (fun s _ => hasPlaceholderOps_chainStep s)
  rw [h1]; rfl

private theorem hasPlaceholderOps_ltreeNode (height index : Nat) :
    hasPlaceholderOps (WotsPlus.ltreeNode height index) = false := rfl

private theorem hasPlaceholderOps_ltreeLevel (height len : Nat) :
    hasPlaceholderOps (WotsPlus.ltreeLevel height len) = false := by
  unfold WotsPlus.ltreeLevel
  simp only [hasPlaceholderOps_append]
  have h1 : hasPlaceholderOps ((List.range (len / 2)).flatMap (WotsPlus.ltreeNode height)) = false :=
    hasPlaceholderOps_flatMap _ _ (fun i _ => hasPlaceholderOps_ltreeNode height i)
  rw [h1]; split <;> rfl

private theorem hasPlaceholderOps_ltree_go (fuel height len : Nat) :
    hasPlaceholderOps (WotsPlus.ltree.go height len fuel) = false := by
  induction fuel generalizing height len with
  | zero => rfl
  | succ f ih =>
      unfold WotsPlus.ltree.go
      split
      · rfl
      · simp only [hasPlaceholderOps_append, hasPlaceholderOps_ltreeLevel, ih, Bool.or_self]

private theorem hasPlaceholderOps_ltree :
    hasPlaceholderOps WotsPlus.ltree = false :=
  hasPlaceholderOps_ltree_go 8 0 WotsPlus.LEN

private theorem hasPlaceholderOps_msgByte (i : Nat) :
    hasPlaceholderOps (WotsPlus.msgByte i) = false := by
  unfold WotsPlus.msgByte
  simp only [hasPlaceholderOps_append, hasPlaceholderOps_chain]
  split <;> rfl

private theorem hasPlaceholderOps_checksumChain (j : Nat) :
    hasPlaceholderOps (WotsPlus.checksumChain j) = false := by
  unfold WotsPlus.checksumChain
  simp only [hasPlaceholderOps_append, hasPlaceholderOps_chain]; rfl

/-- O(1) structural proof: `wotsPlusBodyOpsTail` contains ZERO `.placeholder` slots. -/
theorem hasPlaceholderOps_wotsPlusBodyOpsTail :
    hasPlaceholderOps wotsPlusBodyOpsTail = false := by
  unfold wotsPlusBodyOpsTail
  simp only [hasPlaceholderOps_append, hasPlaceholderOps_ltree]
  have hMsg : hasPlaceholderOps ((List.range WotsPlus.N).flatMap WotsPlus.msgByte) = false :=
    hasPlaceholderOps_flatMap _ _ (fun i _ => hasPlaceholderOps_msgByte i)
  have hChk : hasPlaceholderOps ((List.range 3).flatMap WotsPlus.checksumChain) = false :=
    hasPlaceholderOps_flatMap _ _ (fun j _ => hasPlaceholderOps_checksumChain j)
  rw [hMsg, hChk]; rfl

private theorem allPlaceholdersInReadonlySlots_append_pc (props : List ANFProperty) :
    ∀ a b, allPlaceholdersInReadonlySlots props a = true →
      allPlaceholdersInReadonlySlots props b = true →
      allPlaceholdersInReadonlySlots props (a ++ b) = true := by
  intro a; induction a with
  | nil => intro _ _ hb; exact hb
  | cons op rest ih =>
      intro b ha hb
      simp only [List.cons_append]
      cases op with
      | placeholder idx _ =>
          simp only [allPlaceholdersInReadonlySlots, Bool.and_eq_true] at ha ⊢
          exact ⟨ha.1, ih b ha.2 hb⟩
      | ifOp thn els =>
          cases els with
          | none =>
              simp only [allPlaceholdersInReadonlySlots, Bool.and_eq_true] at ha ⊢
              exact ⟨ha.1, ih b ha.2 hb⟩
          | some eb =>
              simp only [allPlaceholdersInReadonlySlots, Bool.and_eq_true] at ha ⊢
              exact ⟨ha.1, ih b ha.2 hb⟩
      | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
        | opcode _ | pushCodesepIndex | rawBytes _ =>
          simp only [allPlaceholdersInReadonlySlots] at ha ⊢
          exact ih b ha hb

private theorem allPlaceholdersInReadonlySlots_of_noPH (props : List ANFProperty) :
    ∀ ops, hasPlaceholderOps ops = false → allPlaceholdersInReadonlySlots props ops = true := by
  have hInd : ∀ sz, ∀ ops, sizeOf ops ≤ sz →
      hasPlaceholderOps ops = false → allPlaceholdersInReadonlySlots props ops = true :=
    nat_strong_ind fun sz ih ops hSz hNo => by
      cases ops with
      | nil => simp only [allPlaceholdersInReadonlySlots]
      | cons op rest =>
          simp only [hasPlaceholderOps, Bool.or_eq_false_iff] at hNo
          have hRest : allPlaceholdersInReadonlySlots props rest = true :=
            ih (sizeOf rest) (by simp at hSz; omega) rest (Nat.le_refl _) hNo.2
          cases op with
          | placeholder _ _ => simp [hasPlaceholderOp] at hNo
          | ifOp thn els =>
              cases els with
              | none =>
                  simp only [allPlaceholdersInReadonlySlots, Bool.and_eq_true]
                  simp only [hasPlaceholderOp] at hNo
                  exact ⟨ih (sizeOf thn) (by simp at hSz; omega) thn (Nat.le_refl _) hNo.1, hRest⟩
              | some eb =>
                  simp only [allPlaceholdersInReadonlySlots, Bool.and_eq_true]
                  simp only [hasPlaceholderOp, Bool.or_eq_false_iff] at hNo
                  exact ⟨⟨ih (sizeOf thn) (by simp at hSz; omega) thn (Nat.le_refl _) hNo.1.1,
                          ih (sizeOf eb) (by simp at hSz; omega) eb (Nat.le_refl _) hNo.1.2⟩, hRest⟩
          | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
            | opcode _ | pushCodesepIndex | rawBytes _ =>
              simp only [allPlaceholdersInReadonlySlots]
              exact hRest
  exact fun ops h => hInd (sizeOf ops) ops (Nat.le_refl _) h

private theorem opMinimalSafe_wotsBytes (bs : List UInt8) (hLen : bs.length < 2 ^ 32) :
    opMinimalSafe (WotsPlus.bytes bs) = true := by
  simp only [WotsPlus.bytes, opMinimalSafe, ByteArray.size, List.size_toArray, decide_eq_true_eq]
  exact hLen

private theorem opsMinimalSafe_chainStep (step : Nat) (hLt : step < 15) :
    opsMinimalSafe (WotsPlus.chainStep step) = true := by
  have hAll : ∀ i : Fin 15, opsMinimalSafe (WotsPlus.chainStep i.val) = true := by decide +kernel
  exact hAll ⟨step, hLt⟩

private theorem opsMinimalSafe_chain (c : Nat) :
    opsMinimalSafe (WotsPlus.chain c) = true := by
  have hStep : opsMinimalSafe ((List.range 15).flatMap WotsPlus.chainStep) = true :=
    opsMinimalSafe_flatMap_pc _ _ (fun s hs => opsMinimalSafe_chainStep s (List.mem_range.mp hs))
  have hBe4 : opMinimalSafe (WotsPlus.bytes (WotsPlus.be4 c)) = true :=
    opMinimalSafe_wotsBytes _ (by simp [WotsPlus.be4])
  unfold WotsPlus.chain
  simp only [List.append_assoc]
  refine opsMinimalSafe_append_pc ?_ (opsMinimalSafe_append_pc hStep (by decide +kernel))
  simp only [opsMinimalSafe, hBe4]
  decide +kernel

private theorem opsMinimalSafe_ltreeNode (height index : Nat) :
    opsMinimalSafe (WotsPlus.ltreeNode height index) = true := by
  have hAdrs : opMinimalSafe (WotsPlus.bytes (WotsPlus.be4 height ++ WotsPlus.be4 index ++ [0, 0, 0])) = true :=
    opMinimalSafe_wotsBytes _ (by simp [WotsPlus.be4])
  unfold WotsPlus.ltreeNode
  simp only [opsMinimalSafe, hAdrs]
  decide +kernel

private theorem opsMinimalSafe_ltreeLevel (height len : Nat) :
    opsMinimalSafe (WotsPlus.ltreeLevel height len) = true := by
  unfold WotsPlus.ltreeLevel
  simp only [List.append_assoc]
  refine opsMinimalSafe_append_pc
    (opsMinimalSafe_flatMap_pc _ _ (fun i _ => opsMinimalSafe_ltreeNode height i))
    (opsMinimalSafe_append_pc ?_ (by decide +kernel))
  by_cases hOdd : len % 2 = 1 <;> simp only [hOdd, ↓reduceIte] <;> decide +kernel

private theorem opsMinimalSafe_ltree_go (fuel height len : Nat) :
    opsMinimalSafe (WotsPlus.ltree.go height len fuel) = true := by
  induction fuel generalizing height len with
  | zero => rfl
  | succ f ih =>
      unfold WotsPlus.ltree.go
      split
      · rfl
      · exact opsMinimalSafe_append_pc (opsMinimalSafe_ltreeLevel height len) (ih _ _)

private theorem opsMinimalSafe_ltree :
    opsMinimalSafe WotsPlus.ltree = true :=
  opsMinimalSafe_ltree_go 8 0 WotsPlus.LEN

private theorem opsMinimalSafe_msgByte (i : Nat) :
    opsMinimalSafe (WotsPlus.msgByte i) = true := by
  unfold WotsPlus.msgByte
  simp only [List.append_assoc]
  by_cases hLast : i = WotsPlus.N - 1
  · simp only [hLast, ↓reduceIte]
    exact opsMinimalSafe_append_pc (by decide +kernel)
      (opsMinimalSafe_append_pc (by decide +kernel)
        (opsMinimalSafe_append_pc (by decide +kernel)
          (opsMinimalSafe_append_pc (opsMinimalSafe_chain (2 * (WotsPlus.N - 1)))
            (opsMinimalSafe_append_pc (by decide +kernel)
              (opsMinimalSafe_append_pc (opsMinimalSafe_chain (2 * (WotsPlus.N - 1) + 1))
                (by decide +kernel))))))
  · simp only [hLast, ↓reduceIte]
    exact opsMinimalSafe_append_pc (by decide +kernel)
      (opsMinimalSafe_append_pc (by decide +kernel)
        (opsMinimalSafe_append_pc (by decide +kernel)
          (opsMinimalSafe_append_pc (opsMinimalSafe_chain (2 * i))
            (opsMinimalSafe_append_pc (by decide +kernel)
              (opsMinimalSafe_append_pc (opsMinimalSafe_chain (2 * i + 1))
                (by decide +kernel))))))

private theorem opsMinimalSafe_checksumChain (j : Nat) :
    opsMinimalSafe (WotsPlus.checksumChain j) = true := by
  unfold WotsPlus.checksumChain
  simp only [List.append_assoc]
  exact opsMinimalSafe_append_pc (by decide +kernel)
    (opsMinimalSafe_append_pc (opsMinimalSafe_chain (WotsPlus.LEN1 + j)) (by decide +kernel))

/-- O(1) structural proof: every push in `wotsPlusBodyOpsTail` satisfies BIP-62 `MINIMALDATA`. -/
theorem opsMinimalSafe_wotsPlusBodyOpsTail :
    opsMinimalSafe wotsPlusBodyOpsTail = true := by
  unfold wotsPlusBodyOpsTail
  simp only [List.append_assoc]
  have hMsg : opsMinimalSafe ((List.range WotsPlus.N).flatMap WotsPlus.msgByte) = true :=
    opsMinimalSafe_flatMap_pc _ _ (fun i _ => opsMinimalSafe_msgByte i)
  have hChk : opsMinimalSafe ((List.range 3).flatMap WotsPlus.checksumChain) = true :=
    opsMinimalSafe_flatMap_pc _ _ (fun j _ => opsMinimalSafe_checksumChain j)
  exact opsMinimalSafe_append_pc (by decide +kernel)
    (opsMinimalSafe_append_pc hMsg
      (opsMinimalSafe_append_pc (by decide +kernel)
        (opsMinimalSafe_append_pc hChk
          (opsMinimalSafe_append_pc (by decide +kernel)
            (opsMinimalSafe_append_pc opsMinimalSafe_ltree (by decide +kernel))))))

/-- Check that for EVERY reachable constructor-tag combination of `props`,
`checkCanonOpsParam ctorTag preFinal (replicate nParams .exact) []` returns `some (tagsMid, altMid)`
with all-`.exact` main & altstack tags (so `runParsedBytes_emitOpsFast_append_wotsPlusBodyOpsTail`
applies uniformly across ALL well-typed constructor arguments!). -/
def checkWotsCanonExactAllTags (props : List ANFProperty) (preFinal : List StackOp) (nParams : Nat)
    (maxCombos : Nat := 64) : Bool :=
  match cartesianTagsGo (unboundCtorProps props) 0 maxCombos [fun _ => .exact] with
  | none => false
  | some tagFns =>
      tagFns.all fun ctorTag =>
        match checkCanonOpsParam ctorTag preFinal (List.replicate nParams .exact) [] with
        | some (tagsMid, altMid) => tagsMid.all (· == .exact) && altMid.all (· == .exact)
        | none => false

private theorem checkWotsCanonExactAllTags_sound
    (props : List ANFProperty) (preFinal : List StackOp) (nParams : Nat)
    (ctorArgs : Nat → PushVal)
    (hValid : ReadonlyCtorArgsValid props ctorArgs)
    (hAll : checkWotsCanonExactAllTags props preFinal nParams = true) :
    ∃ tagsMid altMid,
      checkCanonOps (substitutePlaceholdersTree (normalizeReadonlyCtorArgs props ctorArgs) preFinal)
        (List.replicate nParams .exact) [] = some (tagsMid, altMid) ∧
      tagsMid.all (· == .exact) = true ∧ altMid.all (· == .exact) = true := by
  let normArgs := normalizeReadonlyCtorArgs props ctorArgs
  unfold checkWotsCanonExactAllTags at hAll
  cases hCart : cartesianTagsGo (unboundCtorProps props) 0 64 [fun _ => .exact] with
  | none => simp [hCart] at hAll
  | some tagFns =>
      simp only [hCart, List.all_eq_true] at hAll
      let target : Nat → CanonTag := fun i =>
        (pushValCanonTag? (normArgs i)).getD .exact
      have hTargetEq : ∀ i, pushValCanonTag? (normArgs i) = some (target i) := by
        intro i
        obtain ⟨t, htEq, _⟩ := normalizeReadonlyCtorArgs_tag_in_slotAllowed props ctorArgs hValid i
        simp [target, normArgs, htEq]
      have hBase : ∃ f ∈ ([fun _ => .exact] : List (Nat → CanonTag)),
          ∀ i, (i < 0 ∨ i ≥ 0 + (unboundCtorProps props).length) → f i = target i := by
        refine ⟨fun _ => .exact, List.mem_cons_self, fun i hi => ?_⟩
        have hGe : (unboundCtorProps props).length ≤ i := by omega
        have hNone : (unboundCtorProps props)[i]? = none := List.getElem?_eq_none hGe
        obtain ⟨t, htEq, htEx⟩ := normalizeReadonlyCtorArgs_tag_in_slotAllowed props ctorArgs hValid i
        rw [hNone] at htEx; subst htEx
        have hT := hTargetEq i; rw [htEq] at hT; injection hT
      have hTgtIn : ∀ k (hk : k < (unboundCtorProps props).length),
          target (0 + k) ∈ slotAllowedTags ((unboundCtorProps props)[k]'hk) := by
        intro k hk
        obtain ⟨t, htEq, htIn⟩ := normalizeReadonlyCtorArgs_tag_in_slotAllowed props ctorArgs hValid k
        rw [List.getElem?_eq_getElem hk] at htIn
        have hT := hTargetEq k; rw [htEq] at hT; injection hT with hT'
        simpa [Nat.zero_add, ← hT'] using htIn
      obtain ⟨g, hgMem, hgEq⟩ := cartesianTagsGo_mem_exists target (unboundCtorProps props) 0 64
        [fun _ => .exact] tagFns hCart hBase hTgtIn
      have hgFn : g = target := funext hgEq
      subst hgFn
      have hFnOk := hAll target hgMem
      cases hP : checkCanonOpsParam target preFinal (List.replicate nParams .exact) [] with
      | none => simp [hP] at hFnOk
      | some pair =>
          rcases pair with ⟨tagsMid, altMid⟩
          simp only [hP, Bool.and_eq_true] at hFnOk
          rw [← checkCanonOps_subst_eq_param target normArgs hTargetEq preFinal (List.replicate nParams .exact) []] at hP
          exact ⟨tagsMid, altMid, hP, hFnOk.1, hFnOk.2⟩

private theorem lowerValueP_call_verifyWOTSPlus_pc
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn mRef sRef pkRef : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected
      localBindings constInts sm bn (.call "verifyWOTSPlus" [mRef, sRef, pkRef])
      rawSlots insideBranch arrayElems =
    (let (ops, sm') := Lower.lowerVerifyWotsPlusOpsLive sm bn mRef sRef pkRef idx lastUses outerProtected
     (ops, sm', localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp [show "verifyWOTSPlus".startsWith "extract" = false by decide +kernel]

private theorem loadRefOperand_noPH_pc (sm : StackMap) (ref : String) (allArgs : List String)
    (idx : Nat) (lu : List (String × Nat)) (prot : List String) :
    hasPlaceholderOps (Lower.loadRefOperand sm ref allArgs idx lu prot).1 = false := by
  unfold Lower.loadRefOperand Lower.bringToTop
  cases sm.depth? ref with
  | none => rfl
  | some d =>
      cases Lower.operandConsume lu prot ref allArgs idx with
      | false =>
          cases d with
          | zero => rfl
          | succ d1 =>
              cases d1 with
              | zero => rfl
              | succ d2 => cases d2 <;> rfl
      | true =>
          cases d with
          | zero => rfl
          | succ d1 =>
              cases d1 with
              | zero =>
                  simp only [↓reduceIte]
                  cases sm with
                  | nil => rfl
                  | cons _ r => cases r <;> rfl
              | succ d2 => cases d2 <;> rfl

private theorem initialParamTypes?_mem_pc {params : List ANFParam} {Γ : List (String × ValType)}
    (hΓ : initialParamTypes? params = some Γ) :
    ∀ kv ∈ Γ, kv.1 ∈ params.map (·.name) := by
  induction params generalizing Γ with
  | nil => simp [initialParamTypes?] at hΓ; subst hΓ; intro kv h; cases h
  | cons q qs ih =>
      unfold initialParamTypes? at hΓ
      simp only [List.mapM_cons, Bind.bind, Option.bind] at hΓ
      cases hq : anfTypeToValType q.type with
      | none => simp [hq] at hΓ
      | some tq =>
          simp only [hq, Option.map_some] at hΓ
          cases hqr : qs.mapM (fun p => (anfTypeToValType p.type).map (p.name, ·)) with
          | none => simp [hqr] at hΓ
          | some Γr =>
              simp only [hqr, pure, Option.some.injEq] at hΓ; subst hΓ
              intro kv hkv
              rcases List.mem_cons.mp hkv with rfl | hmem
              · simp
              · exact List.mem_cons_of_mem _ (ih hqr kv hmem)

private theorem wotsStackMatchesTypes_of_entry_pc
    (params : List ANFParam) (Γ0 : List (String × ValType))
    (anf : ANF.Eval.State) (stk : StackState)
    (hΓ0 : initialParamTypes? params = some Γ0)
    (hDist : distinctNamesPC (params.map (·.name)) = true)
    (hInv : StackInv (params.map (fun q => some q.name)).reverse anf stk)
    (hT : TypedEnv Γ0 anf) :
    StackMatchesTypes stk.stack (Γ0.map Prod.snd).reverse := by
  have hAux : ∀ (ps : List ANFParam) (Γ : List (String × ValType)),
      initialParamTypes? ps = some Γ → distinctNamesPC (ps.map (·.name)) = true →
      Γ.length = ps.length ∧
      (∀ (i : Nat) (q : ANFParam) (t : ValType),
        ps[i]? = some q → (Γ.map Prod.snd)[i]? = some t → lookupType Γ q.name = some t) := by
    intro ps; induction ps with
    | nil => intro Γ h _; simp [initialParamTypes?] at h; subst h; exact ⟨rfl, fun _ _ _ hq _ => by cases hq⟩
    | cons p ps ih =>
        intro Γ h hD
        unfold initialParamTypes? at h
        simp only [List.mapM_cons, Bind.bind, Option.bind] at h
        cases hTy : anfTypeToValType p.type with
        | none => simp [hTy] at h
        | some t0 =>
            simp only [hTy, Option.map_some] at h
            cases hRest : ps.mapM (fun q => (anfTypeToValType q.type).map (q.name, ·)) with
            | none => simp [hRest] at h
            | some Γr =>
                simp only [hRest, pure, Option.some.injEq] at h; subst h
                simp only [List.map_cons, distinctNamesPC, Bool.and_eq_true, Bool.not_eq_true'] at hD
                have ⟨hLenR, hAllR⟩ := ih Γr hRest hD.2
                refine ⟨by simp [hLenR], fun i q t hq ht => ?_⟩
                cases i with
                | zero => simp only [List.map_cons, List.getElem?_cons_zero, Option.some.injEq] at hq ht; subst hq; subst ht; simp [lookupType]
                | succ j =>
                    simp only [List.map_cons, List.getElem?_cons_succ] at hq ht
                    have hMemQ : q.name ∈ ps.map (·.name) := List.mem_map.mpr ⟨q, List.mem_of_getElem? hq, rfl⟩
                    have hNe : p.name ≠ q.name := fun heq => by
                      rw [← heq] at hMemQ; have hC := List.contains_iff_mem.mpr hMemQ; rw [hC] at hD; cases hD.1
                    have hbeq : (p.name == q.name) = false := beq_false_of_ne hNe
                    unfold lookupType; simp only [List.find?_cons, hbeq]; exact hAllR j q t hq ht
  obtain ⟨hLenΓ, hLookup⟩ := hAux params Γ0 hΓ0 hDist
  have hLenStk : stk.stack.length = (Γ0.map Prod.snd).reverse.length := by rw [hInv.lenEq]; simp [hLenΓ]
  have hOfAll : ∀ (vs : List Value) (ts : List ValType), vs.length = ts.length →
      (∀ (i : Nat) (t : ValType), ts[i]? = some t → ∃ v, vs[i]? = some v ∧ valMatchesType v t) → StackMatchesTypes vs ts := by
    intro vs; induction vs with
    | nil => intro ts hl _; cases ts with | nil => trivial | cons _ _ => simp at hl
    | cons v vs ih =>
        intro ts hl ha; cases ts with
        | nil => simp at hl
        | cons t ts =>
            obtain ⟨v0, hv0, hm0⟩ := ha 0 t rfl
            simp only [List.getElem?_cons_zero, Option.some.injEq] at hv0; subst hv0
            exact ⟨hm0, ih ts (Nat.succ.inj hl) (fun i ti hti => ha (i + 1) ti hti)⟩
  apply hOfAll stk.stack (Γ0.map Prod.snd).reverse hLenStk
  intro i t ht
  have hLtRev : i < (Γ0.map Prod.snd).reverse.length := by
    cases h : (Γ0.map Prod.snd).reverse[i]? with | none => rw [h] at ht; cases ht | some _ => exact (List.getElem?_eq_some_iff.mp h).1
  have hIdxLt : params.length - 1 - i < params.length := by simp [hLenΓ] at hLtRev; omega
  have hRevT : (Γ0.map Prod.snd).reverse[i]? = (Γ0.map Prod.snd)[params.length - 1 - i]? := by
    rw [List.getElem?_reverse (by simpa [hLenΓ] using hLtRev)]; simp [hLenΓ]
  rw [hRevT] at ht
  let q := params[params.length - 1 - i]
  have hq : params[params.length - 1 - i]? = some q := List.getElem?_eq_getElem hIdxLt
  obtain ⟨v, hRes, hMatchV⟩ := hT q.name t (hLookup (params.length - 1 - i) q t hq ht)
  have hSmSlot : (params.map (fun x => some x.name)).reverse[i]? = some (some q.name) := by
    rw [List.getElem?_reverse (by simp [hLenΓ] at hLtRev ⊢; omega)]
    simp only [List.length_map, List.getElem?_map, hq, Option.map_some]
  exact ⟨v, by rw [hInv.slotEq i q.name hSmSlot, hRes], hMatchV⟩

/-- **Wave 90a Decidable Gate for Universal Parametric WOTS+-Tail Templates (`parametricCtorWotsTailVerifiedB`):**
Certifies ANY single-public-method contract template ending in `verifyWOTSPlus(msg, sig, pubkey); assert(...)`
(such as `conformance/tests/post-quantum-wots-plus`) across **ALL** well-typed readonly constructor
arguments in O(1) time without unfolding the 30,257-op `wotsPlusBodyOpsTail`. -/
def parametricCtorWotsTailVerifiedB (p : ANFProgram) : Bool :=
  if !(WF.programIsWF p) then false
  else if !(distinctNamesPC (p.properties.map (·.name))) then false
  else if !(allUnboundReadonlySupported p.properties) then false
  else
    match p.methods.filter (·.isPublic) with
    | [m] =>
        if m.name == "constructor" then false
        else if !m.isPublic then false
        else if !(distinctNamesPC (m.params.map (·.name))) then false
        else if Lower.programNeedsScriptLevelCodeSeparator p.methods p.properties m then false
        else if Lower.bindingsUseCheckPreimage m.body then false
        else if Lower.bodyEndsInIf m.body then false
        else if !(Lower.collectRawSlots m.body).isEmpty then false
        else if m.params.any (fun q => Lower.shadowsMutableProp p.properties q.name) then false
        else if !(ANF.Eval.callDepth1Bindings p.methods m.body) then false
        else
          match initialParamTypes? m.params, m.body.reverse with
          | some Γ0,
            (.mk bnA (.assert refA) _) :: (.mk bnW (.call "verifyWOTSPlus" [mRef, sRef, pkRef]) _) :: revPref =>
              if refA != bnW then false
              else
                let paramNames := m.params.map (·.name)
                if paramNames.contains bnW || paramNames.contains bnA then false
                else
                  let prefixBs := revPref.reverse
                  let sm0 : StackMap := (m.params.map (fun q => some q.name)).reverse
                  let tags0 : List SlotTag := List.replicate sm0.length .ref
                  let lastUses := Lower.extendLastUsesForHelpers p.methods p.properties m.body (Lower.computeLastUses m.body)
                  let localBindings := m.body.map (·.name)
                  let constInts := Lower.collectConstInts m.body
                  let rawSlots := Lower.collectRawSlots m.body
                  let arrayElems := Lower.arrayElemsOf m.body
                  let pCan := bindReadonlyCanonicalCtorProgram p
                  match checkBindingsCF pCan.methods pCan.properties paramNames Lower.defaultInlineBudget 0
                          lastUses [] localBindings constInts rawSlots false arrayElems
                          sm0 tags0 Γ0 Γ0 prefixBs with
                  | none => false
                  | some stPre =>
                      let idxW := prefixBs.length
                      match stPre.sm.depth? mRef, lookupType stPre.Γ mRef, lookupType stPre.Γ sRef, lookupType stPre.Γ pkRef with
                      | some d0, some .tBytes, some .tBytes, some .tBytes =>
                          if stPre.tags[d0]? != some .ref then false
                          else
                            let allArgs := [mRef, sRef, pkRef]
                            let c0 := Lower.operandConsume lastUses [] mRef allArgs idxW
                            let p0 := Lower.loadRefOperand stPre.sm mRef allArgs idxW lastUses []
                            let t0 := bringToTopTags stPre.tags d0 .ref c0
                            match p0.2.depth? sRef with
                            | none => false
                            | some d1 =>
                                if t0[d1]? != some .ref then false
                                else
                                  let c1 := Lower.operandConsume lastUses [] sRef allArgs idxW
                                  let p1 := Lower.loadRefOperand p0.2 sRef allArgs idxW lastUses []
                                  let t1 := bringToTopTags t0 d1 .ref c1
                                  match p1.2.depth? pkRef with
                                  | none => false
                                  | some d2 =>
                                      if t1[d2]? != some .ref then false
                                      else
                                        let p2 := Lower.loadRefOperand p1.2 pkRef allArgs idxW lastUses []
                                        if !(p2.2.popN 3).isEmpty || !(Lower.isLastUse lastUses bnW (idxW + 1)) then false
                                        else
                                          let noForeign := checkNoForeignPHVal.checkNoForeignPHBindings
                                            p.methods p.properties Lower.defaultInlineBudget 0 lastUses [] localBindings
                                            constInts sm0 prefixBs rawSlots false arrayElems [] false none false
                                          let rPrefTpl := Lower.lowerBindingsP p.methods p.properties
                                            Lower.defaultInlineBudget 0 lastUses [] localBindings
                                            constInts sm0 prefixBs rawSlots false arrayElems
                                          let preLowerTpl := rPrefTpl.1 ++ p0.1 ++ p1.1 ++ p2.1 ++ [.rot]
                                          let preFinalTpl := Pipeline.peepholeMethodOps preLowerTpl
                                          let ts0 := (Γ0.map Prod.snd).reverse
                                          noForeign &&
                                          checkParametricPeephole (ctorValTypeAt p.properties) preLowerTpl ts0 &&
                                          allPlaceholdersInReadonlySlots p.properties preFinalTpl &&
                                          compEmittableOpsExt preFinalTpl &&
                                          opsMinimalSafe preFinalTpl &&
                                          checkWotsCanonExactAllTags p.properties preFinalTpl m.params.length
                      | _, _, _, _ => false
          | _, _ => false
    | _ => false

/-- **Wave 90a Headline Capstone (`parametricCtor_wotsTail_splice_acceptAgrees`):**
For ANY WOTS+-tail template `p` accepted by `parametricCtorWotsTailVerifiedB p = true`, and
**EVERY** well-typed readonly constructor argument assignment `ctorArgs : Nat → PushVal`,
splicing `ctorArgs` into the compiled template produces deployed Bitcoin Script wire bytes that:
1. Agree with `ANF.Eval.evalBindingsP` under consensus-faithful `acceptAgrees` on **every**
   symbolic well-typed entry state (assuming only FIPS 180-4 SHA-256 32-byte digest length `hSha32`), AND
2. Satisfy BIP-62 `SCRIPT_VERIFY_MINIMALDATA` unconditionally (`checkMinimalDataBytes = true`)! -/
theorem parametricCtor_wotsTail_splice_acceptAgrees
    (hSha32 : ∀ b, (ANF.Eval.Crypto.sha256 b).size = 32)
    (p : ANFProgram) (m : ANFMethod)
    (ctorArgs : Nat → PushVal)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : parametricCtorWotsTailVerifiedB p = true)
    (hSingle : p.methods.filter (·.isPublic) = [m])
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs) = true := by
  unfold parametricCtorWotsTailVerifiedB at hVer
  cases hWF : WF.programIsWF p with | false => simp [hWF] at hVer | true =>
  cases hDistP : distinctNamesPC (p.properties.map (·.name)) with | false => simp [hWF, hDistP] at hVer | true =>
  cases hSup : allUnboundReadonlySupported p.properties with | false => simp [hWF, hDistP, hSup] at hVer | true =>
  simp only [hWF, hDistP, hSup, hSingle, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
  cases hCtor : (m.name == "constructor") with | true => simp [hCtor] at hVer | false =>
  cases hPub : m.isPublic with | false => simp [hCtor, hPub] at hVer | true =>
  cases hDistM : distinctNamesPC (m.params.map (·.name)) with | false => simp [hCtor, hPub, hDistM] at hVer | true =>
  cases hSL : Lower.programNeedsScriptLevelCodeSeparator p.methods p.properties m with | true => simp [hCtor, hPub, hDistM, hSL] at hVer | false =>
  cases hPre : Lower.bindingsUseCheckPreimage m.body with | true => simp [hCtor, hPub, hDistM, hSL, hPre] at hVer | false =>
  cases hEndIf : Lower.bodyEndsInIf m.body with | true => simp [hCtor, hPub, hDistM, hSL, hPre, hEndIf] at hVer | false =>
  cases hRaw : (Lower.collectRawSlots m.body).isEmpty with
  | false => simp only [hCtor, hPub, hDistM, hSL, hPre, hEndIf, hRaw, Bool.not_true, Bool.not_false, Bool.false_eq_true, ↓reduceIte] at hVer
  | true =>
  cases hShad : m.params.any (fun q => Lower.shadowsMutableProp p.properties q.name) with
  | true => simp only [hCtor, hPub, hDistM, hSL, hPre, hEndIf, hRaw, hShad, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
  | false =>
  cases hD1 : ANF.Eval.callDepth1Bindings p.methods m.body with
  | false => simp only [hCtor, hPub, hDistM, hSL, hPre, hEndIf, hRaw, hShad, hD1, Bool.not_true, Bool.not_false, Bool.false_eq_true, ↓reduceIte] at hVer
  | true =>
  simp only [hCtor, hPub, hDistM, hSL, hPre, hEndIf, hRaw, hShad, hD1, hΓ0,
    Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hVer
  have hSplitW : ∃ bnA refA locA bnW mRef sRef pkRef locW revPref,
      m.body.reverse =
        ⟨bnA, .assert refA, locA⟩ :: ⟨bnW, .call "verifyWOTSPlus" [mRef, sRef, pkRef], locW⟩ :: revPref := by
    split at hVer
    · rename_i _ bnA refA locA bnW mRef sRef pkRef locW revPref _ hRev
      exact ⟨bnA, refA, locA, bnW, mRef, sRef, pkRef, locW, revPref, hRev⟩
    · cases hVer
  obtain ⟨bnA, refA, locA, bnW, mRef, sRef, pkRef, locW, revPref, hRev⟩ := hSplitW
  simp only [hRev] at hVer
  cases hRefNe : (refA != bnW) with | true => simp [hRefNe] at hVer | false =>
  have hRefEq : refA = bnW := by simp only [bne_eq_false_iff_eq] at hRefNe; exact hRefNe
  subst refA
  simp only [hRefNe, Bool.false_eq_true, ↓reduceIte] at hVer
  let paramNames := m.params.map (·.name)
  cases hNP : (paramNames.contains bnW || paramNames.contains bnA) with
  | true => simp only [paramNames, hNP, ↓reduceIte] at hVer; cases hVer
  | false =>
        simp only [paramNames, hNP, Bool.false_eq_true, ↓reduceIte] at hVer
        let prefixBs := revPref.reverse
        have hBodyEq : m.body = prefixBs ++
            [⟨bnW, .call "verifyWOTSPlus" [mRef, sRef, pkRef], locW⟩,
             ⟨bnA, .assert bnW, locA⟩] := by
          have h1 := congrArg List.reverse hRev
          simp only [List.reverse_reverse, List.reverse_cons, List.append_assoc] at h1
          exact h1
        let sm0 : StackMap := (m.params.map (fun q => some q.name)).reverse
        let tags0 : List SlotTag := List.replicate sm0.length .ref
        let lastUses := Lower.extendLastUsesForHelpers p.methods p.properties m.body (Lower.computeLastUses m.body)
        let localBindings := m.body.map (·.name)
        let constInts := Lower.collectConstInts m.body
        let rawSlots := Lower.collectRawSlots m.body
        let arrayElems := Lower.arrayElemsOf m.body
        let pCan := bindReadonlyCanonicalCtorProgram p
        cases hPrefCan : checkBindingsCF pCan.methods pCan.properties paramNames Lower.defaultInlineBudget 0
            lastUses [] localBindings constInts rawSlots false arrayElems sm0 tags0 Γ0 Γ0 prefixBs with
        | none =>
            simp only [prefixBs, paramNames, sm0, tags0, lastUses, localBindings,
              constInts, rawSlots, arrayElems, pCan, hPrefCan] at hVer; cases hVer
        | some stPre =>
            simp only [prefixBs, paramNames, sm0, tags0, lastUses, localBindings,
              constInts, rawSlots, arrayElems, pCan, hPrefCan] at hVer
            cases hd0 : stPre.sm.depth? mRef with | none => simp [hd0] at hVer | some d0 =>
            cases ht0 : lookupType stPre.Γ mRef with | none => simp [hd0, ht0] at hVer | some ty0 =>
            cases ty0 with | tInt | tBool => simp [hd0, ht0] at hVer | tBytes =>
            cases ht1 : lookupType stPre.Γ sRef with | none => simp [hd0, ht0, ht1] at hVer | some ty1 =>
            cases ty1 with | tInt | tBool => simp [hd0, ht0, ht1] at hVer | tBytes =>
            cases ht2 : lookupType stPre.Γ pkRef with | none => simp [hd0, ht0, ht1, ht2] at hVer | some ty2 =>
            cases ty2 with | tInt | tBool => simp [hd0, ht0, ht1, ht2] at hVer | tBytes =>
            simp only [hd0, ht0, ht1, ht2] at hVer
            cases hTag0 : (stPre.tags[d0]? != some .ref) with | true => simp [hTag0] at hVer | false =>
            have hTag0Eq : stPre.tags[d0]? = some .ref := by simp only [bne_eq_false_iff_eq] at hTag0; exact hTag0
            simp only [hTag0, Bool.false_eq_true, ↓reduceIte] at hVer
            let idxW := prefixBs.length
            let allArgs := [mRef, sRef, pkRef]
            let c0 := Lower.operandConsume lastUses [] mRef allArgs idxW
            let p0 := Lower.loadRefOperand stPre.sm mRef allArgs idxW lastUses []
            let t0 := bringToTopTags stPre.tags d0 .ref c0
            cases hd1 : p0.2.depth? sRef with
            | none => simp only [p0, idxW, prefixBs, allArgs, lastUses] at hd1; simp only [hd1] at hVer; cases hVer
            | some d1 =>
            have hd1' : (Lower.loadRefOperand stPre.sm mRef [mRef, sRef, pkRef] revPref.reverse.length lastUses []).2.depth? sRef = some d1 := hd1
            simp only [lastUses] at hd1'; simp only [hd1'] at hVer
            cases hTag1 : (t0[d1]? != some .ref) with
            | true => simp only [t0, c0, idxW, prefixBs, allArgs, lastUses] at hTag1; simp only [hTag1, ↓reduceIte] at hVer; cases hVer
            | false =>
            have hTag1Eq : t0[d1]? = some .ref := by simp only [bne_eq_false_iff_eq] at hTag1; exact hTag1
            have hTag1' := hTag1; simp only [t0, c0, idxW, prefixBs, allArgs, lastUses] at hTag1'
            simp only [hTag1', Bool.false_eq_true, ↓reduceIte] at hVer
            let c1 := Lower.operandConsume lastUses [] sRef allArgs idxW
            let p1 := Lower.loadRefOperand p0.2 sRef allArgs idxW lastUses []
            let t1 := bringToTopTags t0 d1 .ref c1
            cases hd2 : p1.2.depth? pkRef with
            | none => simp only [p1, p0, idxW, prefixBs, allArgs, lastUses] at hd2; simp only [hd2] at hVer; cases hVer
            | some d2 =>
            have hd2' := hd2; simp only [p1, p0, idxW, prefixBs, allArgs, lastUses] at hd2'; simp only [hd2'] at hVer
            cases hTag2 : (t1[d2]? != some .ref) with
            | true => simp only [t1, t0, c1, c0, idxW, prefixBs, allArgs, lastUses] at hTag2; simp only [hTag2, ↓reduceIte] at hVer; cases hVer
            | false =>
            have hTag2Eq : t1[d2]? = some .ref := by simp only [bne_eq_false_iff_eq] at hTag2; exact hTag2
            have hTag2' := hTag2; simp only [t1, t0, c1, c0, idxW, prefixBs, allArgs, lastUses] at hTag2'
            simp only [hTag2', Bool.false_eq_true, ↓reduceIte] at hVer
            let p2 := Lower.loadRefOperand p1.2 pkRef allArgs idxW lastUses []
            cases hEmp : (!(p2.2.popN 3).isEmpty || !(Lower.isLastUse lastUses bnW (idxW + 1))) with
            | true =>
                have hEmp' := hEmp; simp only [p2, p1, p0, idxW, prefixBs, allArgs, lastUses] at hEmp'
                simp only [hEmp', ↓reduceIte] at hVer; cases hVer
            | false =>
                have hEmp' := hEmp; simp only [p2, p1, p0, idxW, prefixBs, allArgs, lastUses] at hEmp'
                simp only [hEmp', Bool.false_eq_true, ↓reduceIte, Bool.and_eq_true] at hVer
                obtain ⟨⟨⟨⟨⟨hNoForeign, hPeepOK⟩, hSlotsPre⟩, hEmitPre⟩, hMinPre⟩, hCanonPre⟩ := hVer
                have hPop3Nil : p2.2.popN 3 = [] := by
                  simp only [Bool.or_eq_false_iff, Bool.not_eq_false'] at hEmp; exact List.isEmpty_iff.mp hEmp.1
                have hLastUseBnW : Lower.isLastUse lastUses bnW (idxW + 1) = true := by
                  simp only [Bool.or_eq_false_iff, Bool.not_eq_false'] at hEmp; exact hEmp.2
                have hDistinctProps := distinctNamesPC_nodup _ hDistP
                let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
                let propsDep := bindReadonlyCtorProps p.properties normArgs
                -- 1. Transfer `checkBindingsCF` from canonical args to `normArgs`!
                have hNormValid : ReadonlyCtorArgsValid p.properties normArgs := fun i pr hGet hRo => by
                  dsimp only [normArgs]
                  rw [normalizeReadonlyCtorArgs_eq_on_readonly p.properties ctorArgs i pr hGet hRo]
                  exact hValid i pr hGet hRo
                have hPrefDep : checkBindingsCF p.methods propsDep paramNames Lower.defaultInlineBudget 0
                    lastUses [] localBindings constInts rawSlots false arrayElems sm0 tags0 Γ0 Γ0 prefixBs =
                    some stPre := by
                  have hCong := (checkBindingsCF_congr_bindReadonlyCtor p.methods p.properties normArgs
                    hSup hDistinctProps hNormValid Lower.defaultInlineBudget).2
                    paramNames 0 lastUses [] localBindings constInts rawSlots false arrayElems sm0 tags0 Γ0 Γ0 prefixBs [] false none false hNoForeign
                  simpa only [propsDep, pCan, bindReadonlyCanonicalCtorProgram, bindReadonlyCtorProgram] using
                    hCong.trans hPrefCan
                -- 2. Relate `rPrefDep` and `rPrefTpl` via `lowerBindingsP_bindReadonlyCtor_eq_subst`!
                let rPrefTpl := Lower.lowerBindingsP p.methods p.properties
                  Lower.defaultInlineBudget 0 lastUses [] localBindings constInts sm0 prefixBs rawSlots false arrayElems
                let rPrefDep := Lower.lowerBindingsP p.methods propsDep
                  Lower.defaultInlineBudget 0 lastUses [] localBindings constInts sm0 prefixBs rawSlots false arrayElems
                have hPrefSub : rPrefDep.1 = substitutePlaceholdersTree normArgs rPrefTpl.1 ∧ rPrefDep.2 = rPrefTpl.2 :=
                  (lowerBindingsP_bindReadonlyCtor_eq_subst p.methods p.properties normArgs Lower.defaultInlineBudget).2
                    0 lastUses [] localBindings constInts sm0 prefixBs rawSlots false arrayElems [] false none false hNoForeign
                have hPrefSmDep : rPrefDep.2 = stPre.sm :=
                  lowerBindingsP_sm_eq_of_checkCF p.methods propsDep paramNames Lower.defaultInlineBudget 0
                    lastUses [] localBindings constInts rawSlots false arrayElems sm0 tags0 Γ0 Γ0 prefixBs stPre false none false hPrefDep
                have hPrefSmTpl : rPrefTpl.2 = stPre.sm := hPrefSub.2.symm.trans hPrefSmDep
                -- 3. Prove exact lowered template shape: `(Lower.lowerMethod ... p m).ops = preLowerTpl ++ wotsPlusBodyOpsTail`.
                let preLowerTpl := rPrefTpl.1 ++ p0.1 ++ p1.1 ++ p2.1 ++ [.rot]
                let preFinalTpl := Pipeline.peepholeMethodOps preLowerTpl
                have hApp2Tpl : ∀ (bs1 bs2 : List ANFBinding) (idx0 : Nat) (lb0 : List String)
                    (smStart : StackMap) (tgStart : List SlotTag) (G0 GP0 : List (String × ValType)) (st1 : CFAbstract),
                    checkBindingsCF p.methods propsDep paramNames Lower.defaultInlineBudget idx0
                      lastUses [] lb0 constInts rawSlots false arrayElems smStart tgStart G0 GP0 bs1 = some st1 →
                    checkNoForeignPHVal.checkNoForeignPHBindings p.methods p.properties Lower.defaultInlineBudget idx0
                      lastUses [] lb0 constInts smStart bs1 rawSlots false arrayElems [] false none false = true →
                    Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget idx0
                      lastUses [] lb0 constInts smStart (bs1 ++ bs2) rawSlots false arrayElems =
                    (let r1 := Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget idx0
                       lastUses [] lb0 constInts smStart bs1 rawSlots false arrayElems
                     let r2 := Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget (idx0 + bs1.length)
                       lastUses [] st1.lb constInts st1.sm bs2 rawSlots false arrayElems
                     (r1.1 ++ r2.1, r2.2)) := by
                  intro bs1
                  induction bs1 with
                  | nil =>
                      intro bs2 idx0 lb0 smStart tgStart G0 GP0 st1 hc _
                      simp only [checkBindingsCF, Option.some.injEq] at hc; subst hc
                      simp [Lower.lowerBindingsP]
                  | cons b0 br ih =>
                      intro bs2 idx0 lb0 smStart tgStart G0 GP0 st1 hc hnf
                      rcases b0 with ⟨n0, v0, l0⟩
                      unfold checkBindingsCF at hc
                      unfold checkNoForeignPHVal.checkNoForeignPHBindings at hnf
                      simp only [Bool.and_eq_true] at hnf
                      cases hcv : checkValueCF p.methods propsDep paramNames Lower.defaultInlineBudget idx0
                              lastUses [] lb0 constInts rawSlots false arrayElems smStart tgStart G0 GP0 n0 v0 with
                      | none => simp [hcv] at hc
                      | some stMid0 =>
                          simp only [hcv] at hc
                          have ⟨hSm0D, hLb0D⟩ := lowerValueP_sm_eq_of_checkCF p.methods propsDep paramNames
                            Lower.defaultInlineBudget idx0 lastUses [] lb0 constInts rawSlots false arrayElems
                            smStart tgStart G0 GP0 n0 v0 stMid0 false none hcv
                          have hNoGss := valueHasGetStateScript_eq_false_of_checkCF p.methods propsDep paramNames
                            Lower.defaultInlineBudget idx0 lastUses [] lb0 constInts rawSlots false arrayElems
                            smStart tgStart G0 GP0 n0 false none v0 stMid0 hcv
                          simp only [hNoGss, Bool.false_eq_true, ↓reduceIte] at hnf
                          have hValSub := (lowerBindingsP_bindReadonlyCtor_eq_subst p.methods p.properties normArgs Lower.defaultInlineBudget).1
                            idx0 lastUses [] lb0 constInts smStart n0 v0 rawSlots false arrayElems [] false none hnf.1
                          have hSm0 : (Lower.lowerValueP p.methods p.properties Lower.defaultInlineBudget idx0
                              lastUses [] lb0 constInts smStart n0 v0 rawSlots false arrayElems [] false none).2 = (stMid0.sm, stMid0.lb) := by
                            have hEq2 := hValSub.2
                            rw [← hEq2]; exact Prod.ext hSm0D hLb0D
                          have hSm0F : (Lower.lowerValueP p.methods p.properties Lower.defaultInlineBudget idx0
                              lastUses [] lb0 constInts smStart n0 v0 rawSlots false arrayElems [] false none).2.1 = stMid0.sm := congrArg Prod.fst hSm0
                          have hLb0F : (Lower.lowerValueP p.methods p.properties Lower.defaultInlineBudget idx0
                              lastUses [] lb0 constInts smStart n0 v0 rawSlots false arrayElems [] false none).2.2 = stMid0.lb := congrArg Prod.snd hSm0
                          have hNFRest : checkNoForeignPHVal.checkNoForeignPHBindings p.methods p.properties
                              Lower.defaultInlineBudget (idx0 + 1) lastUses [] stMid0.lb constInts stMid0.sm br rawSlots false arrayElems [] false none false = true := by
                            have h1 := hnf.2
                            rw [hSm0F, hLb0F] at h1; exact h1
                          simp only [List.cons_append, List.length_cons]
                          rw [Lower.lowerBindingsP, Lower.lowerBindingsP]
                          simp only [hNoGss, Bool.false_eq_true, ↓reduceIte]
                          rw [hSm0F, hLb0F, ih bs2 (idx0 + 1) stMid0.lb stMid0.sm stMid0.tags stMid0.Γ stMid0.ΓP st1 hc hNFRest]
                          simp [Nat.add_assoc, Nat.add_comm 1, List.append_assoc]
                have hLower2Tpl : ∀ sm' lb',
                    Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                      idxW lastUses [] lb' constInts sm'
                      [⟨bnW, .call "verifyWOTSPlus" [mRef, sRef, pkRef], locW⟩,
                       ⟨bnA, .assert bnW, locA⟩]
                      rawSlots false arrayElems =
                    (let (wOps, wSm, lb1) := Lower.lowerValueP p.methods p.properties
                       Lower.defaultInlineBudget idxW lastUses [] lb' constInts sm'
                       bnW (.call "verifyWOTSPlus" [mRef, sRef, pkRef]) rawSlots false arrayElems
                     let (aOps, aSm, _) := Lower.lowerValueP p.methods p.properties
                       Lower.defaultInlineBudget (idxW + 1) lastUses [] lb1 constInts wSm
                       bnA (.assert bnW) rawSlots false arrayElems
                     (wOps ++ aOps, aSm)) := by
                  intro sm' lb'
                  rw [Lower.lowerBindingsP]; simp only [Lower.valueHasGetStateScript, Bool.false_eq_true, ↓reduceIte]
                  rw [Lower.lowerBindingsP]; simp only [Lower.valueHasGetStateScript, Bool.false_eq_true, ↓reduceIte]
                  rw [Lower.lowerBindingsP]; simp
                have hWotsLow := lowerValueP_call_verifyWOTSPlus_pc p.methods p.properties
                  Lower.defaultInlineBudget idxW lastUses [] stPre.lb constInts stPre.sm
                  bnW mRef sRef pkRef rawSlots false arrayElems
                have hWotsSm : (Lower.lowerVerifyWotsPlusOpsLive stPre.sm bnW mRef sRef pkRef idxW lastUses []).2 = [some bnW] := by
                  unfold Lower.lowerVerifyWotsPlusOpsLive
                  change (p2.2.popN 3).push bnW = [some bnW]; rw [hPop3Nil]; rfl
                have hAssertLow :
                    Lower.lowerValueP p.methods p.properties Lower.defaultInlineBudget
                      (idxW + 1) lastUses [] stPre.lb constInts [some bnW]
                      bnA (.assert bnW) rawSlots false arrayElems =
                    ([.opcode "OP_VERIFY"], [], stPre.lb) := by
                  rw [lowerValueP_assert]
                  simp [Lower.loadRefLive, Lower.listContains, hLastUseBnW,
                    Lower.bringToTop, StackMap.depth?, StackMap.popN]
                have hRawEqTpl :
                    Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                      0 lastUses [] localBindings constInts sm0 m.body rawSlots false arrayElems =
                    ((preLowerTpl ++ wotsPlusBodyOpsTail) ++ [.opcode "OP_VERIFY"], []) := by
                  have hArg := congrArg
                    (fun bs => Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                      0 lastUses [] localBindings constInts sm0 bs rawSlots false arrayElems)
                    hBodyEq
                  dsimp only at hArg
                  rw [hArg, hApp2Tpl prefixBs _ 0 localBindings sm0 tags0 Γ0 Γ0 stPre hPrefDep hNoForeign]
                  dsimp only
                  rw [Nat.zero_add, hLower2Tpl, hWotsLow]; dsimp only
                  rw [hWotsSm, hAssertLow]; dsimp only
                  unfold Lower.lowerVerifyWotsPlusOpsLive
                  rw [wotsPlusBodyOps_eq_rot_cons_tail]
                  simp [preLowerTpl, rPrefTpl, p0, p1, p2, allArgs, List.append_assoc]
                have hEndsAssert : Lower.bodyEndsInAssert m.body = true := by
                  rw [hBodyEq]
                  induction prefixBs with
                  | nil => rfl
                  | cons x xs ih =>
                      cases xs with
                      | nil => rcases x with ⟨_, xv, _⟩; cases xv <;> simp [Lower.bodyEndsInAssert]
                      | cons y ys => simpa [Lower.bodyEndsInAssert] using ih
                have hLoweredEqTpl : (Lower.lowerMethod p.methods p.properties m).ops =
                    preLowerTpl ++ wotsPlusBodyOpsTail := by
                  rw [Lower.lowerMethod_of_noShadow p.methods p.properties m hShad]
                  unfold Lower.lowerMethodCore
                  simp only [hPub, hPre, hEndIf, hEndsAssert, Bool.and_true, Bool.true_and,
                    Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                  have hRaw' :
                      Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                        0 (Lower.extendLastUsesForHelpers p.methods p.properties m.body (Lower.computeLastUses m.body)) [] (m.body.map (·.name))
                        (Lower.collectConstInts m.body) (m.params.map (fun x => some x.name)).reverse
                        m.body (Lower.collectRawSlots m.body) false (Lower.arrayElemsOf m.body) =
                      ((preLowerTpl ++ wotsPlusBodyOpsTail) ++ [.opcode "OP_VERIFY"], []) := hRawEqTpl
                  rw [hRaw']
                  have hLastOp : ((preLowerTpl ++ wotsPlusBodyOpsTail) ++ [StackOp.opcode "OP_VERIFY"]).getLast? =
                      some (StackOp.opcode "OP_VERIFY") := List.getLast?_concat
                  have hDropLastOp : ((preLowerTpl ++ wotsPlusBodyOpsTail) ++ [StackOp.opcode "OP_VERIFY"]).dropLast =
                      preLowerTpl ++ wotsPlusBodyOpsTail := by
                    rw [List.dropLast_append_of_ne_nil (by simp)]; simp
                  dsimp only
                  rw [hLastOp, hDropLastOp]; simp
                -- 4. Peephole split + placeholder splicing!
                have hFinalEq : Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops =
                    preFinalTpl ++ wotsPlusBodyOpsTail := by
                  rw [hLoweredEqTpl, peepholeMethodOps_append_wotsPlusBodyOpsTail]
                have hSlotsFull : allPlaceholdersInReadonlySlots p.properties (preFinalTpl ++ wotsPlusBodyOpsTail) = true :=
                  allPlaceholdersInReadonlySlots_append_pc p.properties preFinalTpl wotsPlusBodyOpsTail
                    hSlotsPre (allPlaceholdersInReadonlySlots_of_noPH p.properties wotsPlusBodyOpsTail hasPlaceholderOps_wotsPlusBodyOpsTail)
                have hMinFull : opsMinimalSafe (preFinalTpl ++ wotsPlusBodyOpsTail) = true :=
                  opsMinimalSafe_append_pc hMinPre opsMinimalSafe_wotsPlusBodyOpsTail
                have hSpliceEq :
                    spliceConstructorSlots (opsToTemplatePartsTree (preFinalTpl ++ wotsPlusBodyOpsTail)) ctorArgs =
                    spliceConstructorSlots (opsToTemplatePartsTree (preFinalTpl ++ wotsPlusBodyOpsTail)) normArgs :=
                  spliceConstructorSlots_congr_on_slots p.properties ctorArgs normArgs
                    (preFinalTpl ++ wotsPlusBodyOpsTail)
                    (fun i pr hGet hRo => (normalizeReadonlyCtorArgs_eq_on_readonly p.properties ctorArgs i pr hGet hRo).symm)
                    hSlotsFull
                have hTailSub : substitutePlaceholdersTree normArgs wotsPlusBodyOpsTail = wotsPlusBodyOpsTail :=
                  substitutePlaceholdersTree_eq_self normArgs wotsPlusBodyOpsTail hasPlaceholderOps_wotsPlusBodyOpsTail
                have hBytesEq :
                    ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree (preFinalTpl ++ wotsPlusBodyOpsTail)) ctorArgs).toArray =
                    Emit.emitOpsFast (substitutePlaceholdersTree normArgs preFinalTpl ++ wotsPlusBodyOpsTail) := by
                  rw [hSpliceEq, spliceConstructorSlots_tree_eq_directEmitFast,
                      substitutePlaceholdersTree_append, hTailSub]
                  apply ByteArray.ext; simp [Parse.ByteArray.toList_eq_data_toList]
                -- 5. Emit/Parse split on `substitutePlaceholdersTree normArgs preFinalTpl ++ wotsPlusBodyOpsTail`.
                have hEmitSub : compEmittableOpsExt (substitutePlaceholdersTree normArgs preFinalTpl) = true :=
                  compEmittableOpsExt_subst normArgs (normalizeReadonlyCtorArgs_emittable p.properties ctorArgs hValid)
                    preFinalTpl hEmitPre
                obtain ⟨tagsMid, altMid, hCanSub, hTagsEx, hAltEx⟩ :=
                  checkWotsCanonExactAllTags_sound p.properties preFinalTpl m.params.length ctorArgs hValid hCanonPre
                have hLen0 : initialStack.stack.length = m.params.length := by rw [hInv.lenEq]; simp
                have hParseEquiv :
                    stackResultEquiv
                      (Pipeline.Soundness.runParsedBytes
                        (Emit.emitOpsFast (substitutePlaceholdersTree normArgs preFinalTpl ++ wotsPlusBodyOpsTail))
                        initialStack)
                      (runOps (substitutePlaceholdersTree normArgs preFinalTpl ++ wotsPlusBodyOpsTail) initialStack) :=
                  runParsedBytes_emitOpsFast_append_wotsPlusBodyOpsTail
                    (substitutePlaceholdersTree normArgs preFinalTpl) m.params.length tagsMid altMid
                    hEmitSub hCanSub hTagsEx hAltEx initialStack hLen0 hAlt0
                -- 6. Parametric peephole soundness on `preLowerTpl`.
                have hMatch0 := wotsStackMatchesTypes_of_entry_pc m.params Γ0 initialAnf initialStack hΓ0 hDistM hInv hT
                have hPeepSub :
                    runOps (substitutePlaceholdersTree normArgs preFinalTpl) initialStack =
                    runOps (substitutePlaceholdersTree normArgs preLowerTpl) initialStack :=
                  peepholeMethodOps_subst_runOps_eq_of_paramOK (ctorValTypeAt p.properties) normArgs
                    preLowerTpl (Γ0.map Prod.snd).reverse initialStack
                    (normalizeReadonlyCtorArgs_hasType p.properties ctorArgs hValid)
                    hPeepOK hMatch0 hAlt0
                -- 7. Lowering equivalence: `substitutePlaceholdersTree normArgs preLowerTpl = rPrefDep.1 ++ p0.1 ++ p1.1 ++ p2.1 ++ [.rot]`.
                have hPreSubEq :
                    substitutePlaceholdersTree normArgs preLowerTpl =
                    rPrefDep.1 ++ p0.1 ++ p1.1 ++ p2.1 ++ [.rot] := by
                  unfold preLowerTpl
                  simp only [substitutePlaceholdersTree_append, hPrefSub.1,
                    substitutePlaceholdersTree_eq_self normArgs p0.1 (loadRefOperand_noPH_pc _ _ _ _ _ _),
                    substitutePlaceholdersTree_eq_self normArgs p1.1 (loadRefOperand_noPH_pc _ _ _ _ _ _),
                    substitutePlaceholdersTree_eq_self normArgs p2.1 (loadRefOperand_noPH_pc _ _ _ _ _ _)]
                  rfl
                -- 8. Prefix simulation + `load_three_operands_live` + `wotsPlusBodyOps_scriptAccepts_eq_anyMeta`!
                have hPropsNorm : PropsMatch propsDep initialAnf := by
                  change PropsMatch (bindReadonlyCtorProps p.properties (normalizeReadonlyCtorArgs p.properties ctorArgs)) initialAnf
                  rw [bindReadonlyCtorProps_congr_normalize p.properties ctorArgs hDistinctProps]; exact hProps
                have hP0 : TypedParams Γ0 initialAnf :=
                  typedParams_of_entry hT hParams (initialParamTypes?_mem_pc hΓ0)
                have ⟨_, hSimRes0⟩ := sim_bindingsCF p.methods propsDep paramNames
                  Lower.defaultInlineBudget 0 lastUses [] localBindings constInts rawSlots false arrayElems
                  sm0 tags0 Γ0 Γ0 prefixBs stPre initialAnf initialStack false none false
                  (stackInv_to_live hInv) hT hP0 hPropsNorm hParams hPrefDep
                have hPrefD1 : ANF.Eval.callDepth1Bindings p.methods prefixBs = true := by
                  have hAllD1 : ANF.Eval.callDepth1Bindings p.methods (prefixBs ++ [⟨bnW, .call "verifyWOTSPlus" [mRef, sRef, pkRef], locW⟩, ⟨bnA, .assert bnW, locA⟩]) = true := by
                    rwa [← hBodyEq]
                  have hApp : ∀ xs ys, ANF.Eval.callDepth1Bindings p.methods (xs ++ ys) = true → ANF.Eval.callDepth1Bindings p.methods xs = true := by
                    intro xs; induction xs with
                    | nil => intro _ _; rfl
                    | cons b bs ih =>
                        intro ys h; rcases b with ⟨_, bv, _⟩
                        simp only [List.cons_append, ANF.Eval.callDepth1Bindings, Bool.and_eq_true] at h ⊢
                        exact ⟨h.1, ih ys h.2⟩
                  exact hApp prefixBs _ hAllD1
                have hSimRes : SimOutcomeCF propsDep paramNames stPre initialStack
                    (ANF.Eval.evalBindingsP p.methods initialAnf prefixBs)
                    (runOps rPrefDep.1 initialStack) := by
                  have hEq : ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf prefixBs =
                      ANF.Eval.evalBindingsP p.methods initialAnf prefixBs :=
                    ANF.Eval.evalBindingsPFuel_eq_evalBindingsP (Lower.defaultInlineBudget - 1) p.methods initialAnf prefixBs hPrefD1
                  rwa [hEq] at hSimRes0
                have hLowAcc : acceptAgrees
                    (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
                    (runOps ((rPrefDep.1 ++ p0.1 ++ p1.1 ++ p2.1 ++ [.rot]) ++ wotsPlusBodyOpsTail) initialStack) := by
                  have hBodyEval :
                      ANF.Eval.evalBindingsP p.methods initialAnf m.body =
                      (do let s1 ← ANF.Eval.evalBindingsP p.methods initialAnf prefixBs
                          ANF.Eval.evalBindingsP p.methods s1
                            [⟨bnW, .call "verifyWOTSPlus" [mRef, sRef, pkRef], locW⟩,
                             ⟨bnA, .assert bnW, locA⟩]) := by
                    conv => lhs; rw [hBodyEq]
                    exact evalBindingsP_append p.methods prefixBs _ initialAnf
                  rw [hBodyEval]
                  have hOpsReassoc :
                      (rPrefDep.1 ++ p0.1 ++ p1.1 ++ p2.1 ++ [.rot]) ++ wotsPlusBodyOpsTail =
                      rPrefDep.1 ++ (p0.1 ++ (p1.1 ++ p2.1)) ++ WotsPlus.wotsPlusBodyOps := by
                    rw [wotsPlusBodyOps_eq_rot_cons_tail]; simp [List.append_assoc]
                  rw [hOpsReassoc]
                  rcases hSimRes with ⟨anf1, stk1, hAnf1, hStk1, hInv1, hT1, _, _, _, _, _, _, _⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                  · rw [hAnf1]
                    obtain ⟨vm, hResM, hMatchM⟩ := hT1 mRef .tBytes ht0
                    obtain ⟨vs, hResS, hMatchS⟩ := hT1 sRef .tBytes ht1
                    obtain ⟨vp, hResP, hMatchP⟩ := hT1 pkRef .tBytes ht2
                    rcases vm with _ | _ | msg | _ | _ <;> try exact False.elim hMatchM
                    rcases vs with _ | _ | sig | _ | _ <;> try exact False.elim hMatchS
                    rcases vp with _ | _ | pk | _ | _ <;> try exact False.elim hMatchP
                    obtain ⟨stk3, tail, hRun3, hStk3, _, _, _, _, _⟩ :=
                      load_three_operands_live hInv1 hd0 hTag0Eq hResM hResS hResP rfl hd1 hTag1Eq hd2 hTag2Eq
                    have hRunWots :
                        runOps (rPrefDep.1 ++ (p0.1 ++ (p1.1 ++ p2.1)) ++ WotsPlus.wotsPlusBodyOps) initialStack =
                        runOps WotsPlus.wotsPlusBodyOps stk3 := by
                      rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hStk1]; dsimp only; rw [hRun3]
                    unfold acceptAgrees; rw [hRunWots]
                    cases hStk3C : stk3 with
                    | mk st3 alt3 out3 pr3 pre3 =>
                        simp only [hStk3C] at hStk3; subst hStk3
                        rw [wotsPlusBodyOps_scriptAccepts_eq_anyMeta hSha32 msg sig pk tail alt3 out3 pr3 pre3]
                        simp only [Bind.bind, Except.bind]
                        rw [ANF.Eval.evalBindingsP.eq_2, evalValueP_call]
                        have hCallW : ANF.Eval.callBuiltin? "verifyWOTSPlus" [.vBytes msg, .vBytes sig, .vBytes pk] anf1.txCtx =
                            .ok (some (.vBool (Crypto.WotsPlusSpec.verifyWOTSPlus ANF.Eval.Crypto.sha256 msg sig pk))) := rfl
                        simp only [List.mapM, List.mapM.loop, List.reverse_cons, List.reverse_nil,
                          List.nil_append, List.cons_append, ANF.Eval.lookupRef, hResM, hResS, hResP, hCallW,
                          Bind.bind, Except.bind, Pure.pure, Except.pure]
                        rw [ANF.Eval.evalBindingsP.eq_2, evalValueP_assert]
                        have hResW :
                            (anf1.addBinding bnW (.vBool (Crypto.WotsPlusSpec.verifyWOTSPlus ANF.Eval.Crypto.sha256 msg sig pk))).resolveRef bnW =
                              some (.vBool (Crypto.WotsPlusSpec.verifyWOTSPlus ANF.Eval.Crypto.sha256 msg sig pk)) := by
                          unfold ANF.Eval.State.resolveRef
                          rw [ANF.Eval.State.shadowedIters_contains_addBinding_self]
                          simp [ANF.Eval.State.addBinding, ANF.Eval.State.lookupBinding]
                        simp only [ANF.Eval.lookupRef, hResW]
                        cases hVerW : Crypto.WotsPlusSpec.verifyWOTSPlus ANF.Eval.Crypto.sha256 msg sig pk with
                        | true =>
                            simp only [Bind.bind, Except.bind, Pure.pure, Except.pure]
                            rw [ANF.Eval.evalBindingsP.eq_1]; simp [Except.toOption]
                        | false => simp [Bind.bind, Except.bind, Except.toOption]
                  · unfold acceptAgrees; rw [hAnfErr]
                    have hRunErr : runOps (rPrefDep.1 ++ (p0.1 ++ (p1.1 ++ p2.1)) ++ WotsPlus.wotsPlusBodyOps) initialStack = .error e2 := by
                      rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hStkErr]
                    rw [hRunErr]; simp [Bind.bind, Except.bind, Except.toOption]
                -- 9. Combine all layers!
                dsimp only
                rw [hFinalEq]
                refine ⟨?_, ?_⟩
                · rw [hBytesEq]
                  have hAccEq : scriptAccepts
                      (Pipeline.Soundness.runParsedBytes
                        (Emit.emitOpsFast (substitutePlaceholdersTree normArgs preFinalTpl ++ wotsPlusBodyOpsTail))
                        initialStack) =
                      scriptAccepts (runOps (substitutePlaceholdersTree normArgs preFinalTpl ++ wotsPlusBodyOpsTail) initialStack) := by
                    cases h1 : Pipeline.Soundness.runParsedBytes
                        (Emit.emitOpsFast (substitutePlaceholdersTree normArgs preFinalTpl ++ wotsPlusBodyOpsTail)) initialStack <;>
                    cases h2 : runOps (substitutePlaceholdersTree normArgs preFinalTpl ++ wotsPlusBodyOpsTail) initialStack <;>
                    simp [h1, h2, stackResultEquiv, scriptAccepts] at hParseEquiv ⊢
                    subst hParseEquiv; rfl
                  unfold acceptAgrees at hLowAcc ⊢
                  rw [hAccEq, Stack.Eval.runOps_append, hPeepSub, hPreSubEq, ← Stack.Eval.runOps_append]
                  exact hLowAcc
                · rw [hSpliceEq]
                  exact spliceConstructorSlots_tree_minimalData (preFinalTpl ++ wotsPlusBodyOpsTail) normArgs hMinFull
                    (normalizeReadonlyCtorArgs_minimalSafe p.properties ctorArgs hValid)

/-! ## Section 2 (Wave 90b): Fold-ON Universal `parametric-ctor` Capstones -/

private theorem acceptAgrees_of_isSome_eq_pc {a1 a2 : EvalResult ANF.Eval.State} {r : EvalResult StackState}
    (hEq : a1.toOption.isSome = a2.toOption.isSome)
    (hAcc : acceptAgrees a2 r) :
    acceptAgrees a1 r := by
  unfold acceptAgrees at hAcc ⊢
  rw [hEq]; exact hAcc

/-- **Wave 90b Capstone 1: Fold-ON Single-Method Depth-1 Parametric Constructor-Template Soundness.** -/
theorem parametricCtor_foldOn_cf_splice_acceptAgrees
    (p : ANFProgram) (m mFold : ANFMethod)
    (ctorArgs : Nat → PushVal)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : parametricCtorCFVerifiedB (foldConstantsAndPrune p) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hPubF : (foldConstantsAndPrune p).methods.filter (·.isPublic) = [mFold])
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    let pFold := foldConstantsAndPrune p
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod pFold.methods pFold.properties mFold).ops
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs) = true := by
  obtain ⟨mFold', hPubF', _, hParamsEq, _, hMFold⟩ :=
    foldConstantsAndPrune_single_public p m hPrune hPub
  rw [hPubF] at hPubF'; injection hPubF' with hEqM; subst hEqM
  have hBase := parametricCtor_cf_splice_acceptAgrees
    (foldConstantsAndPrune p) mFold ctorArgs Γ0 initialAnf initialStack
    hVer hPubF (by rw [foldConstantsAndPrune_properties]; exact hValid)
    (by rw [hParamsEq]; exact hΓ0) (by rw [hParamsEq]; exact hInv) hAlt0 hT
    (by rw [foldConstantsAndPrune_properties]; exact hProps) (by rw [hParamsEq]; exact hParams)
  exact ⟨acceptAgrees_of_isSome_eq_pc
    (evalBindingsP_foldConstantsAndPrune_isSome_eq p m mFold initialAnf hPrune hMFold) hBase.1, hBase.2⟩

/-- **Wave 90b Capstone 2: Fold-ON Single-Method Nested-Call Parametric Constructor-Template Soundness.** -/
theorem parametricCtor_foldOn_cf_nestedCall_splice_acceptAgrees
    (p : ANFProgram) (m mFold : ANFMethod)
    (ctorArgs : Nat → PushVal)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : parametricCtorCFFuelVerifiedB (foldConstantsAndPrune p) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hPubF : (foldConstantsAndPrune p).methods.filter (·.isPublic) = [mFold])
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    let pFold := foldConstantsAndPrune p
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod pFold.methods pFold.properties mFold).ops
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs) = true := by
  obtain ⟨mFold', hPubF', _, hParamsEq, _, hMFold⟩ :=
    foldConstantsAndPrune_single_public p m hPrune hPub
  rw [hPubF] at hPubF'; injection hPubF' with hEqM; subst hEqM
  have hBase := parametricCtor_cf_nestedCall_splice_acceptAgrees
    (foldConstantsAndPrune p) mFold ctorArgs Γ0 initialAnf initialStack
    hVer hPubF (by rw [foldConstantsAndPrune_properties]; exact hValid)
    (by rw [hParamsEq]; exact hΓ0) (by rw [hParamsEq]; exact hInv) hAlt0 hT
    (by rw [foldConstantsAndPrune_properties]; exact hProps) (by rw [hParamsEq]; exact hParams)
  exact ⟨acceptAgrees_of_isSome_eq_pc
    (evalBindingsPFuel_foldConstantsAndPrune_isSome_eq Lower.defaultInlineBudget p m mFold initialAnf hPrune hMFold)
    hBase.1, hBase.2⟩

/-- **Wave 90b Capstone 3: Fold-ON WOTS+-Tail Parametric Constructor-Template Soundness.** -/
theorem parametricCtor_foldOn_wotsTail_splice_acceptAgrees
    (hSha32 : ∀ b, (ANF.Eval.Crypto.sha256 b).size = 32)
    (p : ANFProgram) (m mFold : ANFMethod)
    (ctorArgs : Nat → PushVal)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : parametricCtorWotsTailVerifiedB (foldConstantsAndPrune p) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hPubF : (foldConstantsAndPrune p).methods.filter (·.isPublic) = [mFold])
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    let pFold := foldConstantsAndPrune p
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod pFold.methods pFold.properties mFold).ops
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs) = true := by
  obtain ⟨mFold', hPubF', _, hParamsEq, _, hMFold⟩ :=
    foldConstantsAndPrune_single_public p m hPrune hPub
  rw [hPubF] at hPubF'; injection hPubF' with hEqM; subst hEqM
  have hBase := parametricCtor_wotsTail_splice_acceptAgrees hSha32
    (foldConstantsAndPrune p) mFold ctorArgs Γ0 initialAnf initialStack
    hVer hPubF (by rw [foldConstantsAndPrune_properties]; exact hValid)
    (by rw [hParamsEq]; exact hΓ0) (by rw [hParamsEq]; exact hInv) hAlt0 hT
    (by rw [foldConstantsAndPrune_properties]; exact hProps) (by rw [hParamsEq]; exact hParams)
  exact ⟨acceptAgrees_of_isSome_eq_pc
    (evalBindingsP_foldConstantsAndPrune_isSome_eq p m mFold initialAnf hPrune hMFold) hBase.1, hBase.2⟩

/-- **Wave 90b Capstone 4: Fold-ON Multi-Method Dispatch Depth-1 Parametric Soundness.** -/
theorem parametricCtor_foldOn_dispatch_splice_acceptAgrees
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : parametricCtorDispatchVerifiedB (foldConstantsAndPrune p) = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf) :
    let pFold := foldConstantsAndPrune p
    let pubStack := (pFold.methods.filter (·.isPublic)).map (fun x =>
      let sm := Lower.lowerMethod pFold.methods pFold.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes deployedBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs) = true := by
  have hSelF : sel < ((foldConstantsAndPrune p).methods.filter (·.isPublic)).length := by
    rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel
  obtain ⟨_, hParamsEq, _, hMFold⟩ := foldConstantsAndPrune_public_getElem p hPrune sel hSel
  have hBase := parametricCtor_dispatch_splice_acceptAgrees
    (foldConstantsAndPrune p) ctorArgs sel hSelF Γ0 initialAnf initialStack
    hVer (by rw [foldConstantsAndPrune_properties]; exact hValid)
    (by rw [hParamsEq]; exact hΓ0) (by rw [hParamsEq]; exact hInv) hAlt0 hT
    (by rw [foldConstantsAndPrune_properties]; exact hProps) (by rw [hParamsEq]; exact hParams)
  exact ⟨acceptAgrees_of_isSome_eq_pc
    (evalBindingsP_foldConstantsAndPrune_isSome_eq p _ _ initialAnf hPrune hMFold) hBase.1, hBase.2⟩

/-- **Wave 90b Capstone 5: Fold-ON Multi-Method Dispatch Nested-Call Parametric Soundness.** -/
theorem parametricCtor_foldOn_dispatch_nestedCall_splice_acceptAgrees
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : parametricCtorDispatchFuelVerifiedB (foldConstantsAndPrune p) = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSel).params.map (·.name)) initialAnf) :
    let pFold := foldConstantsAndPrune p
    let pubStack := (pFold.methods.filter (·.isPublic)).map (fun x =>
      let sm := Lower.lowerMethod pFold.methods pFold.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf
        ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes deployedBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs) = true := by
  have hSelF : sel < ((foldConstantsAndPrune p).methods.filter (·.isPublic)).length := by
    rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel
  obtain ⟨_, hParamsEq, _, hMFold⟩ := foldConstantsAndPrune_public_getElem p hPrune sel hSel
  have hBase := parametricCtor_dispatch_nestedCall_splice_acceptAgrees
    (foldConstantsAndPrune p) ctorArgs sel hSelF Γ0 initialAnf initialStack
    hVer (by rw [foldConstantsAndPrune_properties]; exact hValid)
    (by rw [hParamsEq]; exact hΓ0) (by rw [hParamsEq]; exact hInv) hAlt0 hT
    (by rw [foldConstantsAndPrune_properties]; exact hProps) (by rw [hParamsEq]; exact hParams)
  exact ⟨acceptAgrees_of_isSome_eq_pc
    (evalBindingsPFuel_foldConstantsAndPrune_isSome_eq Lower.defaultInlineBudget p _ _ initialAnf hPrune hMFold)
    hBase.1, hBase.2⟩

/-- **Wave 90b Capstone 6: Fold-ON Dispatch Out-of-Range Selector Rejection.** -/
theorem parametricCtor_foldOn_dispatch_splice_invalid_selector_rejects
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Int) (hOut : sel < 0 ∨ sel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length)
    (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : parametricCtorDispatchFuelVerifiedB (foldConstantsAndPrune p) = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs) :
    let pFold := foldConstantsAndPrune p
    let pubStack := (pFold.methods.filter (·.isPublic)).map (fun x =>
      let sm := Lower.lowerMethod pFold.methods pFold.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    scriptAccepts
      (Pipeline.Soundness.runParsedBytes deployedBytes
        { initialStack with stack := .vBigint sel :: initialStack.stack }) = false := by
  have hOutF : sel < 0 ∨ sel ≥ Int.ofNat ((foldConstantsAndPrune p).methods.filter (·.isPublic)).length := by
    rw [foldConstantsAndPrune_public_length p hPrune]; exact hOut
  exact parametricCtor_dispatch_splice_invalid_selector_rejects
    (foldConstantsAndPrune p) ctorArgs sel hOutF initialStack hVer
    (by rw [foldConstantsAndPrune_properties]; exact hValid)

/-- **Wave 90b Capstone 7: Fold-ON Single-Method Stateful Depth-1 Parametric Soundness.** -/
theorem parametricCtor_foldOn_stateful_splice_acceptAgrees_lowS
    (p : ANFProgram) (m mFold : ANFMethod)
    (ctorArgs : Nat → PushVal)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : parametricCtorStatefulLowSVerifiedB (foldConstantsAndPrune p) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hPubF : (foldConstantsAndPrune p).methods.filter (·.isPublic) = [mFold])
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hSplit : splitStatefulBody mFold.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (bindReadonlyCtorProgram (foldConstantsAndPrune p) ctorArgs) mFold
      (methodUsesCodePart (foldConstantsAndPrune p).methods p.properties mFold)
      codePart Γ0 initialAnf initialStack) :
    let pFold := foldConstantsAndPrune p
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod pFold.methods pFold.properties mFold).ops
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsPS (bindReadonlyCtorProps p.properties ctorArgs)
        (methodUsesCodePart pFold.methods p.properties mFold)
        codePart p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs) = true := by
  obtain ⟨mFold', hPubF', _, hParamsEq, _, hMFold⟩ :=
    foldConstantsAndPrune_single_public p m hPrune hPub
  rw [hPubF] at hPubF'; injection hPubF' with hEqM; subst hEqM
  have hBase := parametricCtor_stateful_splice_acceptAgrees_lowS
    (foldConstantsAndPrune p) mFold ctorArgs Γ0 codePart sp initialAnf initialStack
    hVer hPubF hSplit (by rw [foldConstantsAndPrune_properties]; exact hValid)
    (by rw [hParamsEq]; exact hΓ0) hOracle hEntry
  exact ⟨acceptAgrees_of_isSome_eq_pc
    (evalBindingsPS_foldConstantsAndPrune_isSome_eq (bindReadonlyCtorProps p.properties ctorArgs)
      (methodUsesCodePart (foldConstantsAndPrune p).methods p.properties mFold)
      codePart p m mFold initialAnf hPrune hMFold) hBase.1, hBase.2⟩

/-- **Wave 90b Capstone 8: Fold-ON Single-Method Stateful Nested-Call Parametric Soundness.** -/
theorem parametricCtor_foldOn_stateful_nestedCall_splice_acceptAgrees_lowS
    (p : ANFProgram) (m mFold : ANFMethod)
    (ctorArgs : Nat → PushVal)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : parametricCtorStatefulLowSFuelVerifiedB (foldConstantsAndPrune p) = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hPubF : (foldConstantsAndPrune p).methods.filter (·.isPublic) = [mFold])
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hSplit : splitStatefulBody mFold.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (bindReadonlyCtorProgram (foldConstantsAndPrune p) ctorArgs) mFold
      (methodUsesCodePart (foldConstantsAndPrune p).methods p.properties mFold)
      codePart Γ0 initialAnf initialStack) :
    let pFold := foldConstantsAndPrune p
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod pFold.methods pFold.properties mFold).ops
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsPSFuel (bindReadonlyCtorProps p.properties ctorArgs)
        (methodUsesCodePart pFold.methods p.properties mFold)
        codePart Lower.defaultInlineBudget p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs) = true := by
  obtain ⟨mFold', hPubF', _, hParamsEq, _, hMFold⟩ :=
    foldConstantsAndPrune_single_public p m hPrune hPub
  rw [hPubF] at hPubF'; injection hPubF' with hEqM; subst hEqM
  have hBase := parametricCtor_stateful_nestedCall_splice_acceptAgrees_lowS
    (foldConstantsAndPrune p) mFold ctorArgs Γ0 codePart sp initialAnf initialStack
    hVer hPubF hSplit (by rw [foldConstantsAndPrune_properties]; exact hValid)
    (by rw [hParamsEq]; exact hΓ0) hOracle hEntry
  exact ⟨acceptAgrees_of_isSome_eq_pc
    (evalBindingsPSFuel_foldConstantsAndPrune_isSome_eq (bindReadonlyCtorProps p.properties ctorArgs)
      (methodUsesCodePart (foldConstantsAndPrune p).methods p.properties mFold)
      codePart Lower.defaultInlineBudget p m mFold initialAnf hPrune hMFold) hBase.1, hBase.2⟩

/-- **Wave 90b Capstone 9: Fold-ON Multi-Method Stateful Dispatch Depth-1 Parametric Soundness.** -/
theorem parametricCtor_foldOn_statefulDispatch_splice_acceptAgrees_lowS
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : parametricCtorStatefulDispatchLowSVerifiedB (foldConstantsAndPrune p) = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hSplit : splitStatefulBody
      (((foldConstantsAndPrune p).methods.filter (·.isPublic))[sel]'(by
        rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel)).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (bindReadonlyCtorProgram (foldConstantsAndPrune p) ctorArgs)
      (((foldConstantsAndPrune p).methods.filter (·.isPublic))[sel]'(by
        rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel))
      (methodUsesCodePart (foldConstantsAndPrune p).methods p.properties
        (((foldConstantsAndPrune p).methods.filter (·.isPublic))[sel]'(by
          rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel)))
      codePart Γ0 initialAnf initialStack) :
    let pFold := foldConstantsAndPrune p
    let pubStack := (pFold.methods.filter (·.isPublic)).map (fun x =>
      let sm := Lower.lowerMethod pFold.methods pFold.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsPS (bindReadonlyCtorProps p.properties ctorArgs)
        (methodUsesCodePart pFold.methods p.properties
          ((pFold.methods.filter (·.isPublic))[sel]'(by rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel)))
        codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes deployedBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs) = true := by
  have hSelF : sel < ((foldConstantsAndPrune p).methods.filter (·.isPublic)).length := by
    rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel
  obtain ⟨_, hParamsEq, _, hMFold⟩ := foldConstantsAndPrune_public_getElem p hPrune sel hSel
  have hBase := parametricCtor_statefulDispatch_splice_acceptAgrees_lowS
    (foldConstantsAndPrune p) ctorArgs sel hSelF Γ0 codePart sp initialAnf initialStack
    hVer (by rw [foldConstantsAndPrune_properties]; exact hValid) hSplit
    (by rw [hParamsEq]; exact hΓ0) hOracle hEntry
  exact ⟨acceptAgrees_of_isSome_eq_pc
    (evalBindingsPS_foldConstantsAndPrune_isSome_eq (bindReadonlyCtorProps p.properties ctorArgs)
      _ codePart p _ _ initialAnf hPrune hMFold) hBase.1, hBase.2⟩

/-- **Wave 90b Capstone 10: Fold-ON Multi-Method Stateful Dispatch Nested-Call Parametric Soundness.** -/
theorem parametricCtor_foldOn_statefulDispatch_nestedCall_splice_acceptAgrees_lowS
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : parametricCtorStatefulDispatchLowSFuelVerifiedB (foldConstantsAndPrune p) = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hSplit : splitStatefulBody
      (((foldConstantsAndPrune p).methods.filter (·.isPublic))[sel]'(by
        rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel)).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (bindReadonlyCtorProgram (foldConstantsAndPrune p) ctorArgs)
      (((foldConstantsAndPrune p).methods.filter (·.isPublic))[sel]'(by
        rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel))
      (methodUsesCodePart (foldConstantsAndPrune p).methods p.properties
        (((foldConstantsAndPrune p).methods.filter (·.isPublic))[sel]'(by
          rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel)))
      codePart Γ0 initialAnf initialStack) :
    let pFold := foldConstantsAndPrune p
    let pubStack := (pFold.methods.filter (·.isPublic)).map (fun x =>
      let sm := Lower.lowerMethod pFold.methods pFold.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsPSFuel (bindReadonlyCtorProps p.properties ctorArgs)
        (methodUsesCodePart pFold.methods p.properties
          ((pFold.methods.filter (·.isPublic))[sel]'(by rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel)))
        codePart Lower.defaultInlineBudget p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (Pipeline.Soundness.runParsedBytes deployedBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs) = true := by
  have hSelF : sel < ((foldConstantsAndPrune p).methods.filter (·.isPublic)).length := by
    rw [foldConstantsAndPrune_public_length p hPrune]; exact hSel
  obtain ⟨_, hParamsEq, _, hMFold⟩ := foldConstantsAndPrune_public_getElem p hPrune sel hSel
  have hBase := parametricCtor_statefulDispatch_nestedCall_splice_acceptAgrees_lowS
    (foldConstantsAndPrune p) ctorArgs sel hSelF Γ0 codePart sp initialAnf initialStack
    hVer (by rw [foldConstantsAndPrune_properties]; exact hValid) hSplit
    (by rw [hParamsEq]; exact hΓ0) hOracle hEntry
  exact ⟨acceptAgrees_of_isSome_eq_pc
    (evalBindingsPSFuel_foldConstantsAndPrune_isSome_eq (bindReadonlyCtorProps p.properties ctorArgs)
      _ codePart Lower.defaultInlineBudget p _ _ initialAnf hPrune hMFold) hBase.1, hBase.2⟩

/-- **Wave 90b Capstone 11: Fold-ON Multi-Method Stateful Dispatch Out-of-Range Selector Rejection.** -/
theorem parametricCtor_foldOn_statefulDispatch_splice_invalid_selector_rejects
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Int) (hOut : sel < 0 ∨ sel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length)
    (initialStack : StackState)
    (hPrune : checkFoldPruneSafeB p = true)
    (hVer : parametricCtorStatefulDispatchLowSFuelVerifiedB (foldConstantsAndPrune p) = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs) :
    let pFold := foldConstantsAndPrune p
    let pubStack := (pFold.methods.filter (·.isPublic)).map (fun x =>
      let sm := Lower.lowerMethod pFold.methods pFold.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    scriptAccepts
      (Pipeline.Soundness.runParsedBytes deployedBytes
        { initialStack with stack := .vBigint sel :: initialStack.stack }) = false := by
  have hOutF : sel < 0 ∨ sel ≥ Int.ofNat ((foldConstantsAndPrune p).methods.filter (·.isPublic)).length := by
    rw [foldConstantsAndPrune_public_length p hPrune]; exact hOut
  exact parametricCtor_statefulDispatch_splice_invalid_selector_rejects
    (foldConstantsAndPrune p) ctorArgs sel hOutF initialStack hVer
    (by rw [foldConstantsAndPrune_properties]; exact hValid)

/-! ## Section 3 (Wave 90c): Universal `SCRIPT_VERIFY_CLEANSTACK` & Post-Genesis `OP_RETURN` Composition -/

/-- Lattice ordering on abstract `CleanStackParsed` slots: `none` is top (`SlotLe a none`). -/
def SlotLe : Option Nat → Option Nat → Prop
  | _, none => True
  | some a, some b => a = b
  | none, some _ => False

def SlotsLe : List (Option Nat) → List (Option Nat) → Prop
  | [], [] => True
  | a :: as, b :: bs => SlotLe a b ∧ SlotsLe as bs
  | _, _ => False

private theorem slotLe_refl : ∀ a, SlotLe a a
  | none => trivial
  | some _ => rfl

private theorem slotsLe_refl : ∀ xs, SlotsLe xs xs
  | [] => trivial
  | x :: xs => ⟨slotLe_refl x, slotsLe_refl xs⟩

private theorem slotsLe_length : ∀ {xs ys : List (Option Nat)}, SlotsLe xs ys → xs.length = ys.length
  | [], [], _ => rfl
  | _ :: _, _ :: _, ⟨_, hT⟩ => congrArg Nat.succ (slotsLe_length hT)
  | [], _ :: _, h => False.elim h
  | _ :: _, [], h => False.elim h

private theorem slotsLe_getElemBang : ∀ {xs ys : List (Option Nat)} (d : Nat),
    d < ys.length → SlotsLe xs ys → SlotLe xs[d]! ys[d]!
  | [], [], _, hLt, _ => by simp at hLt
  | _ :: _, _ :: _, 0, _, ⟨hH, _⟩ => hH
  | _ :: _, _ :: _, d + 1, hLt, ⟨_, hT⟩ => slotsLe_getElemBang d (by simp at hLt; omega) hT
  | [], _ :: _, _, _, h => False.elim h
  | _ :: _, [], _, _, h => False.elim h

private theorem slotsLe_eraseIdx : ∀ {xs ys : List (Option Nat)} (d : Nat),
    SlotsLe xs ys → SlotsLe (xs.eraseIdx d) (ys.eraseIdx d)
  | [], [], _, _ => trivial
  | _ :: _, _ :: _, 0, ⟨_, hT⟩ => hT
  | _ :: _, _ :: _, d + 1, ⟨hH, hT⟩ => ⟨hH, slotsLe_eraseIdx d hT⟩
  | [], _ :: _, _, h => False.elim h
  | _ :: _, [], _, h => False.elim h

private theorem slotsLe_drop : ∀ (n : Nat) {xs ys : List (Option Nat)},
    SlotsLe xs ys → SlotsLe (xs.drop n) (ys.drop n)
  | 0, _, _, h => h
  | _ + 1, [], [], _ => trivial
  | n + 1, _ :: _, _ :: _, ⟨_, hT⟩ => slotsLe_drop n hT
  | _ + 1, [], _ :: _, h => False.elim h
  | _ + 1, _ :: _, [], h => False.elim h

private theorem slotLe_joinSlot {a1 a2 b1 b2 : Option Nat}
    (ha : SlotLe a1 a2) (hb : SlotLe b1 b2) :
    SlotLe (joinSlot a1 b1) (joinSlot a2 b2) := by
  cases a1 <;> cases a2 <;> cases b1 <;> cases b2 <;> simp [SlotLe, joinSlot] at ha hb ⊢
  · subst ha; subst hb
    exact slotLe_refl (if _ = _ then some _ else none)

private theorem slotsLe_joinSlots :
    ∀ {xs1 xs2 ys1 ys2 out2 : List (Option Nat)},
      SlotsLe xs1 xs2 → SlotsLe ys1 ys2 → joinSlots xs2 ys2 = some out2 →
      ∃ out1, joinSlots xs1 ys1 = some out1 ∧ SlotsLe out1 out2
  | [], [], [], [], out2, _, _, hJ => by
      simp [joinSlots] at hJ; subst hJ; exact ⟨[], rfl, trivial⟩
  | a1 :: r1, a2 :: r2, b1 :: s1, b2 :: s2, out2, ⟨ha, hr⟩, ⟨hb, hs⟩, hJ => by
      simp only [joinSlots] at hJ
      cases hRest : joinSlots r2 s2 with
      | none => rw [hRest] at hJ; cases hJ
      | some o2 =>
          rw [hRest] at hJ; injection hJ with hEq; subst hEq
          obtain ⟨o1, hJ1, hLe1⟩ := slotsLe_joinSlots hr hs hRest
          exact ⟨joinSlot a1 b1 :: o1, by simp [joinSlots, hJ1], ⟨slotLe_joinSlot ha hb, hLe1⟩⟩
  | [], _ :: _, _, _, _, h, _, _ => False.elim h
  | _ :: _, [], _, _, _, h, _, _ => False.elim h
  | _, _, [], _ :: _, _, _, h, _ => False.elim h
  | _, _, _ :: _, [], _, _, h, _ => False.elim h
  | [], [], _ :: _, _ :: _, _, _, _, hJ => by cases hJ
  | _ :: _, _ :: _, [], [], _, _, _, hJ => by cases hJ

private theorem stepShapeOpcode_mono (code : String) (stk1 stk2 stk2' : List (Option Nat))
    (alt alt' : Nat) (hLe : SlotsLe stk1 stk2)
    (hStep : stepShapeOpcode code stk2 alt = some (stk2', alt')) :
    ∃ stk1', stepShapeOpcode code stk1 alt = some (stk1', alt') ∧ SlotsLe stk1' stk2' := by
  unfold stepShapeOpcode at hStep ⊢
  cases hLit : pushLitSlot? code with
  | some slot =>
      rw [hLit] at hStep; injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
      exact ⟨slot :: stk1, rfl, ⟨slotLe_refl slot, hLe⟩⟩
  | none =>
      rw [hLit] at hStep; dsimp only at hStep ⊢
      cases hU : isUnary11Op code with
      | true =>
        simp only [hU, ↓reduceIte] at hStep ⊢
        cases stk2 with
        | nil => cases hStep
        | cons _ r2 =>
            cases stk1 with | nil => exact False.elim hLe | cons _ r1 =>
            injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
            exact ⟨none :: r1, rfl, ⟨trivial, hLe.2⟩⟩
      | false =>
        simp only [hU, Bool.false_eq_true, ↓reduceIte] at hStep ⊢
        cases hB : isBinary21Op code with
        | true =>
          simp only [hB, ↓reduceIte] at hStep ⊢
          cases stk2 with | nil => cases hStep | cons _ r2 =>
          cases r2 with | nil => cases hStep | cons _ r2' =>
          cases stk1 with | nil => exact False.elim hLe | cons _ r1 =>
          cases r1 with | nil => exact False.elim hLe.2 | cons _ r1' =>
          injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
          exact ⟨none :: r1', rfl, ⟨trivial, hLe.2.2⟩⟩
        | false =>
          simp only [hB, Bool.false_eq_true, ↓reduceIte] at hStep ⊢
          cases hV : isVerify20Op code with
          | true =>
            simp only [hV, ↓reduceIte] at hStep ⊢
            cases stk2 with | nil => cases hStep | cons _ r2 =>
            cases r2 with | nil => cases hStep | cons _ r2' =>
            cases stk1 with | nil => exact False.elim hLe | cons _ r1 =>
            cases r1 with | nil => exact False.elim hLe.2 | cons _ r1' =>
            injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
            exact ⟨r1', rfl, hLe.2.2⟩
          | false =>
            simp only [hV, Bool.false_eq_true, ↓reduceIte] at hStep ⊢
            split at hStep
            -- OP_DUP
            · cases stk2 with | nil => cases hStep | cons a2 r2 =>
              cases stk1 with | nil => exact False.elim hLe | cons a1 r1 =>
              injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨a1 :: a1 :: r1, rfl, ⟨hLe.1, hLe.1, hLe.2⟩⟩
            -- OP_SWAP
            · cases stk2 with | nil => cases hStep | cons a2 r2 =>
              cases r2 with | nil => cases hStep | cons b2 r2' =>
              cases stk1 with | nil => exact False.elim hLe | cons a1 r1 =>
              cases r1 with | nil => exact False.elim hLe.2 | cons b1 r1' =>
              injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨b1 :: a1 :: r1', rfl, ⟨hLe.2.1, hLe.1, hLe.2.2⟩⟩
            -- OP_DROP
            · cases stk2 with | nil => cases hStep | cons _ r2 =>
              cases stk1 with | nil => exact False.elim hLe | cons _ r1 =>
              injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨r1, rfl, hLe.2⟩
            -- OP_NIP
            · cases stk2 with | nil => cases hStep | cons a2 r2 =>
              cases r2 with | nil => cases hStep | cons _ r2' =>
              cases stk1 with | nil => exact False.elim hLe | cons a1 r1 =>
              cases r1 with | nil => exact False.elim hLe.2 | cons _ r1' =>
              injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨a1 :: r1', rfl, ⟨hLe.1, hLe.2.2⟩⟩
            -- OP_OVER
            · cases stk2 with | nil => cases hStep | cons a2 r2 =>
              cases r2 with | nil => cases hStep | cons b2 r2' =>
              cases stk1 with | nil => exact False.elim hLe | cons a1 r1 =>
              cases r1 with | nil => exact False.elim hLe.2 | cons b1 r1' =>
              injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨b1 :: a1 :: b1 :: r1', rfl, ⟨hLe.2.1, hLe.1, hLe.2.1, hLe.2.2⟩⟩
            -- OP_ROT
            · cases stk2 with | nil => cases hStep | cons a2 r2 =>
              cases r2 with | nil => cases hStep | cons b2 r2' =>
              cases r2' with | nil => cases hStep | cons c2 r2'' =>
              cases stk1 with | nil => exact False.elim hLe | cons a1 r1 =>
              cases r1 with | nil => exact False.elim hLe.2 | cons b1 r1' =>
              cases r1' with | nil => exact False.elim hLe.2.2 | cons c1 r1'' =>
              injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨c1 :: a1 :: b1 :: r1'', rfl, ⟨hLe.2.2.1, hLe.1, hLe.2.1, hLe.2.2.2⟩⟩
            -- OP_TUCK
            · cases stk2 with | nil => cases hStep | cons a2 r2 =>
              cases r2 with | nil => cases hStep | cons b2 r2' =>
              cases stk1 with | nil => exact False.elim hLe | cons a1 r1 =>
              cases r1 with | nil => exact False.elim hLe.2 | cons b1 r1' =>
              injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨a1 :: b1 :: a1 :: r1', rfl, ⟨hLe.1, hLe.2.1, hLe.1, hLe.2.2⟩⟩
            -- OP_2DUP
            · cases stk2 with | nil => cases hStep | cons a2 r2 =>
              cases r2 with | nil => cases hStep | cons b2 r2' =>
              cases stk1 with | nil => exact False.elim hLe | cons a1 r1 =>
              cases r1 with | nil => exact False.elim hLe.2 | cons b1 r1' =>
              injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨a1 :: b1 :: a1 :: b1 :: r1', rfl, ⟨hLe.1, hLe.2.1, hLe.1, hLe.2.1, hLe.2.2⟩⟩
            -- OP_2DROP
            · cases stk2 with | nil => cases hStep | cons _ r2 =>
              cases r2 with | nil => cases hStep | cons _ r2' =>
              cases stk1 with | nil => exact False.elim hLe | cons _ r1 =>
              cases r1 with | nil => exact False.elim hLe.2 | cons _ r1' =>
              injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨r1', rfl, hLe.2.2⟩
            -- OP_2SWAP
            · cases stk2 with | nil => cases hStep | cons a2 r2 =>
              cases r2 with | nil => cases hStep | cons b2 r2' =>
              cases r2' with | nil => cases hStep | cons c2 r2'' =>
              cases r2'' with | nil => cases hStep | cons d2 r2''' =>
              cases stk1 with | nil => exact False.elim hLe | cons a1 r1 =>
              cases r1 with | nil => exact False.elim hLe.2 | cons b1 r1' =>
              cases r1' with | nil => exact False.elim hLe.2.2 | cons c1 r1'' =>
              cases r1'' with | nil => exact False.elim hLe.2.2.2 | cons d1 r1''' =>
              injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨c1 :: d1 :: a1 :: b1 :: r1''', rfl,
                ⟨hLe.2.2.1, hLe.2.2.2.1, hLe.1, hLe.2.1, hLe.2.2.2.2⟩⟩
            -- OP_ROLL
            · cases stk2 with | nil => cases hStep | cons x2 r2 =>
              cases x2 with | none => cases hStep | some d =>
              cases stk1 with | nil => exact False.elim hLe | cons x1 r1 =>
              cases x1 with | none => exact False.elim hLe.1 | some d1 =>
              have hDEq : d1 = d := hLe.1; subst hDEq
              have hLen : r1.length = r2.length := slotsLe_length hLe.2
              by_cases hLt : d1 < r2.length
              · simp only [hLt, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                obtain ⟨rfl, rfl⟩ := hStep
                exact ⟨r1[d1]! :: r1.eraseIdx d1, by simp [hLen, hLt],
                  ⟨slotsLe_getElemBang d1 hLt hLe.2, slotsLe_eraseIdx d1 hLe.2⟩⟩
              · simp [hLt] at hStep
            -- OP_PICK
            · cases stk2 with | nil => cases hStep | cons x2 r2 =>
              cases x2 with | none => cases hStep | some d =>
              cases stk1 with | nil => exact False.elim hLe | cons x1 r1 =>
              cases x1 with | none => exact False.elim hLe.1 | some d1 =>
              have hDEq : d1 = d := hLe.1; subst hDEq
              have hLen : r1.length = r2.length := slotsLe_length hLe.2
              by_cases hLt : d1 < r2.length
              · simp only [hLt, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                obtain ⟨rfl, rfl⟩ := hStep
                exact ⟨r1[d1]! :: r1, by simp [hLen, hLt], ⟨slotsLe_getElemBang d1 hLt hLe.2, hLe.2⟩⟩
              · simp [hLt] at hStep
            -- OP_TOALTSTACK
            · cases stk2 with | nil => cases hStep | cons _ r2 =>
              cases stk1 with | nil => exact False.elim hLe | cons _ r1 =>
              injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨r1, rfl, hLe.2⟩
            -- OP_FROMALTSTACK
            · by_cases hA : alt > 0
              · simp only [hA, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                obtain ⟨rfl, rfl⟩ := hStep
                exact ⟨none :: stk1, by simp [hA], ⟨trivial, hLe⟩⟩
              · simp [hA] at hStep
            -- OP_DEPTH
            · injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨some stk1.length :: stk1, rfl, ⟨slotsLe_length hLe, hLe⟩⟩
            -- OP_SIZE
            · cases stk2 with | nil => cases hStep | cons a2 r2 =>
              cases stk1 with | nil => exact False.elim hLe | cons a1 r1 =>
              injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨none :: a1 :: r1, rfl, ⟨trivial, hLe.1, hLe.2⟩⟩
            -- OP_SPLIT
            · cases stk2 with | nil => cases hStep | cons _ r2 =>
              cases r2 with | nil => cases hStep | cons _ r2' =>
              cases stk1 with | nil => exact False.elim hLe | cons _ r1 =>
              cases r1 with | nil => exact False.elim hLe.2 | cons _ r1' =>
              injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨none :: none :: r1', rfl, ⟨trivial, trivial, hLe.2.2⟩⟩
            -- OP_WITHIN
            · cases stk2 with | nil => cases hStep | cons _ r2 =>
              cases r2 with | nil => cases hStep | cons _ r2' =>
              cases r2' with | nil => cases hStep | cons _ r2'' =>
              cases stk1 with | nil => exact False.elim hLe | cons _ r1 =>
              cases r1 with | nil => exact False.elim hLe.2 | cons _ r1' =>
              cases r1' with | nil => exact False.elim hLe.2.2 | cons _ r1'' =>
              injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨none :: r1'', rfl, ⟨trivial, hLe.2.2.2⟩⟩
            -- OP_VERIFY
            · cases stk2 with | nil => cases hStep | cons _ r2 =>
              cases stk1 with | nil => exact False.elim hLe | cons _ r1 =>
              injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨r1, rfl, hLe.2⟩
            -- OP_CHECKMULTISIG
            · cases stk2 with | nil => cases hStep | cons x2 r2 =>
              cases x2 with | none => cases hStep | some n =>
              cases stk1 with | nil => exact False.elim hLe | cons x1 r1 =>
              cases x1 with | none => exact False.elim hLe.1 | some n1 =>
              have hNEq : n1 = n := hLe.1; subst hNEq
              have hLen : r1.length = r2.length := slotsLe_length hLe.2
              by_cases hNLe : n1 ≤ r2.length
              · simp only [hNLe, ↓reduceIte] at hStep
                have hDropLe := slotsLe_drop n1 hLe.2
                cases hD2 : r2.drop n1 with
                | nil => rw [hD2] at hStep; cases hStep
                | cons y2 r2b =>
                    rw [hD2] at hStep hDropLe
                    cases y2 with | none => cases hStep | some m =>
                    cases hD1 : r1.drop n1 with
                    | nil => rw [hD1] at hDropLe; exact False.elim hDropLe
                    | cons y1 r1b =>
                        rw [hD1] at hDropLe
                        cases y1 with | none => exact False.elim hDropLe.1 | some m1 =>
                        have hMEq : m1 = m := hDropLe.1; subst hMEq
                        have hLenB : r1b.length = r2b.length := slotsLe_length hDropLe.2
                        by_cases hC : (decide (m1 ≤ n1) && decide (m1 + 1 ≤ r2b.length)) = true
                        · simp only [hC, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                          obtain ⟨rfl, rfl⟩ := hStep
                          exact ⟨none :: r1b.drop (m1 + 1), by simp [hLen, hNLe, hD1, hLenB, hC],
                            ⟨trivial, slotsLe_drop (m1 + 1) hDropLe.2⟩⟩
                        · simp [hC] at hStep
              · simp [hNLe] at hStep
            -- OP_CHECKMULTISIGVERIFY
            · cases stk2 with | nil => cases hStep | cons x2 r2 =>
              cases x2 with | none => cases hStep | some n =>
              cases stk1 with | nil => exact False.elim hLe | cons x1 r1 =>
              cases x1 with | none => exact False.elim hLe.1 | some n1 =>
              have hNEq : n1 = n := hLe.1; subst hNEq
              have hLen : r1.length = r2.length := slotsLe_length hLe.2
              by_cases hNLe : n1 ≤ r2.length
              · simp only [hNLe, ↓reduceIte] at hStep
                have hDropLe := slotsLe_drop n1 hLe.2
                cases hD2 : r2.drop n1 with
                | nil => rw [hD2] at hStep; cases hStep
                | cons y2 r2b =>
                    rw [hD2] at hStep hDropLe
                    cases y2 with | none => cases hStep | some m =>
                    cases hD1 : r1.drop n1 with
                    | nil => rw [hD1] at hDropLe; exact False.elim hDropLe
                    | cons y1 r1b =>
                        rw [hD1] at hDropLe
                        cases y1 with | none => exact False.elim hDropLe.1 | some m1 =>
                        have hMEq : m1 = m := hDropLe.1; subst hMEq
                        have hLenB : r1b.length = r2b.length := slotsLe_length hDropLe.2
                        by_cases hC : (decide (m1 ≤ n1) && decide (m1 + 1 ≤ r2b.length)) = true
                        · simp only [hC, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                          obtain ⟨rfl, rfl⟩ := hStep
                          exact ⟨r1b.drop (m1 + 1), by simp [hLen, hNLe, hD1, hLenB, hC],
                            slotsLe_drop (m1 + 1) hDropLe.2⟩
                        · simp [hC] at hStep
              · simp [hNLe] at hStep
            -- OP_NOP
            · injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨stk1, rfl, hLe⟩
            -- OP_CODESEPARATOR
            · injection hStep with hP; injection hP with h1 h2; subst h1; subst h2
              exact ⟨stk1, rfl, hLe⟩
            -- fallback
            · cases hStep

-- Wave 90c Template Canonicalization (`canonOpTemplate` / `canonOpsTemplate`):
-- Identical to `canonOpExt` / `canonOpsExt` on every non-placeholder instruction, while
-- keeping `.placeholder idx nm` intact so `CleanStackParsed.stepShapeOp` abstracts every
-- constructor slot to `none` (top of the `SlotLe` lattice).
mutual
def canonOpTemplate : StackOp → StackOp
  | .placeholder idx nm => .placeholder idx nm
  | .ifOp thn none => .ifOp (canonOpsTemplate thn) none
  | .ifOp thn (some []) => .ifOp (canonOpsTemplate thn) none
  | .ifOp thn (some els) => .ifOp (canonOpsTemplate thn) (some (canonOpsTemplate els))
  | op => canonOpExt op
termination_by op => sizeOf op

def canonOpsTemplate : List StackOp → List StackOp
  | [] => []
  | op :: rest => canonOpTemplate op :: canonOpsTemplate rest
termination_by ops => sizeOf ops
end

/-- Monotonicity of `stepShapeOp` for any single non-`ifOp` instruction. -/
private theorem stepShapeOp_nonIf_mono (op : StackOp)
    (hNotIf : ∀ thn els, op ≠ .ifOp thn els)
    (stk1 stk2 stk2' : List (Option Nat)) (alt alt' : Nat)
    (hLe : SlotsLe stk1 stk2)
    (hOp : stepShapeOp op stk2 alt = some (stk2', alt')) :
    ∃ stk1', stepShapeOp op stk1 alt = some (stk1', alt') ∧ SlotsLe stk1' stk2' := by
  cases op with
  | ifOp thn els => exact False.elim (hNotIf thn els rfl)
  | push pv =>
      cases pv with
      | bigint i =>
          simp only [stepShapeOp, Option.some.injEq, Prod.mk.injEq] at hOp
          obtain ⟨rfl, rfl⟩ := hOp
          exact ⟨(if i ≥ 0 then some i.toNat else none) :: stk1, by simp [stepShapeOp], ⟨slotLe_refl _, hLe⟩⟩
      | bool _ =>
          simp only [stepShapeOp, Option.some.injEq, Prod.mk.injEq] at hOp
          obtain ⟨rfl, rfl⟩ := hOp
          exact ⟨none :: stk1, by simp [stepShapeOp], ⟨trivial, hLe⟩⟩
      | bytes _ =>
          simp only [stepShapeOp, Option.some.injEq, Prod.mk.injEq] at hOp
          obtain ⟨rfl, rfl⟩ := hOp
          exact ⟨none :: stk1, by simp [stepShapeOp], ⟨trivial, hLe⟩⟩
  | placeholder _ _ | pushCodesepIndex | rawBytes _ =>
      simp only [stepShapeOp, Option.some.injEq, Prod.mk.injEq] at hOp
      obtain ⟨rfl, rfl⟩ := hOp
      exact ⟨none :: stk1, by simp [stepShapeOp], ⟨trivial, hLe⟩⟩
  | dup =>
      cases stk2 with | nil => simp [stepShapeOp] at hOp | cons _ r2 =>
      cases stk1 with | nil => exact False.elim hLe | cons a1 r1 =>
      simp only [stepShapeOp, Option.some.injEq, Prod.mk.injEq] at hOp
      obtain ⟨rfl, rfl⟩ := hOp; exact ⟨a1 :: a1 :: r1, by simp [stepShapeOp], ⟨hLe.1, hLe.1, hLe.2⟩⟩
  | swap =>
      cases stk2 with | nil => simp [stepShapeOp] at hOp | cons _ r2 =>
      cases r2 with | nil => simp [stepShapeOp] at hOp | cons _ r2' =>
      cases stk1 with | nil => exact False.elim hLe | cons a1 r1 =>
      cases r1 with | nil => exact False.elim hLe.2 | cons b1 r1' =>
      simp only [stepShapeOp, Option.some.injEq, Prod.mk.injEq] at hOp
      obtain ⟨rfl, rfl⟩ := hOp; exact ⟨b1 :: a1 :: r1', by simp [stepShapeOp], ⟨hLe.2.1, hLe.1, hLe.2.2⟩⟩
  | drop =>
      cases stk2 with | nil => simp [stepShapeOp] at hOp | cons _ r2 =>
      cases stk1 with | nil => exact False.elim hLe | cons _ r1 =>
      simp only [stepShapeOp, Option.some.injEq, Prod.mk.injEq] at hOp
      obtain ⟨rfl, rfl⟩ := hOp; exact ⟨r1, by simp [stepShapeOp], hLe.2⟩
  | nip =>
      cases stk2 with | nil => simp [stepShapeOp] at hOp | cons _ r2 =>
      cases r2 with | nil => simp [stepShapeOp] at hOp | cons _ r2' =>
      cases stk1 with | nil => exact False.elim hLe | cons a1 r1 =>
      cases r1 with | nil => exact False.elim hLe.2 | cons _ r1' =>
      simp only [stepShapeOp, Option.some.injEq, Prod.mk.injEq] at hOp
      obtain ⟨rfl, rfl⟩ := hOp; exact ⟨a1 :: r1', by simp [stepShapeOp], ⟨hLe.1, hLe.2.2⟩⟩
  | over =>
      cases stk2 with | nil => simp [stepShapeOp] at hOp | cons _ r2 =>
      cases r2 with | nil => simp [stepShapeOp] at hOp | cons _ r2' =>
      cases stk1 with | nil => exact False.elim hLe | cons a1 r1 =>
      cases r1 with | nil => exact False.elim hLe.2 | cons b1 r1' =>
      simp only [stepShapeOp, Option.some.injEq, Prod.mk.injEq] at hOp
      obtain ⟨rfl, rfl⟩ := hOp; exact ⟨b1 :: a1 :: b1 :: r1', by simp [stepShapeOp], ⟨hLe.2.1, hLe.1, hLe.2.1, hLe.2.2⟩⟩
  | rot =>
      cases stk2 with | nil => simp [stepShapeOp] at hOp | cons _ r2 =>
      cases r2 with | nil => simp [stepShapeOp] at hOp | cons _ r2' =>
      cases r2' with | nil => simp [stepShapeOp] at hOp | cons _ r2'' =>
      cases stk1 with | nil => exact False.elim hLe | cons a1 r1 =>
      cases r1 with | nil => exact False.elim hLe.2 | cons b1 r1' =>
      cases r1' with | nil => exact False.elim hLe.2.2 | cons c1 r1'' =>
      simp only [stepShapeOp, Option.some.injEq, Prod.mk.injEq] at hOp
      obtain ⟨rfl, rfl⟩ := hOp; exact ⟨c1 :: a1 :: b1 :: r1'', by simp [stepShapeOp], ⟨hLe.2.2.1, hLe.1, hLe.2.1, hLe.2.2.2⟩⟩
  | tuck =>
      cases stk2 with | nil => simp [stepShapeOp] at hOp | cons _ r2 =>
      cases r2 with | nil => simp [stepShapeOp] at hOp | cons _ r2' =>
      cases stk1 with | nil => exact False.elim hLe | cons a1 r1 =>
      cases r1 with | nil => exact False.elim hLe.2 | cons b1 r1' =>
      simp only [stepShapeOp, Option.some.injEq, Prod.mk.injEq] at hOp
      obtain ⟨rfl, rfl⟩ := hOp; exact ⟨a1 :: b1 :: a1 :: r1', by simp [stepShapeOp], ⟨hLe.1, hLe.2.1, hLe.1, hLe.2.2⟩⟩
  | pick d | pickStruct d =>
      have hLen : stk1.length = stk2.length := slotsLe_length hLe
      by_cases hLt : d < stk2.length
      · simp only [stepShapeOp, hLt, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hOp
        obtain ⟨rfl, rfl⟩ := hOp
        exact ⟨stk1[d]! :: stk1, by simp [stepShapeOp, hLen, hLt], ⟨slotsLe_getElemBang d hLt hLe, hLe⟩⟩
      · simp [stepShapeOp, hLt] at hOp
  | roll d =>
      have hLen : stk1.length = stk2.length := slotsLe_length hLe
      by_cases hLt : d < stk2.length
      · simp only [stepShapeOp, hLt, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hOp
        obtain ⟨rfl, rfl⟩ := hOp
        exact ⟨stk1[d]! :: stk1.eraseIdx d, by simp [stepShapeOp, hLen, hLt],
          ⟨slotsLe_getElemBang d hLt hLe, slotsLe_eraseIdx d hLe⟩⟩
      · simp [stepShapeOp, hLt] at hOp
  | opcode code =>
      simp only [stepShapeOp] at hOp ⊢
      exact stepShapeOpcode_mono code stk1 stk2 stk2' alt alt' hLe hOp

private theorem canonOpExt_push_is_push (pv : PushVal) :
    ∃ pv', canonOpExt (.push pv) = .push pv' := by
  cases pv with
  | bool b => exact ⟨.bigint (if b then 1 else 0), by simp [canonOpExt]⟩
  | bigint i =>
      unfold canonOpExt
      split <;> exact ⟨_, rfl⟩
  | bytes bs =>
      unfold canonOpExt
      split
      · exact ⟨_, rfl⟩
      · split
        · dsimp only
          split
          · exact ⟨_, rfl⟩
          · split <;> exact ⟨_, rfl⟩
        · exact ⟨_, rfl⟩

private theorem canonOpExt_nonIf_notIf (op : StackOp) (hNotIf : ∀ thn els, op ≠ .ifOp thn els) :
    ∀ thn els, canonOpExt op ≠ .ifOp thn els := by
  intro thn els hEq
  cases op with
  | ifOp t e => exact hNotIf t e rfl
  | push pv =>
      obtain ⟨pv', hP⟩ := canonOpExt_push_is_push pv
      rw [hP] at hEq; cases hEq
  | opcode code =>
      have hNot : canonOpExt (.opcode code) ≠ .ifOp thn els := by
        unfold canonOpExt; split <;> simp_all
      exact hNot hEq
  | placeholder _ _ | pushCodesepIndex | pickStruct _ | dup | swap | roll _ | pick _
    | drop | nip | over | rot | tuck | rawBytes _ =>
      simp only [canonOpExt] at hEq; cases hEq

/-- **Wave 90c Monotonicity Theorem (`stepShapeOps_canon_subst_le`):**
For ANY constructor argument assignment `args : Nat → PushVal`, substituting `args` into
`.placeholder` slots and canonicalizing via `canonOpsExt` refines `stepShapeOps` over
`canonOpsTemplate ops` (preserving exact stack depth and altstack depth across ALL
well-typed constructor arguments!). -/
theorem stepShapeOps_canon_subst_le (args : Nat → PushVal) :
    ∀ ops stk1 stk2 stk2' alt alt',
      SlotsLe stk1 stk2 →
      stepShapeOps (canonOpsTemplate ops) stk2 alt = some (stk2', alt') →
      ∃ stk1', stepShapeOps (canonOpsExt (substitutePlaceholdersTree args ops)) stk1 alt = some (stk1', alt') ∧
        SlotsLe stk1' stk2' := by
  have hInd : ∀ sz, ∀ ops : List StackOp, sizeOf ops ≤ sz →
      ∀ stk1 stk2 stk2' alt alt',
        SlotsLe stk1 stk2 →
        stepShapeOps (canonOpsTemplate ops) stk2 alt = some (stk2', alt') →
        ∃ stk1', stepShapeOps (canonOpsExt (substitutePlaceholdersTree args ops)) stk1 alt = some (stk1', alt') ∧
          SlotsLe stk1' stk2' :=
    nat_strong_ind fun sz ih ops hSz stk1 stk2 stk2' alt alt' hLe hStep => by
      cases ops with
      | nil =>
          simp only [canonOpsTemplate, stepShapeOps, Option.some.injEq, Prod.mk.injEq] at hStep
          obtain ⟨rfl, rfl⟩ := hStep
          exact ⟨stk1, by simp [substitutePlaceholdersTree, canonOpsExt, stepShapeOps], hLe⟩
      | cons op rest =>
          rw [canonOpsTemplate, stepShapeOps.eq_def] at hStep; dsimp only at hStep
          cases hOp : stepShapeOp (canonOpTemplate op) stk2 alt with
          | none => rw [hOp] at hStep; cases hStep
          | some mid =>
              rcases mid with ⟨stkMid2, altMid⟩
              rw [hOp] at hStep; dsimp only at hStep
              have hStep1 : ∃ stkMid1,
                  stepShapeOp (canonOpExt (substitutePlaceholdersTreeOp args op)) stk1 alt = some (stkMid1, altMid) ∧
                  SlotsLe stkMid1 stkMid2 := by
                cases op with
                | placeholder idx nm =>
                    simp only [canonOpTemplate, stepShapeOp, Option.some.injEq, Prod.mk.injEq] at hOp
                    obtain ⟨rfl, rfl⟩ := hOp
                    simp only [substitutePlaceholdersTreeOp]
                    obtain ⟨pv', hP⟩ := canonOpExt_push_is_push (args idx)
                    rw [hP]
                    cases pv' with
                    | bigint i => exact ⟨(if i ≥ 0 then some i.toNat else none) :: stk1, by simp [stepShapeOp], ⟨trivial, hLe⟩⟩
                    | bool _ => exact ⟨none :: stk1, by simp [stepShapeOp], ⟨trivial, hLe⟩⟩
                    | bytes _ => exact ⟨none :: stk1, by simp [stepShapeOp], ⟨trivial, hLe⟩⟩
                | ifOp thn els =>
                    cases els with
                    | none =>
                        simp only [canonOpTemplate] at hOp
                        cases stk2 with | nil => simp [stepShapeOp] at hOp | cons _ r2 =>
                        cases stk1 with | nil => exact False.elim hLe | cons _ r1 =>
                        rw [stepShapeOp.eq_def] at hOp; dsimp only at hOp
                        cases hThn : stepShapeOps (canonOpsTemplate thn) r2 alt with
                        | none => rw [hThn] at hOp; cases hOp
                        | some pT =>
                            rcases pT with ⟨tThn2, aThn⟩
                            rw [hThn] at hOp; dsimp only at hOp
                            obtain ⟨tThn1, hThn1, hLeT⟩ := ih (sizeOf thn) (by simp at hSz; omega)
                              thn (Nat.le_refl _) r1 r2 tThn2 alt aThn hLe.2 hThn
                            cases hA : (aThn == alt) with
                            | false => simp [hA] at hOp
                            | true =>
                                simp only [hA, ↓reduceIte] at hOp
                                cases hJ2 : joinSlots tThn2 r2 with
                                | none => rw [hJ2] at hOp; cases hOp
                                | some o2 =>
                                    rw [hJ2] at hOp; injection hOp with hP; injection hP with h1 h2; subst h1; subst h2
                                    obtain ⟨o1, hJ1, hLeO⟩ := slotsLe_joinSlots hLeT hLe.2 hJ2
                                    refine ⟨o1, ?_, hLeO⟩
                                    simp only [substitutePlaceholdersTreeOp, canonOpExt]
                                    rw [stepShapeOp.eq_def]; simp [hThn1, hA, hJ1]
                    | some eOps =>
                        cases eOps with
                        | nil =>
                            simp only [canonOpTemplate] at hOp
                            cases stk2 with | nil => simp [stepShapeOp] at hOp | cons _ r2 =>
                            cases stk1 with | nil => exact False.elim hLe | cons _ r1 =>
                            rw [stepShapeOp.eq_def] at hOp; dsimp only at hOp
                            cases hThn : stepShapeOps (canonOpsTemplate thn) r2 alt with
                            | none => rw [hThn] at hOp; cases hOp
                            | some pT =>
                                rcases pT with ⟨tThn2, aThn⟩
                                rw [hThn] at hOp; dsimp only at hOp
                                obtain ⟨tThn1, hThn1, hLeT⟩ := ih (sizeOf thn) (by simp at hSz; omega)
                                  thn (Nat.le_refl _) r1 r2 tThn2 alt aThn hLe.2 hThn
                                cases hA : (aThn == alt) with
                                | false => simp [hA] at hOp
                                | true =>
                                    simp only [hA, ↓reduceIte] at hOp
                                    cases hJ2 : joinSlots tThn2 r2 with
                                    | none => rw [hJ2] at hOp; cases hOp
                                    | some o2 =>
                                        rw [hJ2] at hOp; injection hOp with hP; injection hP with h1 h2; subst h1; subst h2
                                        obtain ⟨o1, hJ1, hLeO⟩ := slotsLe_joinSlots hLeT hLe.2 hJ2
                                        refine ⟨o1, ?_, hLeO⟩
                                        simp only [substitutePlaceholdersTreeOp, substitutePlaceholdersTree, canonOpExt]
                                        rw [stepShapeOp.eq_def]; simp [hThn1, hA, hJ1]
                        | cons e0 er =>
                            simp only [canonOpTemplate] at hOp
                            cases stk2 with | nil => simp [stepShapeOp] at hOp | cons _ r2 =>
                            cases stk1 with | nil => exact False.elim hLe | cons _ r1 =>
                            rw [stepShapeOp.eq_def] at hOp; dsimp only at hOp
                            cases hThn : stepShapeOps (canonOpsTemplate thn) r2 alt with
                            | none => rw [hThn] at hOp; cases hOp
                            | some pT =>
                                rcases pT with ⟨tThn2, aThn⟩
                                rw [hThn] at hOp; dsimp only at hOp
                                obtain ⟨tThn1, hThn1, hLeT⟩ := ih (sizeOf thn) (by simp at hSz; omega)
                                  thn (Nat.le_refl _) r1 r2 tThn2 alt aThn hLe.2 hThn
                                cases hEls : stepShapeOps (canonOpsTemplate (e0 :: er)) r2 alt with
                                | none => rw [hEls] at hOp; cases hOp
                                | some pE =>
                                    rcases pE with ⟨tEls2, aEls⟩
                                    rw [hEls] at hOp; dsimp only at hOp
                                    cases hA : (aThn == aEls) with
                                    | false => simp [hA] at hOp
                                    | true =>
                                        simp only [hA, ↓reduceIte] at hOp
                                        cases hJ2 : joinSlots tThn2 tEls2 with
                                        | none => rw [hJ2] at hOp; cases hOp
                                        | some o2 =>
                                            rw [hJ2] at hOp; injection hOp with hP; injection hP with h1 h2; subst h1; subst h2
                                            have hSzE : sizeOf (e0 :: er) < sz := by
                                              simp only [List.cons.sizeOf_spec, StackOp.ifOp.sizeOf_spec,
                                                Option.some.sizeOf_spec] at hSz ⊢
                                              omega
                                            obtain ⟨tEls1, hEls1, hLeE⟩ := ih (sizeOf (e0 :: er)) hSzE
                                              (e0 :: er) (Nat.le_refl _) r1 r2 tEls2 alt aEls hLe.2 hEls
                                            obtain ⟨o1, hJ1, hLeO⟩ := slotsLe_joinSlots hLeT hLeE hJ2
                                            refine ⟨o1, ?_, hLeO⟩
                                            simp only [substitutePlaceholdersTreeOp, substitutePlaceholdersTree, canonOpExt]
                                            rw [stepShapeOp.eq_def]
                                            simp only [substitutePlaceholdersTree] at hEls1
                                            simp [hThn1, hEls1, hA, hJ1]
                | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot
                  | tuck | opcode _ | pushCodesepIndex | rawBytes _ =>
                    simp only [canonOpTemplate] at hOp
                    simp only [substitutePlaceholdersTreeOp]
                    exact stepShapeOp_nonIf_mono (canonOpExt _)
                      (canonOpExt_nonIf_notIf _ (fun _ _ h => by cases h))
                      stk1 stk2 stkMid2 alt altMid hLe hOp
              obtain ⟨stkMid1, hOp1, hLeMid⟩ := hStep1
              obtain ⟨stk1', hRest1, hLeOut⟩ := ih (sizeOf rest) (by simp at hSz; omega)
                rest (Nat.le_refl _) stkMid1 stkMid2 stk2' altMid alt' hLeMid hStep
              refine ⟨stk1', ?_, hLeOut⟩
              rw [substitutePlaceholdersTree.eq_2, canonOpsExt, stepShapeOps.eq_def]
              simp only [hOp1]
              exact hRest1
  exact fun ops stk1 stk2 stk2' alt alt' hLe hStep =>
    hInd (sizeOf ops) ops (Nat.le_refl _) stk1 stk2 stk2' alt alt' hLe hStep

/-- **Wave 90c Universal `CLEANSTACK` Certification for Parametric Templates (`checkCleanStackParsed_canon_subst`):**
If a template's canonicalized op list `canonOpsTemplate ops` passes `checkCleanStackParsed _ nParams = true`,
then for **EVERY** constructor argument assignment `args : Nat → PushVal`, executing
`canonOpsExt (substitutePlaceholdersTree args ops)` from ANY `nParams`-item stack with empty
altstack satisfies `sFinal.stack.length = 1 ∧ sFinal.altstack = []`! -/
theorem checkCleanStackParsed_canon_subst (ops : List StackOp) (nParams : Nat)
    (args : Nat → PushVal)
    (hClean : checkCleanStackParsed (canonOpsTemplate ops) nParams = true) :
    checkCleanStackParsed (canonOpsExt (substitutePlaceholdersTree args ops)) nParams = true := by
  unfold checkCleanStackParsed at hClean ⊢
  cases hSt : stepShapeOps (canonOpsTemplate ops) (List.replicate nParams none) 0 with
  | none => rw [hSt] at hClean; cases hClean
  | some p =>
      rcases p with ⟨stk2', alt'⟩
      rw [hSt] at hClean
      simp only [Bool.and_eq_true, beq_iff_eq] at hClean
      obtain ⟨stkCan, hCan, hLeCan⟩ := stepShapeOps_canon_subst_le args ops
        (List.replicate nParams none) (List.replicate nParams none) stk2' 0 alt'
        (slotsLe_refl _) hSt
      rw [hCan]
      simp only [Bool.and_eq_true, beq_iff_eq]
      exact ⟨(slotsLe_length hLeCan).trans hClean.1, hClean.2⟩

/-- **Wave 90c Universal `CLEANSTACK` Capstone (`parametricCtor_cf_splice_acceptAgreesClean`):**
For ANY single-method template `p` passing `parametricCtorCFVerifiedB p = true` AND
`checkCleanStackParsed (canonOpsTemplate (foldPushRollPick finalOps)) m.params.length = true`,
and **EVERY** well-typed readonly constructor argument assignment `ctorArgs : Nat → PushVal`,
the deployed bytes satisfy BOTH:
1. Full consensus **`acceptAgreesClean`** (`SCRIPT_VERIFY_CLEANSTACK` + exact `acceptAgrees` +
   `sFinal.stack.length = 1 ∧ sFinal.altstack = []`), AND
2. BIP-62 **`SCRIPT_VERIFY_MINIMALDATA`** (`checkMinimalDataBytes = true`)! -/
theorem parametricCtor_cf_splice_acceptAgreesClean
    (p : ANFProgram) (m : ANFMethod)
    (ctorArgs : Nat → PushVal)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : parametricCtorCFVerifiedB p = true)
    (hSingle : p.methods.filter (·.isPublic) = [m])
    (hClean : checkCleanStackParsed
      (canonOpsTemplate (foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops)))
      m.params.length = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
    acceptAgreesClean
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs) = true := by
  have hBase := parametricCtor_cf_splice_acceptAgrees p m ctorArgs Γ0 initialAnf initialStack
    hVer hSingle hValid hΓ0 hInv hAlt0 hT hProps hParams
  -- Extract `parseScript deployedBytes = .ok (canonOpsExt (substitutePlaceholdersTree normArgs (foldPushRollPick finalOps)))`
  unfold parametricCtorCFVerifiedB at hVer
  cases hWF : WF.programIsWF p with | false => simp [hWF] at hVer | true =>
  cases hDistP : distinctNamesPC (p.properties.map (·.name)) with | false => simp [hWF, hDistP] at hVer | true =>
  cases hSup : allUnboundReadonlySupported p.properties with | false => simp [hWF, hDistP, hSup] at hVer | true =>
  simp only [hWF, hDistP, hSup, hSingle, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
    checkParametricPublicMethod, Bool.and_eq_true] at hVer
  have hFuelM := hVer.2
  unfold checkParametricPublicMethodFuel at hFuelM
  repeat (split at hFuelM; · cases hFuelM)
  simp only [Bool.and_eq_true] at hFuelM
  obtain ⟨⟨⟨⟨⟨_, hSlots⟩, hNoRP⟩, hEmit⟩, _⟩, _⟩ := hFuelM
  let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
  let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
  have hSpliceEq :
      spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs =
      spliceConstructorSlots (opsToTemplatePartsTree finalOps) normArgs :=
    spliceConstructorSlots_congr_on_slots p.properties ctorArgs normArgs finalOps
      (fun i pr hGet hRo => (normalizeReadonlyCtorArgs_eq_on_readonly p.properties ctorArgs i pr hGet hRo).symm)
      hSlots
  have hFoldComm : foldPushRollPick (substitutePlaceholdersTree normArgs finalOps) =
      substitutePlaceholdersTree normArgs (foldPushRollPick finalOps) :=
    foldPushRollPick_subst_comm normArgs finalOps hNoRP
  have hEmitSub : compEmittableOpsExt (substitutePlaceholdersTree normArgs (foldPushRollPick finalOps)) = true :=
    compEmittableOpsExt_subst normArgs (normalizeReadonlyCtorArgs_emittable p.properties ctorArgs hValid)
      (foldPushRollPick finalOps) hEmit
  have hBytesEq : deployedBytes = Emit.emitOpsFast (substitutePlaceholdersTree normArgs (foldPushRollPick finalOps)) := by
    unfold deployedBytes
    rw [hSpliceEq, spliceConstructorSlots_tree_eq_directEmitFast]
    have hBA : ByteArray.mk (Emit.emitOpsFast (substitutePlaceholdersTree normArgs finalOps)).toList.toArray =
        Emit.emitOpsFast (substitutePlaceholdersTree normArgs finalOps) := by
      apply ByteArray.ext; simp [Parse.ByteArray.toList_eq_data_toList]
    rw [hBA, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast,
        ← hFoldComm, emitOps_foldPushRollPick]
  have hParse : Parse.parseScript deployedBytes =
      .ok (canonOpsExt (substitutePlaceholdersTree normArgs (foldPushRollPick finalOps))) := by
    rw [hBytesEq, parseScript_emitOpsFast_of_compEmittableExt _ hEmitSub]
  have hCleanBytes : checkCleanStackBytes deployedBytes m.params.length = true := by
    unfold checkCleanStackBytes
    rw [hParse]
    exact checkCleanStackParsed_canon_subst (foldPushRollPick finalOps) m.params.length normArgs hClean
  have hLen0 : initialStack.stack.length = m.params.length := by rw [hInv.lenEq]; simp
  have hCleanEq := (runParsedBytes_cleanStackParsed_shape deployedBytes m.params.length initialStack
    hCleanBytes hLen0 hAlt0).2
  refine ⟨?_, hBase.2⟩
  unfold acceptAgreesClean
  rw [hCleanEq]
  exact hBase.1

/-- **Wave 90c Stateful Post-Genesis `OP_RETURN <stateTail>` Capstone (`parametricCtor_stateful_postGenesis_opReturn_acceptAgrees`):**
Composes universal `ParametricCtorStateful` directly with post-Genesis BSV `OP_RETURN <stateTail>`
splitting (`runPostGenesisBytes_code_opReturn_state_eq`), proving that for **EVERY** valid
constructor argument assignment `ctorArgs` AND **EVERY** arbitrary serialized state suffix
`stateTail : ByteArray`, executing the full deployed stateful locking script
`codeBytes ++ #[0x6a] ++ stateTail` under post-Genesis BSV semantics agrees with
`ANF.Eval.evalBindingsPS` and satisfies BIP-62 `MINIMALDATA` on the code prefix! -/
theorem parametricCtor_stateful_postGenesis_opReturn_acceptAgrees
    (p : ANFProgram) (m : ANFMethod)
    (ctorArgs : Nat → PushVal) (stateTail : ByteArray)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : parametricCtorStatefulLowSVerifiedB p = true)
    (hSingle : p.methods.filter (·.isPublic) = [m])
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (bindReadonlyCtorProgram p ctorArgs) m
      (methodUsesCodePart p.methods p.properties m) codePart Γ0 initialAnf initialStack)
    (hClean :
      let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
      let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
      codePrefixCleanForOpReturn codeBytes.toList 0 = true) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
    let fullLockingScript := codeBytes ++ ByteArray.mk #[0x6a] ++ stateTail
    acceptAgrees
      (ANF.Eval.evalBindingsPS (bindReadonlyCtorProps p.properties ctorArgs)
        (methodUsesCodePart p.methods p.properties m) codePart p.methods initialAnf m.body)
      (runPostGenesisBytes fullLockingScript initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs) = true := by
  have hBase := parametricCtor_stateful_splice_acceptAgrees_lowS p m ctorArgs Γ0 codePart sp
    initialAnf initialStack hVer hSingle hSplit hValid hΓ0 hOracle hEntry
  dsimp only at hClean hBase ⊢
  rw [runPostGenesisBytes_code_opReturn_state_eq _ stateTail initialStack hClean]
  exact hBase

/-! ## Section 3b (Wave 97, Deep-#1 & Deep-#2): Tx-Bound `runBsvConsensusBytes` + `sdkGetLockingScript` Parametric Stateful Capstones

Eliminates the `PushTxOracleConsistentFor` premise from universal parametric stateful
constructor-splicing capstones by discharging it directly from `AuthBackendTxBound ecdsaVerify`
+ `EcdsaVerifySoundForTxHash`, and composes directly with `DeployedLockingScriptCapstone.sdkGetLockingScript`
+ `sdkSerializeState` under `runBsvConsensusBytes` (real `txBoundCheckSig`, post-Genesis `OP_RETURN`,
numeric `MINIMALDATA`, `SIGHASH_FORKID`, BIP-146 `NULLFAIL`, BIP-147 `NULLDUMMY`). -/

/-- **Wave 97 Capstone 1 (Single-Method Parametric Stateful `sdkGetLockingScript` → `runBsvConsensusBytes`, ZERO `PushTxOracleConsistentFor`, Deep-#1 & Deep-#2):**
For ANY single-method stateful template `p` accepted by `parametricCtorStatefulLowSVerifiedB p = true`,
ANY well-typed readonly constructor argument assignment `ctorArgs`, ANY spending transaction `tx`,
ANY `ecdsaVerify` satisfying `AuthBackendTxBound` + `EcdsaVerifySoundForTxHash`, and ANY deployed
locking script `deployedBytes` produced by `sdkGetLockingScript` from `sdkBuildCodeScript` +
`sdkSerializeState fields lookupVal`:
1. `splitTopLevelOpReturn deployedBytes = (codeBytes, some stateTail)` (clean state split),
2. `checkMinimalDataBytes codeBytes.toList = true` (BIP-62 `MINIMALDATA`), AND
3. `acceptAgrees` holds directly between `ANF.Eval.evalBindingsPS` and `runBsvConsensusBytes env deployedBytes initialStack`
   (where `env := bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags` runs real `txBoundCheckSig`),
   with **ZERO `PushTxOracleConsistentFor` hypothesis**! -/
theorem parametricCtor_stateful_sdkGetLockingScript_bsvConsensus_txBound_acceptAgrees
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (flags : BsvExecFlags) (targetOff : Nat) (realPre : ByteArray)
    (artifact : SdkArtifact) (encodedCtorArgs : Nat → ByteArray)
    (fields : List SdkStateField) (lookupVal : String → Option SdkStateVal)
    (stateTail deployedBytes : ByteArray)
    (p : ANFProgram) (m : ANFMethod)
    (ctorArgs : Nat → PushVal)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPG : flags.postGenesis = true)
    (hForkId : ((pushTxFlagByte sp.flag) &&& 0x40) ≠ 0)
    (hEcdsa : Bip143TxDerivation.EcdsaVerifySoundForTxHash ecdsaVerify (pushTxFlagByte sp.flag)
      (ANF.Eval.Crypto.hash256 realPre))
    (hTxBound : Bip143TxDerivation.AuthBackendTxBound ecdsaVerify)
    (hRealPre : Bip143TxDerivation.serializeBip143Preimage tx inputIdx
      (deployedBytes.extract targetOff deployedBytes.size) (pushTxFlagByte sp.flag) = some realPre)
    (hPreKey : initialStack.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx
      (deployedBytes.extract targetOff deployedBytes.size) (pushTxFlagByte sp.flag))
    (hFieldsNe : fields ≠ [])
    (hState : sdkSerializeState fields lookupVal = some stateTail)
    (hSdk : sdkGetLockingScript artifact encodedCtorArgs none (some stateTail) = some deployedBytes)
    (hVer : parametricCtorStatefulLowSVerifiedB p = true)
    (hSingle : p.methods.filter (·.isPublic) = [m])
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hEntry : StatefulEntryInv (bindReadonlyCtorProgram p ctorArgs) m
      (methodUsesCodePart p.methods p.properties m) codePart Γ0 initialAnf initialStack)
    (hSdkMatchesSpliced :
      let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
      let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
      sdkBuildCodeScript artifact encodedCtorArgs none = some codeBytes)
    (hClean :
      let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
      let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
      codePrefixCleanForOpReturn codeBytes.toList 0 = true)
    (hAligned :
      let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
      let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
      let env := BsvConsensusLifting.bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
      BsvConsensusLifting.BsvConsensusBytesAligned env codeBytes initialStack) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
    let env := BsvConsensusLifting.bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
    splitTopLevelOpReturn deployedBytes = (codeBytes, some stateTail) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs) = true ∧
    acceptAgrees
      (ANF.Eval.evalBindingsPS (bindReadonlyCtorProps p.properties ctorArgs)
        (methodUsesCodePart p.methods p.properties m) codePart p.methods initialAnf m.body)
      (BsvConsensusLifting.runBsvConsensusBytes env deployedBytes initialStack) := by
  dsimp only at hSdkMatchesSpliced hClean hAligned ⊢
  have hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag) := by
    rw [hPreKey]
    exact (Bip143TxDerivation.pushTxOracleConsistentFor_of_txBound ecdsaVerify tx inputIdx
      (deployedBytes.extract targetOff deployedBytes.size) (pushTxFlagByte sp.flag) realPre
      hForkId hEcdsa hTxBound hRealPre).1
  have hBase := parametricCtor_stateful_splice_acceptAgrees_lowS p m ctorArgs Γ0 codePart sp
    initialAnf initialStack hVer hSingle hSplit hValid hΓ0 hOracle hEntry
  have hSplitEq := sdkGetLockingScript_withDerivedState_splits_codePart_and_state
    artifact encodedCtorArgs none fields lookupVal _ stateTail deployedBytes
    hFieldsNe hState hSdkMatchesSpliced hSdk hClean (fun _ h => by cases h)
  have hStatePos := sdkSerializeState_size_pos fields lookupVal stateTail hFieldsNe hState
  have hDepEq : deployedBytes =
      ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree
        (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops)) ctorArgs).toArray ++
      ByteArray.mk #[0x6a] ++ stateTail := by
    unfold sdkGetLockingScript sdkGetCodePart at hSdk
    simp only [hSdkMatchesSpliced, Bind.bind, Option.bind, hStatePos, ↓reduceIte, Option.some.injEq] at hSdk
    exact hSdk.symm
  have hRunEq : BsvConsensusLifting.runBsvConsensusBytes
      (BsvConsensusLifting.bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags)
      deployedBytes initialStack =
      Pipeline.Soundness.runParsedBytes
        (ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree
          (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops)) ctorArgs).toArray)
        initialStack := by
    conv => lhs; arg 2; rw [hDepEq]
    exact BsvConsensusLifting.runBsvConsensusBytes_eq_runParsedBytes_of_aligned
      (BsvConsensusLifting.bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags)
      _ (some stateTail) initialStack hPG hClean hAligned
  exact ⟨hSplitEq, hBase.2, by rw [hRunEq]; exact hBase.1⟩

/-- **Wave 97 Capstone 2 (Multi-Method Parametric Stateful Dispatch `sdkGetLockingScript` → `runBsvConsensusBytes`, ZERO `PushTxOracleConsistentFor`, Deep-#1 & Deep-#2):**
Composes universal multi-method parametric stateful dispatch (`parametricCtorStatefulDispatchLowSVerifiedB`)
with `sdkGetLockingScript` + `sdkSerializeState` directly under `runBsvConsensusBytes`, eliminating
`PushTxOracleConsistentFor` and proving BOTH selected-arm `acceptAgrees` AND out-of-range selector rejection! -/
theorem parametricCtor_statefulDispatch_sdkGetLockingScript_bsvConsensus_txBound_acceptAgrees
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (flags : BsvExecFlags) (targetOff : Nat) (realPre : ByteArray)
    (artifact : SdkArtifact) (encodedCtorArgs : Nat → ByteArray)
    (fields : List SdkStateField) (lookupVal : String → Option SdkStateVal)
    (stateTail deployedBytes : ByteArray)
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Nat) (hSel : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hPG : flags.postGenesis = true)
    (hForkId : ((pushTxFlagByte sp.flag) &&& 0x40) ≠ 0)
    (hEcdsa : Bip143TxDerivation.EcdsaVerifySoundForTxHash ecdsaVerify (pushTxFlagByte sp.flag)
      (ANF.Eval.Crypto.hash256 realPre))
    (hTxBound : Bip143TxDerivation.AuthBackendTxBound ecdsaVerify)
    (hRealPre : Bip143TxDerivation.serializeBip143Preimage tx inputIdx
      (deployedBytes.extract targetOff deployedBytes.size) (pushTxFlagByte sp.flag) = some realPre)
    (hPreKey : initialStack.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx
      (deployedBytes.extract targetOff deployedBytes.size) (pushTxFlagByte sp.flag))
    (hFieldsNe : fields ≠ [])
    (hState : sdkSerializeState fields lookupVal = some stateTail)
    (hSdk : sdkGetLockingScript artifact encodedCtorArgs none (some stateTail) = some deployedBytes)
    (hVer : parametricCtorStatefulDispatchLowSVerifiedB p = true)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSel).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSel).params = some Γ0)
    (hEntry : StatefulEntryInv (bindReadonlyCtorProgram p ctorArgs)
      ((p.methods.filter (·.isPublic))[sel]'hSel)
      (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
      codePart Γ0 initialAnf initialStack)
    (hSdkMatchesSpliced :
      let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
        let sm := Lower.lowerMethod p.methods p.properties x
        { sm with ops := Pipeline.peepholeMethodOps sm.ops })
      let templateOps := dispatchOps 0 pubStack
      let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
      sdkBuildCodeScript artifact encodedCtorArgs none = some codeBytes)
    (hClean :
      let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
        let sm := Lower.lowerMethod p.methods p.properties x
        { sm with ops := Pipeline.peepholeMethodOps sm.ops })
      let templateOps := dispatchOps 0 pubStack
      let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
      codePrefixCleanForOpReturn codeBytes.toList 0 = true)
    (hAligned :
      let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
        let sm := Lower.lowerMethod p.methods p.properties x
        { sm with ops := Pipeline.peepholeMethodOps sm.ops })
      let templateOps := dispatchOps 0 pubStack
      let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
      let env := BsvConsensusLifting.bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
      BsvConsensusLifting.BsvConsensusBytesAligned env codeBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) :
    let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
      let sm := Lower.lowerMethod p.methods p.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    let env := BsvConsensusLifting.bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
    splitTopLevelOpReturn deployedBytes = (codeBytes, some stateTail) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs) = true ∧
    acceptAgrees
      (ANF.Eval.evalBindingsPS (bindReadonlyCtorProps p.properties ctorArgs)
        (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSel))
        codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSel).body)
      (BsvConsensusLifting.runBsvConsensusBytes env deployedBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
    (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length →
      ∀ st : StackState,
        BsvConsensusLifting.BsvConsensusBytesAligned env codeBytes
          { st with stack := .vBigint badSel :: st.stack } →
        scriptAccepts
          (BsvConsensusLifting.runBsvConsensusBytes env deployedBytes
            { st with stack := .vBigint badSel :: st.stack }) = false) := by
  dsimp only at hSdkMatchesSpliced hClean hAligned ⊢
  have hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag) := by
    rw [hPreKey]
    exact (Bip143TxDerivation.pushTxOracleConsistentFor_of_txBound ecdsaVerify tx inputIdx
      (deployedBytes.extract targetOff deployedBytes.size) (pushTxFlagByte sp.flag) realPre
      hForkId hEcdsa hTxBound hRealPre).1
  have hBase := parametricCtor_statefulDispatch_splice_acceptAgrees_lowS p ctorArgs sel hSel
    Γ0 codePart sp initialAnf initialStack hVer hValid hSplit hΓ0 hOracle hEntry
  have hFuelVer : parametricCtorStatefulDispatchLowSFuelVerifiedB p = true := by
    unfold parametricCtorStatefulDispatchLowSVerifiedB at hVer
    unfold parametricCtorStatefulDispatchLowSFuelVerifiedB
    cases hWF : WF.programIsWF p <;> simp [hWF] at hVer ⊢
    cases hDist : distinctNamesPC (p.properties.map (·.name)) <;> simp [hDist] at hVer ⊢
    cases hSup : allUnboundReadonlySupported p.properties <;> simp [hSup] at hVer ⊢
    rcases hVer with ⟨⟨hLo, hHi⟩, ⟨⟨w, hwMem, hwPub, hwOk⟩, hAll⟩⟩
    refine ⟨⟨hLo, hHi⟩, ⟨⟨w, hwMem, hwPub, ?_⟩, ?_⟩⟩
    · unfold checkParametricStatefulMethodLowS at hwOk; exact (Bool.and_eq_true _ _ |>.mp hwOk).2
    · intro x hx
      rcases hAll x hx with hFalse | hX
      · exact Or.inl hFalse
      · right
        unfold checkParametricStatefulDispatchArm at hX
        unfold checkParametricStatefulDispatchArmFuel
        cases hS : splitStatefulBody x.body with
        | some _ => simp only [hS, checkParametricStatefulMethodLowS, Bool.and_eq_true] at hX ⊢; exact hX.2
        | none => simp only [hS, checkParametricPublicMethod, Bool.and_eq_true] at hX ⊢; exact hX.2
  have hSplitEq := sdkGetLockingScript_withDerivedState_splits_codePart_and_state
    artifact encodedCtorArgs none fields lookupVal _ stateTail deployedBytes
    hFieldsNe hState hSdkMatchesSpliced hSdk hClean (fun _ h => by cases h)
  have hStatePos := sdkSerializeState_size_pos fields lookupVal stateTail hFieldsNe hState
  let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
    let sm := Lower.lowerMethod p.methods p.properties x
    { sm with ops := Pipeline.peepholeMethodOps sm.ops })
  let templateOps := dispatchOps 0 pubStack
  let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
  have hDepEq : deployedBytes = codeBytes ++ ByteArray.mk #[0x6a] ++ stateTail := by
    unfold sdkGetLockingScript sdkGetCodePart at hSdk
    simp only [hSdkMatchesSpliced, Bind.bind, Option.bind, hStatePos, ↓reduceIte, Option.some.injEq] at hSdk
    exact hSdk.symm
  have hRunEq : BsvConsensusLifting.runBsvConsensusBytes
      (BsvConsensusLifting.bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags)
      deployedBytes { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } =
      Pipeline.Soundness.runParsedBytes codeBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack } := by
    conv => lhs; arg 2; rw [hDepEq]
    exact BsvConsensusLifting.runBsvConsensusBytes_eq_runParsedBytes_of_aligned
      (BsvConsensusLifting.bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags)
      codeBytes (some stateTail) _ hPG hClean hAligned
  refine ⟨hSplitEq, hBase.2, by rw [hRunEq]; exact hBase.1, ?_⟩
  intro badSel hBad st hBadAlign
  have hBadEq : BsvConsensusLifting.runBsvConsensusBytes
      (BsvConsensusLifting.bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags)
      deployedBytes { st with stack := .vBigint badSel :: st.stack } =
      Pipeline.Soundness.runParsedBytes codeBytes { st with stack := .vBigint badSel :: st.stack } := by
    conv => lhs; arg 2; rw [hDepEq]
    exact BsvConsensusLifting.runBsvConsensusBytes_eq_runParsedBytes_of_aligned
      (BsvConsensusLifting.bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags)
      codeBytes (some stateTail) _ hPG hClean hBadAlign
  rw [hBadEq]
  exact parametricCtor_statefulDispatch_splice_invalid_selector_rejects p ctorArgs badSel hBad st hFuelVer hValid

/-! ## Section 3c (Wave 98): Universal Parametric Full-Wrapper `compileHexSafe` Hardening

Closes the F2 residual where `certifyHardening` fell back to `bindCanonicalCtorProps pEff`
(`hardeningTarget = "canonical-ctor-example"`) for the 50 parametric-ctor conformance contracts.
Proves **universal** full-wrapper `compileHexSafe` hardening (`paramGatesForMethod`, `dispatchOps`,
hoisted `OP_CODESEPARATOR`, active `_codePart` length pin, `SCRIPT_VERIFY_CLEANSTACK`, and BIP-62
`SCRIPT_VERIFY_MINIMALDATA`) quantified over **ALL** well-typed exact-width constructor arguments
`ReadonlyCtorArgsValid p.properties ctorArgs`, directly on the parametric template! -/

section ParametricFullWrapper

open RunarVerification.Stack.CompSim.CompileHexSafeWrappers
open RunarVerification.Stack.CompSim.CompileHexSafeActivePins
open RunarVerification.Stack.CompSim.CompileHexSafeComplete

-- Tail-recursive O(1)-stack `canonOpsTemplate` so huge parametric crypto templates (up to
-- 1.96 MB `p384-wallet`, `post-quantum-slhdsa*`, `post-quantum-wots-plus`) never overflow the stack.
mutual
def canonOpTemplateFast : StackOp → StackOp
  | .placeholder idx nm => .placeholder idx nm
  | .ifOp thn none => .ifOp (canonOpsTemplateTR thn []) none
  | .ifOp thn (some []) => .ifOp (canonOpsTemplateTR thn []) none
  | .ifOp thn (some (e :: es)) =>
      .ifOp (canonOpsTemplateTR thn []) (some (canonOpsTemplateTR (e :: es) []))
  | op => canonOpExt op
termination_by op => sizeOf op

def canonOpsTemplateTR : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | op :: rest, acc => canonOpsTemplateTR rest (canonOpTemplateFast op :: acc)
termination_by ops _ => sizeOf ops
end

def canonOpsTemplateFast (ops : List StackOp) : List StackOp := canonOpsTemplateTR ops []

private theorem canonOpsTemplateTR_ind :
    ∀ (sz : Nat),
      (∀ (op : StackOp), sizeOf op ≤ sz → canonOpTemplateFast op = canonOpTemplate op) ∧
      (∀ (ops acc : List StackOp), sizeOf ops ≤ sz →
        canonOpsTemplateTR ops acc = acc.reverse ++ canonOpsTemplate ops) := by
  intro sz
  induction sz using Nat.strongRecOn with
  | ind n ih =>
      constructor
      · intro op hle
        cases op with
        | placeholder idx nm => simp [canonOpTemplateFast, canonOpTemplate]
        | ifOp thn els =>
            cases els with
            | none =>
                have hT : sizeOf thn < n := by
                  have : sizeOf thn < sizeOf (StackOp.ifOp thn none) := by simp_wf; omega
                  omega
                simp only [canonOpTemplateFast, canonOpTemplate]
                rw [(ih (sizeOf thn) hT).2 thn [] (Nat.le_refl _)]; simp
            | some e =>
                cases e with
                | nil =>
                    have hT : sizeOf thn < n := by
                      have : sizeOf thn < sizeOf (StackOp.ifOp thn (some [])) := by simp_wf; omega
                      omega
                    simp only [canonOpTemplateFast, canonOpTemplate]
                    rw [(ih (sizeOf thn) hT).2 thn [] (Nat.le_refl _)]; simp
                | cons eh et =>
                    have hT : sizeOf thn < n := by
                      have : sizeOf thn < sizeOf (StackOp.ifOp thn (some (eh :: et))) := by simp_wf; omega
                      omega
                    have hE : sizeOf (eh :: et) < n := by
                      have : sizeOf (eh :: et) < sizeOf (StackOp.ifOp thn (some (eh :: et))) := by simp_wf; omega
                      omega
                    simp only [canonOpTemplateFast, canonOpTemplate]
                    rw [(ih (sizeOf thn) hT).2 thn [] (Nat.le_refl _),
                        (ih (sizeOf (eh :: et)) hE).2 (eh :: et) [] (Nat.le_refl _)]; simp
        | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot
          | tuck | opcode _ | pushCodesepIndex | rawBytes _ => simp [canonOpTemplateFast, canonOpTemplate]
      · intro ops acc hle
        cases ops with
        | nil => simp [canonOpsTemplateTR, canonOpsTemplate]
        | cons op rest =>
            have hOp : sizeOf op < n := by
              have : sizeOf op < sizeOf (op :: rest) := by simp_wf; omega
              omega
            have hRest : sizeOf rest < n := by
              have : sizeOf rest < sizeOf (op :: rest) := by simp_wf; omega
              omega
            simp only [canonOpsTemplateTR, canonOpsTemplate]
            rw [(ih (sizeOf rest) hRest).2 rest (canonOpTemplateFast op :: acc) (Nat.le_refl _),
                (ih (sizeOf op) hOp).1 op (Nat.le_refl _)]
            simp [List.append_assoc]

theorem canonOpsTemplateFast_eq (ops : List StackOp) :
    canonOpsTemplateFast ops = canonOpsTemplate ops := by
  simpa [canonOpsTemplateFast] using (canonOpsTemplateTR_ind (sizeOf ops)).2 ops [] (Nat.le_refl _)

private theorem substitutePlaceholdersTree_append (args : Nat → PushVal) (xs ys : List StackOp) :
    substitutePlaceholdersTree args (xs ++ ys) =
    substitutePlaceholdersTree args xs ++ substitutePlaceholdersTree args ys := by
  induction xs with
  | nil => simp [substitutePlaceholdersTree]
  | cons x rest ih =>
      rw [List.cons_append, substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_2, ih]
      rfl

private theorem substitutePlaceholdersTreeOp_copyAtDepth (args : Nat → PushVal) (d : Nat) :
    substitutePlaceholdersTreeOp args (Pipeline.copyAtDepth d) = Pipeline.copyAtDepth d := by
  cases d with
  | zero => rfl
  | succ k => cases k <;> rfl

private theorem substitutePlaceholdersTree_booleanParamGateOps (args : Nat → PushVal) (d : Nat) :
    substitutePlaceholdersTree args (Pipeline.booleanParamGateOps d) = Pipeline.booleanParamGateOps d := by
  simp only [Pipeline.booleanParamGateOps, substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_1,
    substitutePlaceholdersTreeOp, substitutePlaceholdersTreeOp_copyAtDepth]

private theorem substitutePlaceholdersTree_widthParamGateOps (args : Nat → PushVal) (d w : Nat) :
    substitutePlaceholdersTree args (Pipeline.widthParamGateOps d w) = Pipeline.widthParamGateOps d w := by
  simp only [Pipeline.widthParamGateOps, substitutePlaceholdersTree.eq_2, substitutePlaceholdersTree.eq_1,
    substitutePlaceholdersTreeOp, substitutePlaceholdersTreeOp_copyAtDepth]

theorem substitutePlaceholdersTree_paramGatesForMethod (args : Nat → PushVal)
    (p : ANFProgram) (m : ANFMethod) :
    substitutePlaceholdersTree args (Pipeline.paramGatesForMethod p m) =
    Pipeline.paramGatesForMethod p m := by
  unfold Pipeline.paramGatesForMethod
  by_cases hPub : m.isPublic = true
  · simp only [hPub, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    suffices h : ∀ (idxs : List Nat) (acc : List StackOp),
        substitutePlaceholdersTree args acc = acc →
        substitutePlaceholdersTree args
          (idxs.foldl (init := acc) fun acc i =>
            match m.params[i]? with
            | some param =>
                if param.type == .bool then
                  acc ++ Pipeline.booleanParamGateOps (m.params.length - 1 - i)
                else match Pipeline.paramWidthGate? p m param with
                  | some w => acc ++ Pipeline.widthParamGateOps (m.params.length - 1 - i) w
                  | none => acc
            | none => acc) =
          idxs.foldl (init := acc) fun acc i =>
            match m.params[i]? with
            | some param =>
                if param.type == .bool then
                  acc ++ Pipeline.booleanParamGateOps (m.params.length - 1 - i)
                else match Pipeline.paramWidthGate? p m param with
                  | some w => acc ++ Pipeline.widthParamGateOps (m.params.length - 1 - i) w
                  | none => acc
            | none => acc from h (List.range m.params.length) [] rfl
    intro idxs
    induction idxs with
    | nil => intro acc hAcc; exact hAcc
    | cons i rest ih =>
        intro acc hAcc
        simp only [List.foldl_cons]
        apply ih
        cases hGet : m.params[i]? with
        | none => exact hAcc
        | some param =>
            dsimp only
            by_cases hB : (param.type == .bool) = true
            · simp only [hB, ↓reduceIte, substitutePlaceholdersTree_append, hAcc,
                substitutePlaceholdersTree_booleanParamGateOps]
            · simp only [hB, Bool.false_eq_true, ↓reduceIte]
              cases hW : Pipeline.paramWidthGate? p m param with
              | none => exact hAcc
              | some w =>
                  simp only [substitutePlaceholdersTree_append, hAcc,
                    substitutePlaceholdersTree_widthParamGateOps]
  · simp [hPub, substitutePlaceholdersTree]

private theorem allPlaceholdersInReadonlySlots_paramGatesForMethod (p : ANFProgram) (m : ANFMethod) :
    allPlaceholdersInReadonlySlots p.properties (Pipeline.paramGatesForMethod p m) = true := by
  unfold Pipeline.paramGatesForMethod
  by_cases hPub : m.isPublic = true
  · simp only [hPub, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    suffices h : ∀ (idxs : List Nat) (acc : List StackOp),
        allPlaceholdersInReadonlySlots p.properties acc = true →
        allPlaceholdersInReadonlySlots p.properties
          (idxs.foldl (init := acc) fun acc i =>
            match m.params[i]? with
            | some param =>
                if param.type == .bool then
                  acc ++ Pipeline.booleanParamGateOps (m.params.length - 1 - i)
                else match Pipeline.paramWidthGate? p m param with
                  | some w => acc ++ Pipeline.widthParamGateOps (m.params.length - 1 - i) w
                  | none => acc
            | none => acc) = true from h (List.range m.params.length) [] (by simp [allPlaceholdersInReadonlySlots])
    intro idxs
    induction idxs with
    | nil => intro acc hAcc; exact hAcc
    | cons i rest ih =>
        intro acc hAcc
        simp only [List.foldl_cons]
        apply ih
        cases hGet : m.params[i]? with
        | none => exact hAcc
        | some param =>
            dsimp only
            by_cases hB : (param.type == .bool) = true
            · simp only [hB, ↓reduceIte]
              apply allPlaceholdersInReadonlySlots_append_pc p.properties acc _ hAcc
              cases (m.params.length - 1 - i) with
              | zero => simp [Pipeline.booleanParamGateOps, Pipeline.copyAtDepth, allPlaceholdersInReadonlySlots]
              | succ k =>
                  cases k <;> simp [Pipeline.booleanParamGateOps, Pipeline.copyAtDepth, allPlaceholdersInReadonlySlots]
            · simp only [hB, Bool.false_eq_true, ↓reduceIte]
              cases hW : Pipeline.paramWidthGate? p m param with
              | none => exact hAcc
              | some w =>
                  apply allPlaceholdersInReadonlySlots_append_pc p.properties acc _ hAcc
                  cases (m.params.length - 1 - i) with
                  | zero => simp [Pipeline.widthParamGateOps, Pipeline.copyAtDepth, allPlaceholdersInReadonlySlots]
                  | succ k =>
                      cases k <;> simp [Pipeline.widthParamGateOps, Pipeline.copyAtDepth, allPlaceholdersInReadonlySlots]
  · simp [hPub, allPlaceholdersInReadonlySlots]

private theorem compEmittableOpsExt_append_pc (xs ys : List StackOp) :
    compEmittableOpsExt (xs ++ ys) = (compEmittableOpsExt xs && compEmittableOpsExt ys) := by
  induction xs with
  | nil => simp [compEmittableOpsExt]
  | cons x rest ih => simp only [List.cons_append, compEmittableOpsExt, ih, Bool.and_assoc]

private theorem emitOpsFast_append_pc (xs ys : List StackOp) :
    Emit.emitOpsFast (xs ++ ys) = Emit.emitOpsFast xs ++ Emit.emitOpsFast ys := by
  rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast,
      ← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
  induction xs with
  | nil => simp [Emit.emitOps, ByteArray.empty_append]
  | cons x rest ih => simp [Emit.emitOps, ih, ByteArray.append_assoc]

private theorem canonOpsExt_append_pc (xs ys : List StackOp) :
    canonOpsExt (xs ++ ys) = canonOpsExt xs ++ canonOpsExt ys := by
  induction xs with
  | nil => rfl
  | cons x rest ih => simp only [List.cons_append, canonOpsExt, ih]

/-- Helper: prepending `Pipeline.paramGatesForMethod p m` to an already-verified parametric body
preserves `runParsedBytes` identically under `ParamsSatisfyGates` (and preserves `CLEANSTACK`!). -/
private theorem runParsedBytes_paramGates_splice_eq
    (p : ANFProgram) (m : ANFMethod) (ctorArgs : Nat → PushVal)
    (baseFinal : List StackOp) (s : StackState)
    (hLen : m.params.length ≤ 32767)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hSlots : allPlaceholdersInReadonlySlots p.properties baseFinal = true)
    (hNoRP : noPlaceholderBeforeRollPick baseFinal = true)
    (hEmit : compEmittableOpsExt (foldPushRollPick baseFinal) = true)
    (hGates : ParamsSatisfyGates p m s) :
    let gates := Pipeline.paramGatesForMethod p m
    let wrappedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree (gates ++ baseFinal)) ctorArgs).toArray
    let bodyBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree baseFinal) ctorArgs).toArray
    Pipeline.Soundness.runParsedBytes wrappedBytes s =
    Pipeline.Soundness.runParsedBytes bodyBytes s := by
  let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
  let gates := Pipeline.paramGatesForMethod p m
  have hSlotsW : allPlaceholdersInReadonlySlots p.properties (gates ++ baseFinal) = true :=
    allPlaceholdersInReadonlySlots_append_pc p.properties gates baseFinal
      (allPlaceholdersInReadonlySlots_paramGatesForMethod p m) hSlots
  have hSpliceW :
      spliceConstructorSlots (opsToTemplatePartsTree (gates ++ baseFinal)) ctorArgs =
      spliceConstructorSlots (opsToTemplatePartsTree (gates ++ baseFinal)) normArgs :=
    spliceConstructorSlots_congr_on_slots p.properties ctorArgs normArgs (gates ++ baseFinal)
      (fun i pr hGet hRo => (normalizeReadonlyCtorArgs_eq_on_readonly p.properties ctorArgs i pr hGet hRo).symm)
      hSlotsW
  have hSpliceB :
      spliceConstructorSlots (opsToTemplatePartsTree baseFinal) ctorArgs =
      spliceConstructorSlots (opsToTemplatePartsTree baseFinal) normArgs :=
    spliceConstructorSlots_congr_on_slots p.properties ctorArgs normArgs baseFinal
      (fun i pr hGet hRo => (normalizeReadonlyCtorArgs_eq_on_readonly p.properties ctorArgs i pr hGet hRo).symm)
      hSlots
  have hSubW : substitutePlaceholdersTree normArgs (gates ++ baseFinal) =
      gates ++ substitutePlaceholdersTree normArgs baseFinal := by
    rw [substitutePlaceholdersTree_append, substitutePlaceholdersTree_paramGatesForMethod]
  have hFoldComm : foldPushRollPick (substitutePlaceholdersTree normArgs baseFinal) =
      substitutePlaceholdersTree normArgs (foldPushRollPick baseFinal) :=
    foldPushRollPick_subst_comm normArgs baseFinal hNoRP
  have hEmitSub : compEmittableOpsExt (substitutePlaceholdersTree normArgs (foldPushRollPick baseFinal)) = true :=
    compEmittableOpsExt_subst normArgs (normalizeReadonlyCtorArgs_emittable p.properties ctorArgs hValid)
      (foldPushRollPick baseFinal) hEmit
  have ⟨hEmG, hCanonG⟩ := paramGatesForMethod_emittable_and_canonRun p m hLen
  have hEmitAll : compEmittableOpsExt (gates ++ substitutePlaceholdersTree normArgs (foldPushRollPick baseFinal)) = true := by
    rw [compEmittableOpsExt_append_pc, hEmG, hEmitSub]; rfl
  have hBA : ∀ ba : ByteArray, ByteArray.mk ba.toList.toArray = ba := fun ba => by
    apply ByteArray.ext; simp [Parse.ByteArray.toList_eq_data_toList]
  have hWrappedEq : ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree (gates ++ baseFinal)) ctorArgs).toArray =
      Emit.emitOpsFast (gates ++ substitutePlaceholdersTree normArgs (foldPushRollPick baseFinal)) := by
    rw [hSpliceW, spliceConstructorSlots_tree_eq_directEmitFast, hBA, hSubW,
        emitOpsFast_append_pc, emitOpsFast_append_pc,
        ← Emit.EmitFastProof.emitOps_eq_emitOpsFast (substitutePlaceholdersTree normArgs baseFinal),
        ← Emit.EmitFastProof.emitOps_eq_emitOpsFast (substitutePlaceholdersTree normArgs (foldPushRollPick baseFinal)),
        ← hFoldComm, emitOps_foldPushRollPick]
  have hBodyEq : ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree baseFinal) ctorArgs).toArray =
      Emit.emitOpsFast (substitutePlaceholdersTree normArgs (foldPushRollPick baseFinal)) := by
    rw [hSpliceB, spliceConstructorSlots_tree_eq_directEmitFast, hBA,
        ← Emit.EmitFastProof.emitOps_eq_emitOpsFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast,
        ← hFoldComm, emitOps_foldPushRollPick]
  have hOkG := runOps_paramGatesForMethod_eq_ok p m s hGates
  have hCanonOk : runOps (canonOpsExt gates) s = .ok s := by
    have hC := hCanonG s; rw [hOkG] at hC
    change (runOps (canonOpsExt gates) s).toOption = some s at hC
    cases h1 : runOps (canonOpsExt gates) s with
    | error _ => rw [h1] at hC; cases hC
    | ok s' => rw [h1] at hC; cases hC; rfl
  dsimp only
  rw [hWrappedEq, hBodyEq]
  unfold Pipeline.Soundness.runParsedBytes
  rw [parseScript_emitOpsFast_of_compEmittableExt _ hEmitAll,
      parseScript_emitOpsFast_of_compEmittableExt _ hEmitSub]
  dsimp only
  rw [canonOpsExt_append_pc, Stack.Eval.runOps_append, hCanonOk]

/-- Helper: `checkMinimalDataBytes` holds for `spliceConstructorSlots` of `gates ++ baseFinal`
over ALL `ReadonlyCtorArgsValid` `ctorArgs`. -/
private theorem minimalData_paramGates_splice
    (p : ANFProgram) (m : ANFMethod) (ctorArgs : Nat → PushVal) (baseFinal : List StackOp)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hSlots : allPlaceholdersInReadonlySlots p.properties baseFinal = true)
    (hMinG : opsMinimalSafe (Pipeline.paramGatesForMethod p m) = true)
    (hMin : opsMinimalSafe baseFinal = true) :
    checkMinimalDataBytes
      (spliceConstructorSlots (opsToTemplatePartsTree (Pipeline.paramGatesForMethod p m ++ baseFinal)) ctorArgs) = true := by
  let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
  let gates := Pipeline.paramGatesForMethod p m
  have hSlotsW : allPlaceholdersInReadonlySlots p.properties (gates ++ baseFinal) = true :=
    allPlaceholdersInReadonlySlots_append_pc p.properties gates baseFinal
      (allPlaceholdersInReadonlySlots_paramGatesForMethod p m) hSlots
  have hSpliceW :
      spliceConstructorSlots (opsToTemplatePartsTree (gates ++ baseFinal)) ctorArgs =
      spliceConstructorSlots (opsToTemplatePartsTree (gates ++ baseFinal)) normArgs :=
    spliceConstructorSlots_congr_on_slots p.properties ctorArgs normArgs (gates ++ baseFinal)
      (fun i pr hGet hRo => (normalizeReadonlyCtorArgs_eq_on_readonly p.properties ctorArgs i pr hGet hRo).symm)
      hSlotsW
  have hMinW : opsMinimalSafe (gates ++ baseFinal) = true :=
    opsMinimalSafe_append_pc hMinG hMin
  rw [hSpliceW]
  exact spliceConstructorSlots_tree_minimalData (gates ++ baseFinal) normArgs hMinW
    (normalizeReadonlyCtorArgs_minimalSafe p.properties ctorArgs hValid)

/-- **Wave 98 Universal Parametric Full-Wrapper Checker 1 (Single-Method Stateless CF / NestedCall):**
Certifies single-method stateless parametric templates WITH `Pipeline.paramGatesForMethod`,
universal `CLEANSTACK`, and BIP-62 `MINIMALDATA` across ALL valid constructor arguments! -/
def checkParametricCompileHexCF (p : ANFProgram) : Bool :=
  if !(parametricCtorCFVerifiedB p || parametricCtorCFFuelVerifiedB p) then false
  else
    match p.methods.filter (·.isPublic) with
    | [m] =>
        let stack := compileHexStackOf p
        match Emit.publicMethodsOf stack with
        | [sm] =>
            let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
            let folded := foldPushRollPickFast baseFinal
            let preBytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
            decide (m.params.length ≤ 32767) &&
            stackOpsEqC sm.ops (Pipeline.paramGatesForMethod p m ++ baseFinal) &&
            opsMinimalSafe (Pipeline.paramGatesForMethod p m) &&
            checkCleanStackParsedC (canonOpsTemplateFast folded) m.params.length &&
            !(hasCodePartLenPinBA preBytes)
        | _ => false
    | _ => false

/-- **Wave 98 Universal Parametric Full-Wrapper Capstone 1a (`parametricCtor_compileHexSafe_cf_acceptAgreesClean`):** -/
theorem parametricCtor_compileHexSafe_cf_acceptAgreesClean
    (p : ANFProgram) (m : ANFMethod) (sm : StackMethod)
    (ctorArgs : Nat → PushVal) (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCF : parametricCtorCFVerifiedB p = true)
    (hVer : checkParametricCompileHexCF p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hStackPub : Emit.publicMethodsOf (compileHexStackOf p) = [sm])
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p m initialStack) :
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree sm.ops) ctorArgs).toArray
    acceptAgreesClean
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree sm.ops) ctorArgs) = true ∧
    (∀ sFinal,
      Pipeline.Soundness.runParsedBytes deployedBytes initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have hVer' := hVer
  unfold checkParametricCompileHexCF at hVer'
  simp only [hCF, Bool.true_or, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub, hStackPub,
    Bool.and_eq_true, decide_eq_true_eq] at hVer'
  obtain ⟨⟨⟨⟨hLen, hOpsEqC⟩, hMinG⟩, hCleanFast⟩, _⟩ := hVer'
  have hSmOps : sm.ops = Pipeline.paramGatesForMethod p m ++
      Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops :=
    stackOpsEqC_sound _ _ hOpsEqC
  have hClean : checkCleanStackParsed
      (canonOpsTemplate (foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops)))
      m.params.length = true := by
    simpa [checkCleanStackParsedC_eq, canonOpsTemplateFast_eq, ← foldPushRollPick_eq_foldPushRollPickFast] using hCleanFast
  have hCF' := hCF
  unfold parametricCtorCFVerifiedB at hCF'
  cases hWF : WF.programIsWF p with | false => simp [hWF] at hCF' | true =>
  cases hDistP : distinctNamesPC (p.properties.map (·.name)) with | false => simp [hWF, hDistP] at hCF' | true =>
  cases hSup : allUnboundReadonlySupported p.properties with | false => simp [hWF, hDistP, hSup] at hCF' | true =>
  simp only [hWF, hDistP, hSup, hPub, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
    checkParametricPublicMethod, Bool.and_eq_true] at hCF'
  have hFuelM := hCF'.2
  unfold checkParametricPublicMethodFuel at hFuelM
  repeat (split at hFuelM; · cases hFuelM)
  simp only [Bool.and_eq_true] at hFuelM
  obtain ⟨⟨⟨⟨⟨_, hSlots⟩, hNoRP⟩, hEmit⟩, hMin⟩, _⟩ := hFuelM
  have hBase := parametricCtor_cf_splice_acceptAgreesClean p m ctorArgs Γ0 initialAnf initialStack
    hCF hPub hClean hValid hΓ0 hInv hAlt0 hT hProps hParams
  have hRunEq := runParsedBytes_paramGates_splice_eq p m ctorArgs
    (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops) initialStack
    hLen hValid hSlots hNoRP hEmit hGates
  have hMinW := minimalData_paramGates_splice p m ctorArgs
    (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops)
    hValid hSlots hMinG hMin
  have hShape : ∀ sFinal,
      Pipeline.Soundness.runParsedBytes
        (ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree
          (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops)) ctorArgs).toArray)
        initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = [] := by
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
    have hSpliceEq :
        spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs =
        spliceConstructorSlots (opsToTemplatePartsTree finalOps) normArgs :=
      spliceConstructorSlots_congr_on_slots p.properties ctorArgs normArgs finalOps
        (fun i pr hGet hRo => (normalizeReadonlyCtorArgs_eq_on_readonly p.properties ctorArgs i pr hGet hRo).symm)
        hSlots
    have hFoldComm : foldPushRollPick (substitutePlaceholdersTree normArgs finalOps) =
        substitutePlaceholdersTree normArgs (foldPushRollPick finalOps) :=
      foldPushRollPick_subst_comm normArgs finalOps hNoRP
    have hEmitSub : compEmittableOpsExt (substitutePlaceholdersTree normArgs (foldPushRollPick finalOps)) = true :=
      compEmittableOpsExt_subst normArgs (normalizeReadonlyCtorArgs_emittable p.properties ctorArgs hValid)
        (foldPushRollPick finalOps) hEmit
    have hBytesEq : ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray =
        Emit.emitOpsFast (substitutePlaceholdersTree normArgs (foldPushRollPick finalOps)) := by
      rw [hSpliceEq, spliceConstructorSlots_tree_eq_directEmitFast]
      have hBA : ByteArray.mk (Emit.emitOpsFast (substitutePlaceholdersTree normArgs finalOps)).toList.toArray =
          Emit.emitOpsFast (substitutePlaceholdersTree normArgs finalOps) := by
        apply ByteArray.ext; simp [Parse.ByteArray.toList_eq_data_toList]
      rw [hBA, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast,
          ← hFoldComm, emitOps_foldPushRollPick]
    have hParse : Parse.parseScript (ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray) =
        .ok (canonOpsExt (substitutePlaceholdersTree normArgs (foldPushRollPick finalOps))) := by
      rw [hBytesEq, parseScript_emitOpsFast_of_compEmittableExt _ hEmitSub]
    have hCleanBytes : checkCleanStackBytes
        (ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray)
        m.params.length = true := by
      unfold checkCleanStackBytes; rw [hParse]
      exact checkCleanStackParsed_canon_subst (foldPushRollPick finalOps) m.params.length normArgs hClean
    have hLen0 : initialStack.stack.length = m.params.length := by rw [hInv.lenEq]; simp
    exact (runParsedBytes_cleanStackParsed_shape _ m.params.length initialStack hCleanBytes hLen0 hAlt0).1
  dsimp only
  rw [hSmOps]
  exact ⟨by rw [hRunEq]; exact hBase.1, hMinW, fun sF hOk => hShape sF (hRunEq ▸ hOk)⟩

/-- **Wave 98 Universal Parametric Full-Wrapper Capstone 1b (`parametricCtor_compileHexSafe_cf_nestedCall_acceptAgreesClean`):** -/
theorem parametricCtor_compileHexSafe_cf_nestedCall_acceptAgreesClean
    (p : ANFProgram) (m : ANFMethod) (sm : StackMethod)
    (ctorArgs : Nat → PushVal) (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCF : parametricCtorCFFuelVerifiedB p = true)
    (hVer : checkParametricCompileHexCF p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hStackPub : Emit.publicMethodsOf (compileHexStackOf p) = [sm])
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p m initialStack) :
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree sm.ops) ctorArgs).toArray
    acceptAgreesClean
      (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree sm.ops) ctorArgs) = true ∧
    (∀ sFinal,
      Pipeline.Soundness.runParsedBytes deployedBytes initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have hVer' := hVer
  unfold checkParametricCompileHexCF at hVer'
  simp only [hCF, Bool.or_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub, hStackPub,
    Bool.and_eq_true, decide_eq_true_eq] at hVer'
  obtain ⟨⟨⟨⟨hLen, hOpsEqC⟩, hMinG⟩, hCleanFast⟩, _⟩ := hVer'
  have hSmOps : sm.ops = Pipeline.paramGatesForMethod p m ++
      Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops :=
    stackOpsEqC_sound _ _ hOpsEqC
  have hClean : checkCleanStackParsed
      (canonOpsTemplate (foldPushRollPick (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops)))
      m.params.length = true := by
    simpa [checkCleanStackParsedC_eq, canonOpsTemplateFast_eq, ← foldPushRollPick_eq_foldPushRollPickFast] using hCleanFast
  have hCF' := hCF
  unfold parametricCtorCFFuelVerifiedB at hCF'
  cases hWF : WF.programIsWF p with | false => simp [hWF] at hCF' | true =>
  cases hDistP : distinctNamesPC (p.properties.map (·.name)) with | false => simp [hWF, hDistP] at hCF' | true =>
  cases hSup : allUnboundReadonlySupported p.properties with | false => simp [hWF, hDistP, hSup] at hCF' | true =>
  simp only [hWF, hDistP, hSup, hPub, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hCF'
  unfold checkParametricPublicMethodFuel at hCF'
  repeat (split at hCF'; · cases hCF')
  simp only [Bool.and_eq_true] at hCF'
  obtain ⟨⟨⟨⟨⟨_, hSlots⟩, hNoRP⟩, hEmit⟩, hMin⟩, _⟩ := hCF'
  have hBase := parametricCtor_cf_nestedCall_splice_acceptAgrees p m ctorArgs Γ0 initialAnf initialStack
    hCF hPub hValid hΓ0 hInv hAlt0 hT hProps hParams
  have hRunEq := runParsedBytes_paramGates_splice_eq p m ctorArgs
    (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops) initialStack
    hLen hValid hSlots hNoRP hEmit hGates
  have hMinW := minimalData_paramGates_splice p m ctorArgs
    (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops)
    hValid hSlots hMinG hMin
  let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
  have hSpliceEq :
      spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs =
      spliceConstructorSlots (opsToTemplatePartsTree finalOps) normArgs :=
    spliceConstructorSlots_congr_on_slots p.properties ctorArgs normArgs finalOps
      (fun i pr hGet hRo => (normalizeReadonlyCtorArgs_eq_on_readonly p.properties ctorArgs i pr hGet hRo).symm)
      hSlots
  have hFoldComm : foldPushRollPick (substitutePlaceholdersTree normArgs finalOps) =
      substitutePlaceholdersTree normArgs (foldPushRollPick finalOps) :=
    foldPushRollPick_subst_comm normArgs finalOps hNoRP
  have hEmitSub : compEmittableOpsExt (substitutePlaceholdersTree normArgs (foldPushRollPick finalOps)) = true :=
    compEmittableOpsExt_subst normArgs (normalizeReadonlyCtorArgs_emittable p.properties ctorArgs hValid)
      (foldPushRollPick finalOps) hEmit
  have hBytesEq : ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray =
      Emit.emitOpsFast (substitutePlaceholdersTree normArgs (foldPushRollPick finalOps)) := by
    rw [hSpliceEq, spliceConstructorSlots_tree_eq_directEmitFast]
    have hBA : ByteArray.mk (Emit.emitOpsFast (substitutePlaceholdersTree normArgs finalOps)).toList.toArray =
        Emit.emitOpsFast (substitutePlaceholdersTree normArgs finalOps) := by
      apply ByteArray.ext; simp [Parse.ByteArray.toList_eq_data_toList]
    rw [hBA, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast,
        ← hFoldComm, emitOps_foldPushRollPick]
  have hParse : Parse.parseScript (ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray) =
      .ok (canonOpsExt (substitutePlaceholdersTree normArgs (foldPushRollPick finalOps))) := by
    rw [hBytesEq, parseScript_emitOpsFast_of_compEmittableExt _ hEmitSub]
  have hCleanBytes : checkCleanStackBytes
      (ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray)
      m.params.length = true := by
    unfold checkCleanStackBytes; rw [hParse]
    exact checkCleanStackParsed_canon_subst (foldPushRollPick finalOps) m.params.length normArgs hClean
  have hLen0 : initialStack.stack.length = m.params.length := by rw [hInv.lenEq]; simp
  have ⟨hShape, hCleanEq⟩ := runParsedBytes_cleanStackParsed_shape _ m.params.length initialStack hCleanBytes hLen0 hAlt0
  dsimp only
  rw [hSmOps]
  refine ⟨?_, hMinW, fun sF hOk => hShape sF (hRunEq ▸ hOk)⟩
  unfold acceptAgreesClean
  rw [hRunEq, hCleanEq]
  exact hBase.1

/-- **Wave 98 Universal Parametric Full-Wrapper Checker 2 (WOTS+ Tail — `post-quantum-wots-plus`):** -/
def checkParametricCompileHexWotsTail (p : ANFProgram) : Bool :=
  if !parametricCtorWotsTailVerifiedB p then false
  else
    match p.methods.filter (·.isPublic) with
    | [m] =>
        let stack := compileHexStackOf p
        match Emit.publicMethodsOf stack with
        | [sm] =>
            let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
            let preBytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
            let nPref := baseFinal.length - wotsPlusBodyOpsTail.length
            let prefOps := baseFinal.take nPref
            let tailOps := baseFinal.drop nPref
            decide (m.params.length ≤ 32767) &&
            stackOpsEqC tailOps wotsPlusBodyOpsTail &&
            stackOpsEqC sm.ops (Pipeline.paramGatesForMethod p m ++ baseFinal) &&
            opsMinimalSafe (Pipeline.paramGatesForMethod p m) &&
            allPlaceholdersInReadonlySlots p.properties prefOps &&
            noPlaceholderBeforeRollPick prefOps &&
            compEmittableOpsExt (foldPushRollPick prefOps) &&
            opsMinimalSafe prefOps &&
            !(hasCodePartLenPinBA preBytes)
        | _ => false
    | _ => false

private theorem wotsTail_emit_head_notPR_pc :
    ∀ b bs', (Emit.emitOpsFast wotsPlusBodyOpsTail).toList = b :: bs' → b ≠ 0x79 ∧ b ≠ 0x7a := by
  intro b bs' h
  rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast] at h
  have hHead : ∃ rest, wotsPlusBodyOpsTail = .opcode "OP_SIZE" :: rest := by
    unfold wotsPlusBodyOpsTail; exact ⟨_, rfl⟩
  obtain ⟨rest, hTail⟩ := hHead
  rw [hTail] at h
  have hCons : (Emit.emitOps (.opcode "OP_SIZE" :: rest)).toList =
      (0x82 : UInt8) :: (Emit.emitOps rest).toList := by
    change (Emit.emitStackOp (.opcode "OP_SIZE") ++ Emit.emitOps rest).toList = _
    rw [Script.Parse.ByteArray.toList_append,
        show (Emit.emitStackOp (.opcode "OP_SIZE")).toList = [0x82] by decide +kernel]
    rfl
  rw [hCons] at h; cases h; decide +kernel

/-- **Wave 98 Universal Parametric Full-Wrapper Capstone 2 (`parametricCtor_compileHexSafe_wotsTail_acceptAgrees`):** -/
theorem parametricCtor_compileHexSafe_wotsTail_acceptAgrees
    (hSha32 : ∀ b, (ANF.Eval.Crypto.sha256 b).size = 32)
    (p : ANFProgram) (m : ANFMethod) (sm : StackMethod)
    (ctorArgs : Nat → PushVal) (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hWT : parametricCtorWotsTailVerifiedB p = true)
    (hVer : checkParametricCompileHexWotsTail p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hStackPub : Emit.publicMethodsOf (compileHexStackOf p) = [sm])
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p m initialStack) :
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree sm.ops) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree sm.ops) ctorArgs) = true := by
  have hVer' := hVer
  unfold checkParametricCompileHexWotsTail at hVer'
  simp only [hWT, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub, hStackPub,
    Bool.and_eq_true, decide_eq_true_eq] at hVer'
  obtain ⟨⟨⟨⟨⟨⟨⟨⟨hLen, hTailEqC⟩, hOpsEqC⟩, hMinG⟩, hSlotsP⟩, hNoRPP⟩, hEmitP⟩, hMinP⟩, _⟩ := hVer'
  let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  let nPref := baseFinal.length - wotsPlusBodyOpsTail.length
  let prefOps := baseFinal.take nPref
  have hTailEq : baseFinal.drop nPref = wotsPlusBodyOpsTail := stackOpsEqC_sound _ _ hTailEqC
  have hFinalEq : baseFinal = prefOps ++ wotsPlusBodyOpsTail := by
    rw [← hTailEq]; exact (List.take_append_drop nPref baseFinal).symm
  have hSmOps : sm.ops = Pipeline.paramGatesForMethod p m ++ baseFinal :=
    stackOpsEqC_sound _ _ hOpsEqC
  have hBase := parametricCtor_wotsTail_splice_acceptAgrees hSha32 p m ctorArgs Γ0 initialAnf initialStack
    hWT hPub hValid hΓ0 hInv hAlt0 hT hProps hParams
  have hSlotsW : allPlaceholdersInReadonlySlots p.properties baseFinal = true := by
    rw [hFinalEq]
    exact allPlaceholdersInReadonlySlots_append_pc p.properties prefOps wotsPlusBodyOpsTail hSlotsP
      (allPlaceholdersInReadonlySlots_of_noPH p.properties wotsPlusBodyOpsTail hasPlaceholderOps_wotsPlusBodyOpsTail)
  have hMinB : opsMinimalSafe baseFinal = true := by
    rw [hFinalEq]
    exact opsMinimalSafe_append_pc hMinP opsMinimalSafe_wotsPlusBodyOpsTail
  have hMinW := minimalData_paramGates_splice p m ctorArgs baseFinal hValid hSlotsW hMinG hMinB
  let normArgs := normalizeReadonlyCtorArgs p.properties ctorArgs
  let gates := Pipeline.paramGatesForMethod p m
  have hSlotsAll : allPlaceholdersInReadonlySlots p.properties (gates ++ baseFinal) = true :=
    allPlaceholdersInReadonlySlots_append_pc p.properties gates baseFinal
      (allPlaceholdersInReadonlySlots_paramGatesForMethod p m) hSlotsW
  have hSpliceAll :
      spliceConstructorSlots (opsToTemplatePartsTree (gates ++ baseFinal)) ctorArgs =
      spliceConstructorSlots (opsToTemplatePartsTree (gates ++ baseFinal)) normArgs :=
    spliceConstructorSlots_congr_on_slots p.properties ctorArgs normArgs (gates ++ baseFinal)
      (fun i pr hGet hRo => (normalizeReadonlyCtorArgs_eq_on_readonly p.properties ctorArgs i pr hGet hRo).symm)
      hSlotsAll
  have hSpliceBase :
      spliceConstructorSlots (opsToTemplatePartsTree baseFinal) ctorArgs =
      spliceConstructorSlots (opsToTemplatePartsTree baseFinal) normArgs :=
    spliceConstructorSlots_congr_on_slots p.properties ctorArgs normArgs baseFinal
      (fun i pr hGet hRo => (normalizeReadonlyCtorArgs_eq_on_readonly p.properties ctorArgs i pr hGet hRo).symm)
      hSlotsW
  have hSubBase : substitutePlaceholdersTree normArgs baseFinal =
      substitutePlaceholdersTree normArgs prefOps ++ wotsPlusBodyOpsTail := by
    rw [hFinalEq, substitutePlaceholdersTree_append,
        substitutePlaceholdersTree_eq_self normArgs wotsPlusBodyOpsTail hasPlaceholderOps_wotsPlusBodyOpsTail]
  have hFoldCommP : foldPushRollPick (substitutePlaceholdersTree normArgs prefOps) =
      substitutePlaceholdersTree normArgs (foldPushRollPick prefOps) :=
    foldPushRollPick_subst_comm normArgs prefOps hNoRPP
  have hEmitSubP : compEmittableOpsExt (substitutePlaceholdersTree normArgs (foldPushRollPick prefOps)) = true :=
    compEmittableOpsExt_subst normArgs (normalizeReadonlyCtorArgs_emittable p.properties ctorArgs hValid)
      (foldPushRollPick prefOps) hEmitP
  have ⟨hEmG, hCanonG⟩ := paramGatesForMethod_emittable_and_canonRun p m hLen
  have hEmitGP : compEmittableOpsExt (gates ++ substitutePlaceholdersTree normArgs (foldPushRollPick prefOps)) = true := by
    rw [compEmittableOpsExt_append_pc, hEmG, hEmitSubP]; rfl
  have hBA : ∀ ba : ByteArray, ByteArray.mk ba.toList.toArray = ba := fun ba => by
    apply ByteArray.ext; simp [Parse.ByteArray.toList_eq_data_toList]
  have hBaseBytes : ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree baseFinal) ctorArgs).toArray =
      Emit.emitOpsFast (substitutePlaceholdersTree normArgs (foldPushRollPick prefOps) ++ wotsPlusBodyOpsTail) := by
    rw [hSpliceBase, spliceConstructorSlots_tree_eq_directEmitFast, hBA, hSubBase,
        emitOpsFast_append_pc, emitOpsFast_append_pc,
        ← Emit.EmitFastProof.emitOps_eq_emitOpsFast (substitutePlaceholdersTree normArgs prefOps),
        ← Emit.EmitFastProof.emitOps_eq_emitOpsFast (substitutePlaceholdersTree normArgs (foldPushRollPick prefOps)),
        ← hFoldCommP, emitOps_foldPushRollPick]
  have hWrapBytes : ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree (gates ++ baseFinal)) ctorArgs).toArray =
      Emit.emitOpsFast ((gates ++ substitutePlaceholdersTree normArgs (foldPushRollPick prefOps)) ++ wotsPlusBodyOpsTail) := by
    rw [hSpliceAll, spliceConstructorSlots_tree_eq_directEmitFast, hBA,
        substitutePlaceholdersTree_append, substitutePlaceholdersTree_paramGatesForMethod, hSubBase,
        emitOpsFast_append_pc, emitOpsFast_append_pc, emitOpsFast_append_pc, emitOpsFast_append_pc,
        ← Emit.EmitFastProof.emitOps_eq_emitOpsFast (substitutePlaceholdersTree normArgs prefOps),
        ← Emit.EmitFastProof.emitOps_eq_emitOpsFast (substitutePlaceholdersTree normArgs (foldPushRollPick prefOps)),
        ← hFoldCommP, emitOps_foldPushRollPick, ByteArray.append_assoc]
  have hParseBase := parseScript_emitOpsFast_append_of_compEmittableExt
    (substitutePlaceholdersTree normArgs (foldPushRollPick prefOps))
    wotsPlusBodyOpsTail wotsPlusBodyOpsTailParsed hEmitSubP
    wotsTail_emit_head_notPR_pc parseScript_emitOpsFast_wotsPlusBodyOpsTail
  have hParseWrap := parseScript_emitOpsFast_append_of_compEmittableExt
    (gates ++ substitutePlaceholdersTree normArgs (foldPushRollPick prefOps))
    wotsPlusBodyOpsTail wotsPlusBodyOpsTailParsed hEmitGP
    wotsTail_emit_head_notPR_pc parseScript_emitOpsFast_wotsPlusBodyOpsTail
  have hOkG := runOps_paramGatesForMethod_eq_ok p m initialStack hGates
  have hCanonOk : runOps (canonOpsExt gates) initialStack = .ok initialStack := by
    have hC := hCanonG initialStack; rw [hOkG] at hC
    change (runOps (canonOpsExt gates) initialStack).toOption = some initialStack at hC
    cases h1 : runOps (canonOpsExt gates) initialStack with
    | error _ => rw [h1] at hC; cases hC
    | ok s' => rw [h1] at hC; cases hC; rfl
  have hRunEq :
      Pipeline.Soundness.runParsedBytes
        (ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree (gates ++ baseFinal)) ctorArgs).toArray)
        initialStack =
      Pipeline.Soundness.runParsedBytes
        (ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree baseFinal) ctorArgs).toArray)
        initialStack := by
    rw [hWrapBytes, hBaseBytes]
    unfold Pipeline.Soundness.runParsedBytes
    rw [hParseWrap, hParseBase]; dsimp only
    rw [canonOpsExt_append_pc, List.append_assoc, Stack.Eval.runOps_append, hCanonOk]
  dsimp only
  rw [hSmOps, hRunEq]
  exact ⟨hBase.1, hMinW⟩

/-- **Wave 98 Universal Parametric Full-Wrapper Checker 3 (Multi-Method Stateless Dispatch / NestedCall):** -/
def checkParametricCompileHexStatelessArm (p : ANFProgram) (m : ANFMethod) (sm : StackMethod) : Bool :=
  let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
  let folded := foldPushRollPickFast baseFinal
  decide (m.params.length ≤ 32767) &&
  stackOpsEqC sm.ops (Pipeline.paramGatesForMethod p m ++ baseFinal) &&
  checkCleanStackParsedC (canonOpsTemplateFast folded) m.params.length

def checkParametricCompileHexDispatch (p : ANFProgram) : Bool :=
  if !(parametricCtorDispatchVerifiedB p || parametricCtorDispatchFuelVerifiedB p) then false
  else
    let pubAnf := p.methods.filter (·.isPublic)
    let stack := compileHexStackOf p
    let pubStack := Emit.publicMethodsOf stack
    let preBytes := Emit.appendBA (Pipeline.r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
    decide (2 ≤ pubAnf.length) &&
    decide (pubAnf.length ≤ 17) &&
    decide (pubAnf.length = pubStack.length) &&
    (pubAnf.zip pubStack).all (fun pair => checkParametricCompileHexStatelessArm p pair.1 pair.2) &&
    !(hasCodePartLenPinBA preBytes)

/-- Helper: check that every op in `ops` contains zero `.placeholder` constructors. -/
def noPlaceholdersOps : List StackOp → Bool
  | [] => true
  | .placeholder _ _ :: _ => false
  | .ifOp thn none :: rest => noPlaceholdersOps thn && noPlaceholdersOps rest
  | .ifOp thn (some els) :: rest =>
      noPlaceholdersOps thn && noPlaceholdersOps els && noPlaceholdersOps rest
  | _ :: rest => noPlaceholdersOps rest

/-- **Wave 98 Universal Parametric Full-Wrapper Checker 4 & 5 (Stateful Single & Stateful Dispatch):**
Certifies parametric stateful templates WITH `r010CodeSeparatorPrologue`, `paramGatesForMethod`,
hoisted `OP_CODESEPARATOR` stripping, active `_codePart` length pin alignment (`checkCompileHexPinAlignedTR`),
and universal `CLEANSTACK` (`checkCleanStackParsedC (canonOpsTemplateFast ...)`) across ALL
well-typed constructor arguments (including mixed stateful + stateless dispatch arms)! -/
def checkParametricCompileHexStatefulArm (p : ANFProgram) (m : ANFMethod) (sm : StackMethod)
    (flag : Option Nat) : Bool :=
  if !(decide (m.params.length ≤ 32767)) then false
  else
    match initialParamTypes? m.params, peelParamGates p m sm.ops with
    | some Γ0, some uBody =>
        let usesCode := methodUsesCodePart p.methods p.properties m
        let initTypes := statefulInitialTypes Γ0 usesCode
        let baseFinal := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
        let hasHoist := (Lower.lower p).methods.any (·.needsCodeSeparator)
        match splitAtRawBytes baseFinal, splitAtRawBytes uBody with
        | some (basePreFin, baseBlob, basePostFin), some (uPre, uBlob, uPost) =>
            match structureFlatIfs basePreFin, structureFlatIfs basePostFin,
                  structureFlatIfs uPre, structureFlatIfs uPost with
            | some basePreS, some basePostS, some uPreS, some uPostS =>
                let expectedPreS := if hasHoist then Lower.stripCodeSeparators basePreS else basePreS
                let expectedPostS := if hasHoist then Lower.stripCodeSeparators basePostS else basePostS
                match checkStackTypesIf (substitutePlaceholdersTree (canonicalCtorArgs p.properties) uPreS) (initTypes, []) with
                | some (.tBytes :: midTail, []) =>
                    validPushTxFlagByteB (pushTxFlagByte flag) &&
                    (baseBlob.data == uBlob.data) &&
                    allPlaceholdersInReadonlySlots p.properties uPreS &&
                    stackOpsEqC uPreS expectedPreS &&
                    stackOpsEqC uPostS expectedPostS &&
                    checkCleanStackParsedC (canonOpsTemplateFast (foldPushRollPickFast uPostS)) (midTail.length + 1)
                | _ => false
            | _, _, _, _ => false
        | _, _ => false
    | _, _ => false

def checkParametricCompileHexStateful (p : ANFProgram) : Bool :=
  if !(parametricCtorStatefulLowSVerifiedB p || parametricCtorStatefulLowSFuelVerifiedB p) then false
  else if !checkCompileHexPinAlignedTR p then false
  else
    match p.methods.filter (·.isPublic) with
    | [m] =>
        match splitStatefulBody m.body with
        | none => false
        | some sp =>
            let stack := compileHexStackOf p
            match Emit.publicMethodsOf stack with
            | [sm] =>
                checkParametricCompileHexStatefulArm p m sm sp.flag &&
                programMinimalSafeC stack
            | _ => false
    | _ => false

def checkParametricCompileHexStatefulDispatch (p : ANFProgram) : Bool :=
  if !(parametricCtorStatefulDispatchLowSVerifiedB p || parametricCtorStatefulDispatchLowSFuelVerifiedB p) then false
  else if !checkCompileHexPinAlignedTR p then false
  else
    let pubAnf := p.methods.filter (·.isPublic)
    let stack := compileHexStackOf p
    let pubStack := Emit.publicMethodsOf stack
    decide (2 ≤ pubAnf.length) &&
    decide (pubAnf.length ≤ 17) &&
    decide (pubAnf.length = pubStack.length) &&
    pubAnf.any (fun m => (splitStatefulBody m.body).isSome) &&
    (pubAnf.zip pubStack).all (fun pair =>
      match splitStatefulBody pair.1.body with
      | some sp => checkParametricCompileHexStatefulArm p pair.1 pair.2 sp.flag
      | none => checkParametricCompileHexStatelessArm p pair.1 pair.2) &&
    programMinimalSafeC stack

/-- Unified kernel-verified selector for universal parametric full-wrapper `compileHexSafe`
hardening (Wave 98, closing F2's `canonical-ctor-example` hardening fallback!). -/
inductive ParametricStrictVerifyKind where
  | parametricCf
  | parametricCfNestedCall
  | parametricWotsTail
  | parametricDispatch
  | parametricDispatchNestedCall
  | parametricStatefulLowS
  | parametricStatefulNestedCallLowS
  | parametricStatefulDispatchLowS
  | parametricStatefulDispatchNestedCallLowS
  deriving Repr, DecidableEq, BEq

def ParametricStrictVerifyKind.theoremName : ParametricStrictVerifyKind → String
  | .parametricCf =>
      "RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_compileHexSafe_cf_acceptAgreesClean"
  | .parametricCfNestedCall =>
      "RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_compileHexSafe_cf_nestedCall_acceptAgreesClean"
  | .parametricWotsTail =>
      "RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_compileHexSafe_wotsTail_acceptAgrees"
  | .parametricDispatch =>
      "RunarVerification.Stack.CompSim.ParametricCtor.parametricCtor_dispatch_splice_acceptAgrees"
  | .parametricDispatchNestedCall =>
      "RunarVerification.Stack.CompSim.ParametricCtor.parametricCtor_dispatch_nestedCall_splice_acceptAgrees"
  | .parametricStatefulLowS =>
      "RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_stateful_sdkGetLockingScript_bsvConsensus_txBound_acceptAgrees"
  | .parametricStatefulNestedCallLowS =>
      "RunarVerification.Stack.CompSim.ParametricCtorStateful.parametricCtor_stateful_nestedCall_splice_acceptAgrees_lowS"
  | .parametricStatefulDispatchLowS =>
      "RunarVerification.Stack.CompSim.ParametricCtorComplete.parametricCtor_statefulDispatch_sdkGetLockingScript_bsvConsensus_txBound_acceptAgrees"
  | .parametricStatefulDispatchNestedCallLowS =>
      "RunarVerification.Stack.CompSim.ParametricCtorStateful.parametricCtor_statefulDispatch_nestedCall_splice_acceptAgrees_lowS"

/-- Wave 107 (Audit F1): `true` iff the advertised `ParametricStrictVerifyKind.theoremName`
actually proves `acceptAgreesClean` + final height `1` + empty altstack. Callers MUST NOT
copy `theoremName` into `cleanStackTheorem` when `hasCleanStack = false`! -/
def ParametricStrictVerifyKind.hasCleanStack : ParametricStrictVerifyKind → Bool
  | .parametricCf => true
  | .parametricCfNestedCall => true
  | _ => false

/-- Wave 107 (Audit F1): `true` iff the advertised `ParametricStrictVerifyKind.theoremName`
proves the full `compileHexSafe` wrapped instruction stream (`paramGatesForMethod ++ baseFinal`),
as opposed to the base-splice theorem (`compileSafe` / `dispatchOps`). -/
def ParametricStrictVerifyKind.coversCompileHexWrappers : ParametricStrictVerifyKind → Bool
  | .parametricCf => true
  | .parametricCfNestedCall => true
  | .parametricWotsTail => true
  | _ => false

def checkParametricStrictVerifyKind (p : ANFProgram) : Option ParametricStrictVerifyKind :=
  match p.methods.filter (·.isPublic) with
  | [_] =>
      if parametricCtorCFVerifiedB p && checkParametricCompileHexCF p then
        some .parametricCf
      else if parametricCtorCFFuelVerifiedB p && checkParametricCompileHexCF p then
        some .parametricCfNestedCall
      else if checkParametricCompileHexWotsTail p then
        some .parametricWotsTail
      else if parametricCtorStatefulLowSVerifiedB p && checkParametricCompileHexStateful p then
        some .parametricStatefulLowS
      else if parametricCtorStatefulLowSFuelVerifiedB p && checkParametricCompileHexStateful p then
        some .parametricStatefulNestedCallLowS
      else none
  | _ :: _ :: _ =>
      if parametricCtorDispatchVerifiedB p && checkParametricCompileHexDispatch p then
        some .parametricDispatch
      else if parametricCtorDispatchFuelVerifiedB p && checkParametricCompileHexDispatch p then
        some .parametricDispatchNestedCall
      else if parametricCtorStatefulDispatchLowSVerifiedB p && checkParametricCompileHexStatefulDispatch p then
        some .parametricStatefulDispatchLowS
      else if parametricCtorStatefulDispatchLowSFuelVerifiedB p && checkParametricCompileHexStatefulDispatch p then
        some .parametricStatefulDispatchNestedCallLowS
      else none
  | [] => none

/-! ### Wave 107 (Audit F1): Kernel-Checked Parametric Selector Soundness Theorems

Mirrors `VerifierSoundness.lean`: proves for EVERY branch of `checkParametricStrictVerifyKind`
that a successful return `some kind` implies the exact advertised Lean proposition in
`ParametricStrictVerifyKind.theoremName`! -/

private theorem checkParametricStrictVerifyKind_cf_gate (p : ANFProgram) (m : ANFMethod)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSel : checkParametricStrictVerifyKind p = some .parametricCf) :
    parametricCtorCFVerifiedB p = true ∧ checkParametricCompileHexCF p = true := by
  unfold checkParametricStrictVerifyKind at hSel; rw [hPub] at hSel; dsimp only at hSel
  by_cases h1 : (parametricCtorCFVerifiedB p && checkParametricCompileHexCF p) = true
  · exact Bool.and_eq_true _ _ |>.mp h1
  · simp only [h1, Bool.false_eq_true, ↓reduceIte] at hSel
    split at hSel <;> try cases hSel
    split at hSel <;> try cases hSel
    split at hSel <;> try cases hSel
    split at hSel <;> cases hSel

private theorem checkParametricStrictVerifyKind_cfNestedCall_gate (p : ANFProgram) (m : ANFMethod)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSel : checkParametricStrictVerifyKind p = some .parametricCfNestedCall) :
    parametricCtorCFFuelVerifiedB p = true ∧ checkParametricCompileHexCF p = true := by
  unfold checkParametricStrictVerifyKind at hSel; rw [hPub] at hSel; dsimp only at hSel
  by_cases h1 : (parametricCtorCFVerifiedB p && checkParametricCompileHexCF p) = true
  · simp [h1] at hSel
  · simp only [h1, Bool.false_eq_true, ↓reduceIte] at hSel
    by_cases h2 : (parametricCtorCFFuelVerifiedB p && checkParametricCompileHexCF p) = true
    · exact Bool.and_eq_true _ _ |>.mp h2
    · simp only [h2, Bool.false_eq_true, ↓reduceIte] at hSel
      split at hSel <;> try cases hSel
      split at hSel <;> try cases hSel
      split at hSel <;> cases hSel

private theorem checkParametricStrictVerifyKind_wotsTail_gate (p : ANFProgram) (m : ANFMethod)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSel : checkParametricStrictVerifyKind p = some .parametricWotsTail) :
    parametricCtorWotsTailVerifiedB p = true ∧ checkParametricCompileHexWotsTail p = true := by
  unfold checkParametricStrictVerifyKind at hSel; rw [hPub] at hSel; dsimp only at hSel
  by_cases h1 : (parametricCtorCFVerifiedB p && checkParametricCompileHexCF p) = true
  · simp [h1] at hSel
  · simp only [h1, Bool.false_eq_true, ↓reduceIte] at hSel
    by_cases h2 : (parametricCtorCFFuelVerifiedB p && checkParametricCompileHexCF p) = true
    · simp [h2] at hSel
    · simp only [h2, Bool.false_eq_true, ↓reduceIte] at hSel
      by_cases h3 : checkParametricCompileHexWotsTail p = true
      · refine ⟨?_, h3⟩
        unfold checkParametricCompileHexWotsTail at h3
        cases hW : parametricCtorWotsTailVerifiedB p <;> simp [hW] at h3 ⊢
      · simp only [h3, Bool.false_eq_true, ↓reduceIte] at hSel
        split at hSel <;> try cases hSel
        split at hSel <;> cases hSel

private theorem checkParametricStrictVerifyKind_statefulLowS_gate (p : ANFProgram) (m : ANFMethod)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSel : checkParametricStrictVerifyKind p = some .parametricStatefulLowS) :
    parametricCtorStatefulLowSVerifiedB p = true ∧ checkParametricCompileHexStateful p = true := by
  unfold checkParametricStrictVerifyKind at hSel; rw [hPub] at hSel; dsimp only at hSel
  by_cases h1 : (parametricCtorCFVerifiedB p && checkParametricCompileHexCF p) = true
  · simp [h1] at hSel
  · simp only [h1, Bool.false_eq_true, ↓reduceIte] at hSel
    by_cases h2 : (parametricCtorCFFuelVerifiedB p && checkParametricCompileHexCF p) = true
    · simp [h2] at hSel
    · simp only [h2, Bool.false_eq_true, ↓reduceIte] at hSel
      by_cases h3 : checkParametricCompileHexWotsTail p = true
      · simp [h3] at hSel
      · simp only [h3, Bool.false_eq_true, ↓reduceIte] at hSel
        by_cases h4 : (parametricCtorStatefulLowSVerifiedB p && checkParametricCompileHexStateful p) = true
        · exact Bool.and_eq_true _ _ |>.mp h4
        · simp only [h4, Bool.false_eq_true, ↓reduceIte] at hSel
          split at hSel <;> cases hSel

private theorem checkParametricStrictVerifyKind_statefulNestedCallLowS_gate (p : ANFProgram) (m : ANFMethod)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSel : checkParametricStrictVerifyKind p = some .parametricStatefulNestedCallLowS) :
    parametricCtorStatefulLowSFuelVerifiedB p = true ∧ checkParametricCompileHexStateful p = true := by
  unfold checkParametricStrictVerifyKind at hSel; rw [hPub] at hSel; dsimp only at hSel
  by_cases h1 : (parametricCtorCFVerifiedB p && checkParametricCompileHexCF p) = true
  · simp [h1] at hSel
  · simp only [h1, Bool.false_eq_true, ↓reduceIte] at hSel
    by_cases h2 : (parametricCtorCFFuelVerifiedB p && checkParametricCompileHexCF p) = true
    · simp [h2] at hSel
    · simp only [h2, Bool.false_eq_true, ↓reduceIte] at hSel
      by_cases h3 : checkParametricCompileHexWotsTail p = true
      · simp [h3] at hSel
      · simp only [h3, Bool.false_eq_true, ↓reduceIte] at hSel
        by_cases h4 : (parametricCtorStatefulLowSVerifiedB p && checkParametricCompileHexStateful p) = true
        · simp [h4] at hSel
        · simp only [h4, Bool.false_eq_true, ↓reduceIte] at hSel
          by_cases h5 : (parametricCtorStatefulLowSFuelVerifiedB p && checkParametricCompileHexStateful p) = true
          · exact Bool.and_eq_true _ _ |>.mp h5
          · simp [h5] at hSel

private theorem checkParametricStrictVerifyKind_dispatch_gate (p : ANFProgram)
    (hSel : checkParametricStrictVerifyKind p = some .parametricDispatch) :
    parametricCtorDispatchVerifiedB p = true ∧ checkParametricCompileHexDispatch p = true := by
  unfold checkParametricStrictVerifyKind at hSel
  cases hPub : p.methods.filter (·.isPublic) with
  | nil => rw [hPub] at hSel; cases hSel
  | cons m0 rest =>
      cases rest with
      | nil =>
          rw [hPub] at hSel; dsimp only at hSel
          split at hSel <;> try cases hSel
          split at hSel <;> try cases hSel
          split at hSel <;> try cases hSel
          split at hSel <;> try cases hSel
          split at hSel <;> cases hSel
      | cons m1 rest2 =>
          rw [hPub] at hSel; dsimp only at hSel
          by_cases h1 : (parametricCtorDispatchVerifiedB p && checkParametricCompileHexDispatch p) = true
          · exact Bool.and_eq_true _ _ |>.mp h1
          · simp only [h1, Bool.false_eq_true, ↓reduceIte] at hSel
            split at hSel <;> try cases hSel
            split at hSel <;> try cases hSel
            split at hSel <;> cases hSel

private theorem checkParametricStrictVerifyKind_dispatchNestedCall_gate (p : ANFProgram)
    (hSel : checkParametricStrictVerifyKind p = some .parametricDispatchNestedCall) :
    parametricCtorDispatchFuelVerifiedB p = true ∧ checkParametricCompileHexDispatch p = true := by
  unfold checkParametricStrictVerifyKind at hSel
  cases hPub : p.methods.filter (·.isPublic) with
  | nil => rw [hPub] at hSel; cases hSel
  | cons m0 rest =>
      cases rest with
      | nil =>
          rw [hPub] at hSel; dsimp only at hSel
          split at hSel <;> try cases hSel
          split at hSel <;> try cases hSel
          split at hSel <;> try cases hSel
          split at hSel <;> try cases hSel
          split at hSel <;> cases hSel
      | cons m1 rest2 =>
          rw [hPub] at hSel; dsimp only at hSel
          by_cases h1 : (parametricCtorDispatchVerifiedB p && checkParametricCompileHexDispatch p) = true
          · simp [h1] at hSel
          · simp only [h1, Bool.false_eq_true, ↓reduceIte] at hSel
            by_cases h2 : (parametricCtorDispatchFuelVerifiedB p && checkParametricCompileHexDispatch p) = true
            · exact Bool.and_eq_true _ _ |>.mp h2
            · simp only [h2, Bool.false_eq_true, ↓reduceIte] at hSel
              split at hSel <;> try cases hSel
              split at hSel <;> cases hSel

private theorem checkParametricStrictVerifyKind_statefulDispatchLowS_gate (p : ANFProgram)
    (hSel : checkParametricStrictVerifyKind p = some .parametricStatefulDispatchLowS) :
    parametricCtorStatefulDispatchLowSVerifiedB p = true ∧ checkParametricCompileHexStatefulDispatch p = true := by
  unfold checkParametricStrictVerifyKind at hSel
  cases hPub : p.methods.filter (·.isPublic) with
  | nil => rw [hPub] at hSel; cases hSel
  | cons m0 rest =>
      cases rest with
      | nil =>
          rw [hPub] at hSel; dsimp only at hSel
          split at hSel <;> try cases hSel
          split at hSel <;> try cases hSel
          split at hSel <;> try cases hSel
          split at hSel <;> try cases hSel
          split at hSel <;> cases hSel
      | cons m1 rest2 =>
          rw [hPub] at hSel; dsimp only at hSel
          by_cases h1 : (parametricCtorDispatchVerifiedB p && checkParametricCompileHexDispatch p) = true
          · simp [h1] at hSel
          · simp only [h1, Bool.false_eq_true, ↓reduceIte] at hSel
            by_cases h2 : (parametricCtorDispatchFuelVerifiedB p && checkParametricCompileHexDispatch p) = true
            · simp [h2] at hSel
            · simp only [h2, Bool.false_eq_true, ↓reduceIte] at hSel
              by_cases h3 : (parametricCtorStatefulDispatchLowSVerifiedB p && checkParametricCompileHexStatefulDispatch p) = true
              · exact Bool.and_eq_true _ _ |>.mp h3
              · simp only [h3, Bool.false_eq_true, ↓reduceIte] at hSel
                split at hSel <;> cases hSel

private theorem checkParametricStrictVerifyKind_statefulDispatchNestedCallLowS_gate (p : ANFProgram)
    (hSel : checkParametricStrictVerifyKind p = some .parametricStatefulDispatchNestedCallLowS) :
    parametricCtorStatefulDispatchLowSFuelVerifiedB p = true ∧ checkParametricCompileHexStatefulDispatch p = true := by
  unfold checkParametricStrictVerifyKind at hSel
  cases hPub : p.methods.filter (·.isPublic) with
  | nil => rw [hPub] at hSel; cases hSel
  | cons m0 rest =>
      cases rest with
      | nil =>
          rw [hPub] at hSel; dsimp only at hSel
          split at hSel <;> try cases hSel
          split at hSel <;> try cases hSel
          split at hSel <;> try cases hSel
          split at hSel <;> try cases hSel
          split at hSel <;> cases hSel
      | cons m1 rest2 =>
          rw [hPub] at hSel; dsimp only at hSel
          by_cases h1 : (parametricCtorDispatchVerifiedB p && checkParametricCompileHexDispatch p) = true
          · simp [h1] at hSel
          · simp only [h1, Bool.false_eq_true, ↓reduceIte] at hSel
            by_cases h2 : (parametricCtorDispatchFuelVerifiedB p && checkParametricCompileHexDispatch p) = true
            · simp [h2] at hSel
            · simp only [h2, Bool.false_eq_true, ↓reduceIte] at hSel
              by_cases h3 : (parametricCtorStatefulDispatchLowSVerifiedB p && checkParametricCompileHexStatefulDispatch p) = true
              · simp [h3] at hSel
              · simp only [h3, Bool.false_eq_true, ↓reduceIte] at hSel
                by_cases h4 : (parametricCtorStatefulDispatchLowSFuelVerifiedB p && checkParametricCompileHexStatefulDispatch p) = true
                · exact Bool.and_eq_true _ _ |>.mp h4
                · simp [h4] at hSel

/-- Wave 107 (F1) Parametric Selector Soundness 1: `.parametricCf`. -/
theorem verifyParametric_cf_sound
    (p : ANFProgram) (m : ANFMethod) (sm : StackMethod)
    (ctorArgs : Nat → PushVal) (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hSel : checkParametricStrictVerifyKind p = some .parametricCf)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hStackPub : Emit.publicMethodsOf (compileHexStackOf p) = [sm])
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p m initialStack) :
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree sm.ops) ctorArgs).toArray
    acceptAgreesClean
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree sm.ops) ctorArgs) = true ∧
    (∀ sFinal,
      Pipeline.Soundness.runParsedBytes deployedBytes initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have ⟨hCF, hVer⟩ := checkParametricStrictVerifyKind_cf_gate p m hPub hSel
  exact parametricCtor_compileHexSafe_cf_acceptAgreesClean p m sm ctorArgs Γ0 initialAnf initialStack
    hCF hVer hPub hStackPub hValid hΓ0 hInv hAlt0 hT hProps hParams hGates

/-- Wave 107 (F1) Parametric Selector Soundness 2: `.parametricCfNestedCall`. -/
theorem verifyParametric_cfNestedCall_sound
    (p : ANFProgram) (m : ANFMethod) (sm : StackMethod)
    (ctorArgs : Nat → PushVal) (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hSel : checkParametricStrictVerifyKind p = some .parametricCfNestedCall)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hStackPub : Emit.publicMethodsOf (compileHexStackOf p) = [sm])
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p m initialStack) :
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree sm.ops) ctorArgs).toArray
    acceptAgreesClean
      (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree sm.ops) ctorArgs) = true ∧
    (∀ sFinal,
      Pipeline.Soundness.runParsedBytes deployedBytes initialStack = .ok sFinal →
      sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have ⟨hCF, hVer⟩ := checkParametricStrictVerifyKind_cfNestedCall_gate p m hPub hSel
  exact parametricCtor_compileHexSafe_cf_nestedCall_acceptAgreesClean p m sm ctorArgs Γ0 initialAnf initialStack
    hCF hVer hPub hStackPub hValid hΓ0 hInv hAlt0 hT hProps hParams hGates

/-- Wave 107 (F1) Parametric Selector Soundness 3: `.parametricWotsTail`. -/
theorem verifyParametric_wotsTail_sound
    (hSha32 : ∀ b, (ANF.Eval.Crypto.sha256 b).size = 32)
    (p : ANFProgram) (m : ANFMethod) (sm : StackMethod)
    (ctorArgs : Nat → PushVal) (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hSel : checkParametricStrictVerifyKind p = some .parametricWotsTail)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hStackPub : Emit.publicMethodsOf (compileHexStackOf p) = [sm])
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf)
    (hGates : ParamsSatisfyGates p m initialStack) :
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree sm.ops) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree sm.ops) ctorArgs) = true := by
  have ⟨hWT, hVer⟩ := checkParametricStrictVerifyKind_wotsTail_gate p m hPub hSel
  exact parametricCtor_compileHexSafe_wotsTail_acceptAgrees hSha32 p m sm ctorArgs Γ0 initialAnf initialStack
    hWT hVer hPub hStackPub hValid hΓ0 hInv hAlt0 hT hProps hParams hGates

/-- Wave 107 (F1) Parametric Selector Soundness 4: `.parametricDispatch`. -/
theorem verifyParametric_dispatch_sound
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Nat) (hSelIdx : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hSel : checkParametricStrictVerifyKind p = some .parametricDispatch)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSelIdx).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSelIdx).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSelIdx).params.map (·.name)) initialAnf) :
    let pubStack := (p.methods.filter (·.isPublic)).map (fun m =>
      let sm := Lower.lowerMethod p.methods p.properties m
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSelIdx).body)
      (Pipeline.Soundness.runParsedBytes deployedBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs) = true := by
  have ⟨hD, _⟩ := checkParametricStrictVerifyKind_dispatch_gate p hSel
  exact parametricCtor_dispatch_splice_acceptAgrees p ctorArgs sel hSelIdx Γ0 initialAnf initialStack
    hD hValid hΓ0 hInv hAlt0 hT hProps hParams

/-- Wave 107 (F1) Parametric Selector Soundness 5: `.parametricDispatchNestedCall`. -/
theorem verifyParametric_dispatchNestedCall_sound
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Nat) (hSelIdx : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType))
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hSel : checkParametricStrictVerifyKind p = some .parametricDispatchNestedCall)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSelIdx).params = some Γ0)
    (hInv : StackInv (((p.methods.filter (·.isPublic))[sel]'hSelIdx).params.map (fun q => some q.name)).reverse
              initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch (bindReadonlyCtorProps p.properties ctorArgs) initialAnf)
    (hParams : ParamsBound (((p.methods.filter (·.isPublic))[sel]'hSelIdx).params.map (·.name)) initialAnf) :
    let pubStack := (p.methods.filter (·.isPublic)).map (fun m =>
      let sm := Lower.lowerMethod p.methods p.properties m
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf
        ((p.methods.filter (·.isPublic))[sel]'hSelIdx).body)
      (Pipeline.Soundness.runParsedBytes deployedBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs) = true := by
  have ⟨hD, _⟩ := checkParametricStrictVerifyKind_dispatchNestedCall_gate p hSel
  exact parametricCtor_dispatch_nestedCall_splice_acceptAgrees p ctorArgs sel hSelIdx Γ0 initialAnf initialStack
    hD hValid hΓ0 hInv hAlt0 hT hProps hParams

/-- Wave 107 (F1) Parametric Selector Soundness 6: `.parametricStatefulLowS`. -/
theorem verifyParametric_statefulLowS_sound
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (flags : BsvExecFlags) (targetOff : Nat) (realPre : ByteArray)
    (artifact : SdkArtifact) (encodedCtorArgs : Nat → ByteArray)
    (fields : List SdkStateField) (lookupVal : String → Option SdkStateVal)
    (stateTail deployedBytes : ByteArray)
    (p : ANFProgram) (m : ANFMethod)
    (ctorArgs : Nat → PushVal) (Γ0 : List (String × ValType)) (codePart : ByteArray)
    (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hSel : checkParametricStrictVerifyKind p = some .parametricStatefulLowS)
    (hPG : flags.postGenesis = true)
    (hForkId : ((pushTxFlagByte sp.flag) &&& 0x40) ≠ 0)
    (hEcdsa : Bip143TxDerivation.EcdsaVerifySoundForTxHash ecdsaVerify (pushTxFlagByte sp.flag)
      (ANF.Eval.Crypto.hash256 realPre))
    (hTxBound : Bip143TxDerivation.AuthBackendTxBound ecdsaVerify)
    (hRealPre : Bip143TxDerivation.serializeBip143Preimage tx inputIdx
      (deployedBytes.extract targetOff deployedBytes.size) (pushTxFlagByte sp.flag) = some realPre)
    (hPreKey : initialStack.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx
      (deployedBytes.extract targetOff deployedBytes.size) (pushTxFlagByte sp.flag))
    (hFieldsNe : fields ≠ [])
    (hState : sdkSerializeState fields lookupVal = some stateTail)
    (hSdk : sdkGetLockingScript artifact encodedCtorArgs none (some stateTail) = some deployedBytes)
    (hSingle : p.methods.filter (·.isPublic) = [m])
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hEntry : StatefulEntryInv (bindReadonlyCtorProgram p ctorArgs) m
      (methodUsesCodePart p.methods p.properties m) codePart Γ0 initialAnf initialStack)
    (hSdkMatchesSpliced :
      let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
      let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
      sdkBuildCodeScript artifact encodedCtorArgs none = some codeBytes)
    (hClean :
      let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
      let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
      codePrefixCleanForOpReturn codeBytes.toList 0 = true)
    (hAligned :
      let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
      let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
      let env := BsvConsensusLifting.bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
      BsvConsensusLifting.BsvConsensusBytesAligned env codeBytes initialStack) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
    let env := BsvConsensusLifting.bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
    splitTopLevelOpReturn deployedBytes = (codeBytes, some stateTail) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs) = true ∧
    acceptAgrees
      (ANF.Eval.evalBindingsPS (bindReadonlyCtorProps p.properties ctorArgs)
        (methodUsesCodePart p.methods p.properties m) codePart p.methods initialAnf m.body)
      (BsvConsensusLifting.runBsvConsensusBytes env deployedBytes initialStack) := by
  have ⟨hVer, _⟩ := checkParametricStrictVerifyKind_statefulLowS_gate p m hSingle hSel
  exact parametricCtor_stateful_sdkGetLockingScript_bsvConsensus_txBound_acceptAgrees
    tx inputIdx ecdsaVerify flags targetOff realPre artifact encodedCtorArgs fields lookupVal
    stateTail deployedBytes p m ctorArgs Γ0 codePart sp initialAnf initialStack
    hPG hForkId hEcdsa hTxBound hRealPre hPreKey hFieldsNe hState hSdk hVer hSingle
    hValid hSplit hΓ0 hEntry hSdkMatchesSpliced hClean hAligned

/-- Wave 107 (F1) Parametric Selector Soundness 7: `.parametricStatefulNestedCallLowS`. -/
theorem verifyParametric_statefulNestedCallLowS_sound
    (p : ANFProgram) (m : ANFMethod) (ctorArgs : Nat → PushVal)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hSel : checkParametricStrictVerifyKind p = some .parametricStatefulNestedCallLowS)
    (hSingle : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (bindReadonlyCtorProgram p ctorArgs) m
      (methodUsesCodePart p.methods p.properties m) codePart Γ0 initialAnf initialStack) :
    let finalOps := Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsPSFuel (bindReadonlyCtorProps p.properties ctorArgs)
        (methodUsesCodePart p.methods p.properties m) codePart Lower.defaultInlineBudget
        p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes deployedBytes initialStack) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree finalOps) ctorArgs) = true := by
  have ⟨hVer, _⟩ := checkParametricStrictVerifyKind_statefulNestedCallLowS_gate p m hSingle hSel
  exact parametricCtor_stateful_nestedCall_splice_acceptAgrees_lowS
    p m ctorArgs Γ0 codePart sp initialAnf initialStack hVer hSingle hSplit hValid hΓ0 hOracle hEntry

/-- Wave 107 (F1) Parametric Selector Soundness 8: `.parametricStatefulDispatchLowS`. -/
theorem verifyParametric_statefulDispatchLowS_sound
    (tx : Bip143TxDerivation.SpendingTx) (inputIdx : Nat)
    (ecdsaVerify : ByteArray → ByteArray → ByteArray → Bool)
    (flags : BsvExecFlags) (targetOff : Nat) (realPre : ByteArray)
    (artifact : SdkArtifact) (encodedCtorArgs : Nat → ByteArray)
    (fields : List SdkStateField) (lookupVal : String → Option SdkStateVal)
    (stateTail deployedBytes : ByteArray)
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Nat) (hSelIdx : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hSel : checkParametricStrictVerifyKind p = some .parametricStatefulDispatchLowS)
    (hPG : flags.postGenesis = true)
    (hForkId : ((pushTxFlagByte sp.flag) &&& 0x40) ≠ 0)
    (hEcdsa : Bip143TxDerivation.EcdsaVerifySoundForTxHash ecdsaVerify (pushTxFlagByte sp.flag)
      (ANF.Eval.Crypto.hash256 realPre))
    (hTxBound : Bip143TxDerivation.AuthBackendTxBound ecdsaVerify)
    (hRealPre : Bip143TxDerivation.serializeBip143Preimage tx inputIdx
      (deployedBytes.extract targetOff deployedBytes.size) (pushTxFlagByte sp.flag) = some realPre)
    (hPreKey : initialStack.preimage = Bip143TxDerivation.encodeTxAuthKey tx inputIdx
      (deployedBytes.extract targetOff deployedBytes.size) (pushTxFlagByte sp.flag))
    (hFieldsNe : fields ≠ [])
    (hState : sdkSerializeState fields lookupVal = some stateTail)
    (hSdk : sdkGetLockingScript artifact encodedCtorArgs none (some stateTail) = some deployedBytes)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSelIdx).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSelIdx).params = some Γ0)
    (hEntry : StatefulEntryInv (bindReadonlyCtorProgram p ctorArgs)
      ((p.methods.filter (·.isPublic))[sel]'hSelIdx)
      (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSelIdx))
      codePart Γ0 initialAnf initialStack)
    (hSdkMatchesSpliced :
      let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
        let sm := Lower.lowerMethod p.methods p.properties x
        { sm with ops := Pipeline.peepholeMethodOps sm.ops })
      let templateOps := dispatchOps 0 pubStack
      let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
      sdkBuildCodeScript artifact encodedCtorArgs none = some codeBytes)
    (hClean :
      let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
        let sm := Lower.lowerMethod p.methods p.properties x
        { sm with ops := Pipeline.peepholeMethodOps sm.ops })
      let templateOps := dispatchOps 0 pubStack
      let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
      codePrefixCleanForOpReturn codeBytes.toList 0 = true)
    (hAligned :
      let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
        let sm := Lower.lowerMethod p.methods p.properties x
        { sm with ops := Pipeline.peepholeMethodOps sm.ops })
      let templateOps := dispatchOps 0 pubStack
      let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
      let env := BsvConsensusLifting.bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
      BsvConsensusLifting.BsvConsensusBytesAligned env codeBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) :
    let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
      let sm := Lower.lowerMethod p.methods p.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let codeBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    let env := BsvConsensusLifting.bsvConsensusEnvOfSpendingTx tx inputIdx deployedBytes ecdsaVerify flags
    splitTopLevelOpReturn deployedBytes = (codeBytes, some stateTail) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs) = true ∧
    acceptAgrees
      (ANF.Eval.evalBindingsPS (bindReadonlyCtorProps p.properties ctorArgs)
        (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSelIdx))
        codePart p.methods initialAnf ((p.methods.filter (·.isPublic))[sel]'hSelIdx).body)
      (BsvConsensusLifting.runBsvConsensusBytes env deployedBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
    (∀ badSel : Int, badSel < 0 ∨ badSel ≥ Int.ofNat (p.methods.filter (·.isPublic)).length →
      ∀ st : StackState,
        BsvConsensusLifting.BsvConsensusBytesAligned env codeBytes
          { st with stack := .vBigint badSel :: st.stack } →
        scriptAccepts
          (BsvConsensusLifting.runBsvConsensusBytes env deployedBytes
            { st with stack := .vBigint badSel :: st.stack }) = false) := by
  have ⟨hVer, _⟩ := checkParametricStrictVerifyKind_statefulDispatchLowS_gate p hSel
  exact parametricCtor_statefulDispatch_sdkGetLockingScript_bsvConsensus_txBound_acceptAgrees
    tx inputIdx ecdsaVerify flags targetOff realPre artifact encodedCtorArgs fields lookupVal
    stateTail deployedBytes p ctorArgs sel hSelIdx Γ0 codePart sp initialAnf initialStack
    hPG hForkId hEcdsa hTxBound hRealPre hPreKey hFieldsNe hState hSdk hVer hValid hSplit
    hΓ0 hEntry hSdkMatchesSpliced hClean hAligned

/-- Wave 107 (F1) Parametric Selector Soundness 9: `.parametricStatefulDispatchNestedCallLowS`. -/
theorem verifyParametric_statefulDispatchNestedCallLowS_sound
    (p : ANFProgram) (ctorArgs : Nat → PushVal)
    (sel : Nat) (hSelIdx : sel < (p.methods.filter (·.isPublic)).length)
    (Γ0 : List (String × ValType)) (codePart : ByteArray) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hSel : checkParametricStrictVerifyKind p = some .parametricStatefulDispatchNestedCallLowS)
    (hValid : ReadonlyCtorArgsValid p.properties ctorArgs)
    (hSplit : splitStatefulBody ((p.methods.filter (·.isPublic))[sel]'hSelIdx).body = some sp)
    (hΓ0 : initialParamTypes? ((p.methods.filter (·.isPublic))[sel]'hSelIdx).params = some Γ0)
    (hOracle : PushTxOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv (bindReadonlyCtorProgram p ctorArgs)
      ((p.methods.filter (·.isPublic))[sel]'hSelIdx)
      (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSelIdx))
      codePart Γ0 initialAnf initialStack) :
    let pubStack := (p.methods.filter (·.isPublic)).map (fun x =>
      let sm := Lower.lowerMethod p.methods p.properties x
      { sm with ops := Pipeline.peepholeMethodOps sm.ops })
    let templateOps := dispatchOps 0 pubStack
    let deployedBytes := ByteArray.mk (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs).toArray
    acceptAgrees
      (ANF.Eval.evalBindingsPSFuel (bindReadonlyCtorProps p.properties ctorArgs)
        (methodUsesCodePart p.methods p.properties ((p.methods.filter (·.isPublic))[sel]'hSelIdx))
        codePart Lower.defaultInlineBudget p.methods initialAnf
        ((p.methods.filter (·.isPublic))[sel]'hSelIdx).body)
      (Pipeline.Soundness.runParsedBytes deployedBytes
        { initialStack with stack := .vBigint (Int.ofNat sel) :: initialStack.stack }) ∧
    checkMinimalDataBytes (spliceConstructorSlots (opsToTemplatePartsTree templateOps) ctorArgs) = true := by
  have ⟨hVer, _⟩ := checkParametricStrictVerifyKind_statefulDispatchNestedCallLowS_gate p hSel
  exact parametricCtor_statefulDispatch_nestedCall_splice_acceptAgrees_lowS
    p ctorArgs sel hSelIdx Γ0 codePart sp initialAnf initialStack hVer hValid hSplit hΓ0 hOracle hEntry

/-! ### Wave 109 (Audit F6): Executable Typed Constructor-Argument Validator Implying `ReadonlyCtorArgsValid` -/

/-- Executable Boolean counterpart of `pushValHasValType`. -/
def pushValHasValTypeB (pv : PushVal) (t : ValType) : Bool :=
  match pv, t with
  | .bigint _, .tInt => true
  | .bool _, .tBool => true
  | .bytes _, .tBytes => true
  | _, _ => false

theorem pushValHasValTypeB_sound (pv : PushVal) (t : ValType)
    (h : pushValHasValTypeB pv t = true) : pushValHasValType pv t := by
  cases pv <;> cases t <;> simp [pushValHasValTypeB, pushValHasValType] at h ⊢

/-- Executable Boolean counterpart of `pushValHasExactAnfType`.
Explicitly rejects unexpanded `.array _` and any type/value mismatch. -/
def pushValHasExactAnfTypeB (pv : PushVal) (ty : ANFType) : Bool :=
  match ty, pv with
  | .bigint, .bigint _ => true
  | .bool, .bool _ => true
  | .addr, .bytes bs => bs.size == 20
  | .ripemd160, .bytes bs => bs.size == 20
  | .sha256, .bytes bs => bs.size == 32
  | .pubKey, .bytes bs => bs.size == 33
  | .point, .bytes bs => bs.size == 64
  | .p256Point, .bytes bs => bs.size == 64
  | .p384Point, .bytes bs => bs.size == 96
  | .sig, .bytes bs => decide (2 ≤ bs.size ∧ bs.size ≤ 255)
  | .rabinPubKey, .bytes bs => decide (2 ≤ bs.size ∧ bs.size ≤ 255)
  | .rabinSig, .bytes bs => decide (2 ≤ bs.size ∧ bs.size ≤ 255)
  | .byteString, .bytes bs => decide (bs.size ≤ 255)
  | .sigHashPreimage, .bytes bs => decide (bs.size ≤ 255)
  | _, _ => false

theorem pushValHasExactAnfTypeB_sound (pv : PushVal) (ty : ANFType)
    (h : pushValHasExactAnfTypeB pv ty = true) : pushValHasExactAnfType pv ty := by
  cases ty <;> cases pv <;> simp [pushValHasExactAnfTypeB, pushValHasExactAnfType] at h ⊢ <;> exact h

/-- Single-slot executable checker directly implying ALL 5 conjuncts of `ReadonlyCtorArgsValid`
for a property of type `ty` (including `allowedTagsForAnfType ty`, which rejects empty/1-byte
`SigHashPreimage` because `pushValCanonTag? (.bytes #[]) = some .bytes0AsInt ∉ [.exact]`,
and rejects unexpanded `.array _`!). -/
def readonlyCtorArgValidB (ty : ANFType) (pv : PushVal) : Bool :=
  let vt := (anfTypeToValType ty).getD .tInt
  pushValHasValTypeB pv vt &&
  compEmittablePushValExt pv &&
  pushValMinimalSafe pv &&
  (match pushValCanonTag? pv with
   | some t => (allowedTagsForAnfType ty).contains t
   | none => false) &&
  pushValHasExactAnfTypeB pv ty

theorem readonlyCtorArgValidB_sound (ty : ANFType) (pv : PushVal)
    (h : readonlyCtorArgValidB ty pv = true) :
    pushValHasValType pv ((anfTypeToValType ty).getD .tInt) ∧
    compEmittablePushValExt pv = true ∧
    pushValMinimalSafe pv = true ∧
    (∃ t ∈ allowedTagsForAnfType ty, pushValCanonTag? pv = some t) ∧
    pushValHasExactAnfType pv ty := by
  unfold readonlyCtorArgValidB at h
  simp only [Bool.and_eq_true] at h
  obtain ⟨⟨⟨⟨hVt, hEm⟩, hMin⟩, hTag⟩, hExact⟩ := h
  refine ⟨pushValHasValTypeB_sound pv _ hVt, hEm, hMin, ?_, pushValHasExactAnfTypeB_sound pv ty hExact⟩
  cases hT : pushValCanonTag? pv with
  | none => rw [hT] at hTag; cases hTag
  | some t =>
      rw [hT] at hTag
      exact ⟨t, List.elem_iff.mp hTag, rfl⟩

/-- Whole-program executable checker for `ReadonlyCtorArgsValid`. -/
def readonlyCtorArgsValidB (props : List ANFProperty) (ctorArgs : Nat → PushVal) : Bool :=
  let ub := unboundCtorProps props
  (List.range ub.length).all fun i =>
    match ub[i]? with
    | some pr => !pr.readonly || readonlyCtorArgValidB pr.type (ctorArgs i)
    | none => true

/-- **Wave 109 (Audit F6) Soundness Theorem:**
Whenever `readonlyCtorArgsValidB props ctorArgs = true` (which `runarVerify --verify-deployed`
checks per-slot directly), `ReadonlyCtorArgsValid props ctorArgs` holds unconditionally! -/
theorem readonlyCtorArgsValidB_sound (props : List ANFProperty) (ctorArgs : Nat → PushVal)
    (h : readonlyCtorArgsValidB props ctorArgs = true) :
    ReadonlyCtorArgsValid props ctorArgs := by
  intro i pr hGet hRo
  unfold readonlyCtorArgsValidB at h
  have hLt : i < (unboundCtorProps props).length := by
    rcases Nat.lt_or_ge i (unboundCtorProps props).length with hLt | hGe
    · exact hLt
    · have hNone : (unboundCtorProps props)[i]? = none := List.getElem?_eq_none hGe
      rw [hNone] at hGet; cases hGet
  have hMem : i ∈ List.range (unboundCtorProps props).length := List.mem_range.mpr hLt
  have hAll := (List.all_eq_true.mp h) i hMem
  simp only [hGet, hRo, Bool.not_true, Bool.false_or] at hAll
  have hSlot := readonlyCtorArgValidB_sound pr.type (ctorArgs i) hAll
  have hVtEq : ctorValTypeAt props i = (anfTypeToValType pr.type).getD .tInt := by
    unfold ctorValTypeAt; rw [hGet]
  rw [hVtEq]
  exact hSlot

/-- Wave 109 (Audit F6) negative witness: empty `SigHashPreimage` (`#[]`) is PROVABLY rejected by
BOTH `readonlyCtorArgValidB` AND `ReadonlyCtorArgsValid` because `pushValCanonTag? (.bytes #[]) = some .bytes0AsInt ∉ [.exact]`. -/
theorem emptySigHashPreimage_not_readonlyCtorArgsValid :
    readonlyCtorArgValidB .sigHashPreimage (.bytes ByteArray.empty) = false ∧
    ¬ ReadonlyCtorArgsValid
        [{ name := "pre", type := .sigHashPreimage, readonly := true, initialValue := none }]
        (fun _ => .bytes ByteArray.empty) := by
  refine ⟨by decide +kernel, ?_⟩
  intro hValid
  have h0 := hValid 0 { name := "pre", type := .sigHashPreimage, readonly := true, initialValue := none } rfl rfl
  obtain ⟨t, hMem, hTag⟩ := h0.2.2.2.1
  have hTagVal : pushValCanonTag? (.bytes ByteArray.empty) = some .bytes0AsInt := by decide +kernel
  rw [hTagVal] at hTag
  cases hTag
  simp [allowedTagsForAnfType] at hMem

/-- Wave 109 (Audit F6) negative witness: 1-byte `0x01` `SigHashPreimage` is PROVABLY rejected by
BOTH `readonlyCtorArgValidB` AND `ReadonlyCtorArgsValid` because `pushValCanonTag? = some .bytes1AsInt ∉ [.exact]`. -/
theorem sigHashPreimage_1b_not_readonlyCtorArgsValid :
    readonlyCtorArgValidB .sigHashPreimage (.bytes (ByteArray.mk #[0x01])) = false ∧
    ¬ ReadonlyCtorArgsValid
        [{ name := "pre", type := .sigHashPreimage, readonly := true, initialValue := none }]
        (fun _ => .bytes (ByteArray.mk #[0x01])) := by
  refine ⟨by decide +kernel, ?_⟩
  intro hValid
  have h0 := hValid 0 { name := "pre", type := .sigHashPreimage, readonly := true, initialValue := none } rfl rfl
  obtain ⟨t, hMem, hTag⟩ := h0.2.2.2.1
  have hTagVal : pushValCanonTag? (.bytes (ByteArray.mk #[0x01])) = some .bytes1AsInt := by decide +kernel
  rw [hTagVal] at hTag
  cases hTag
  simp [allowedTagsForAnfType] at hMem

end ParametricFullWrapper

/-! ## Section 4: Anti-Vacuity `#guard` Witness & Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

private def sampleUnboundWotsWallet : ANFProgram :=
  { contractName := "PostQuantumWOTSPlusWallet"
    properties := [
      { name := "ecdsaPubKeyHash", type := .addr, readonly := true, initialValue := none },
      { name := "wotsPubKeyHash", type := .sha256, readonly := true, initialValue := none }
    ]
    methods := [
      { name := "spend"
        params := [
          { name := "wotsSig", type := .byteString },
          { name := "wotsPubKey", type := .byteString },
          { name := "sig", type := .sig },
          { name := "pubKey", type := .pubKey }
        ]
        body := [
          ⟨"t0", .loadParam "pubKey", none⟩,
          ⟨"t1", .call "hash160" ["t0"], none⟩,
          ⟨"t2", .loadProp "ecdsaPubKeyHash", none⟩,
          ⟨"t3", .binOp "===" "t1" "t2" (some "bytes"), none⟩,
          ⟨"t4", .assert "t3", none⟩,
          ⟨"t5", .loadParam "sig", none⟩,
          ⟨"t6", .loadParam "pubKey", none⟩,
          ⟨"t7", .call "checkSig" ["t5", "t6"], none⟩,
          ⟨"t8", .assert "t7", none⟩,
          ⟨"t9", .loadParam "wotsPubKey", none⟩,
          ⟨"t10", .call "sha256" ["t9"], none⟩,
          ⟨"t11", .loadProp "wotsPubKeyHash", none⟩,
          ⟨"t12", .binOp "===" "t10" "t11" (some "bytes"), none⟩,
          ⟨"t13", .assert "t12", none⟩,
          ⟨"t14", .loadParam "sig", none⟩,
          ⟨"t15", .call "sha256" ["t14"], none⟩,
          ⟨"t16", .loadParam "wotsSig", none⟩,
          ⟨"t17", .loadParam "wotsPubKey", none⟩,
          ⟨"t18", .call "verifyWOTSPlus" ["t15", "t16", "t17"], none⟩,
          ⟨"t19", .assert "t18", none⟩
        ]
        isPublic := true }
    ] }

#guard parametricCtorWotsTailVerifiedB sampleUnboundWotsWallet == true
#guard checkParametricCompileHexWotsTail sampleUnboundWotsWallet == true

#audit_axioms parametricCtor_wotsTail_splice_acceptAgrees
#audit_axioms parametricCtor_foldOn_cf_splice_acceptAgrees
#audit_axioms parametricCtor_foldOn_cf_nestedCall_splice_acceptAgrees
#audit_axioms parametricCtor_foldOn_wotsTail_splice_acceptAgrees
#audit_axioms parametricCtor_foldOn_dispatch_splice_acceptAgrees
#audit_axioms parametricCtor_foldOn_dispatch_nestedCall_splice_acceptAgrees
#audit_axioms parametricCtor_foldOn_dispatch_splice_invalid_selector_rejects
#audit_axioms parametricCtor_foldOn_stateful_splice_acceptAgrees_lowS
#audit_axioms parametricCtor_foldOn_stateful_nestedCall_splice_acceptAgrees_lowS
#audit_axioms parametricCtor_foldOn_statefulDispatch_splice_acceptAgrees_lowS
#audit_axioms parametricCtor_foldOn_statefulDispatch_nestedCall_splice_acceptAgrees_lowS
#audit_axioms parametricCtor_foldOn_statefulDispatch_splice_invalid_selector_rejects
#audit_axioms checkCleanStackParsed_canon_subst
#audit_axioms parametricCtor_cf_splice_acceptAgreesClean
#audit_axioms parametricCtor_stateful_postGenesis_opReturn_acceptAgrees
#audit_axioms parametricCtor_stateful_sdkGetLockingScript_bsvConsensus_txBound_acceptAgrees
#audit_axioms parametricCtor_statefulDispatch_sdkGetLockingScript_bsvConsensus_txBound_acceptAgrees
#audit_axioms substitutePlaceholdersTree_paramGatesForMethod
#audit_axioms parametricCtor_compileHexSafe_cf_acceptAgreesClean
#audit_axioms parametricCtor_compileHexSafe_cf_nestedCall_acceptAgreesClean
#audit_axioms parametricCtor_compileHexSafe_wotsTail_acceptAgrees
#audit_axioms verifyParametric_cf_sound
#audit_axioms verifyParametric_cfNestedCall_sound
#audit_axioms verifyParametric_wotsTail_sound
#audit_axioms verifyParametric_dispatch_sound
#audit_axioms verifyParametric_dispatchNestedCall_sound
#audit_axioms verifyParametric_statefulLowS_sound
#audit_axioms verifyParametric_statefulNestedCallLowS_sound
#audit_axioms verifyParametric_statefulDispatchLowS_sound
#audit_axioms verifyParametric_statefulDispatchNestedCallLowS_sound
#audit_axioms readonlyCtorArgValidB_sound
#audit_axioms readonlyCtorArgsValidB_sound
#audit_axioms emptySigHashPreimage_not_readonlyCtorArgsValid
#audit_axioms sigHashPreimage_1b_not_readonlyCtorArgsValid

end ParametricCtorComplete
end CompSim
end RunarVerification.Stack
