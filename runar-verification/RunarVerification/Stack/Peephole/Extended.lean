import RunarVerification.Stack.Peephole.Core

namespace RunarVerification.Stack
namespace Peephole

open RunarVerification.Stack.Eval
open RunarVerification.ANF.Eval.Crypto

/-! ## Phase 3t — `equalVerifyFuse` bytes variant + unified pass_sound

Adds the bytes counterpart of `equalVerifyFuse_pass_sound_int` (under a
`bytesStrict` precondition that requires two-bytes top at every OP_EQUAL
position), then a unified `equalVerifyFuse_pass_sound` that takes an
`eitherStrict` hypothesis (twoInts OR twoBytes at every OP_EQUAL position).

The unified version powers the 12-rule `peepholePassFullPlus` chain.
-/

/-! ### bytes-mixed reductions for `OP_EQUAL` / `OP_EQUALVERIFY`

Mirror of the `checkSigVerifyFuse_extends_anyBytes` family — handles all
4 vBytes/vOpaque pairings. -/

private theorem equalVerifyFuse_extends_anyBytes
    (s : StackState) (a b : ByteArray) (rest_top : List ANF.Eval.Value)
    (rest : List StackOp)
    (hs : (s.stack = .vBytes b :: .vBytes a :: rest_top) ∨
          (s.stack = .vBytes b :: .vOpaque a :: rest_top) ∨
          (s.stack = .vOpaque b :: .vBytes a :: rest_top) ∨
          (s.stack = .vOpaque b :: .vOpaque a :: rest_top)) :
    runOps (.opcode "OP_EQUAL" :: .opcode "OP_VERIFY" :: rest) s
    = runOps (.opcode "OP_EQUALVERIFY" :: rest) s := by
  rcases hs with hBB | hBO | hOB | hOO
  · -- vBytes :: vBytes
    exact equalVerifyFuse_extends_bytes s a b rest_top rest hBB
  · -- vBytes :: vOpaque
    rw [runOps_cons_opcode_eq, stepNonIf_opcode]
    rw [show runOpcode "OP_EQUAL" s
          = .ok (({ s with stack := rest_top } : StackState).push
                  (.vBool (decide (a.toList = b.toList)))) from by
            rw [runOpcode_EQUAL_def, popN_two_cons s (.vBytes b) (.vOpaque a) rest_top hBO]
            simp [asBytes?]]
    show runOps (.opcode "OP_VERIFY" :: rest)
          ((({ s with stack := rest_top } : StackState).push
              (.vBool (decide (a.toList = b.toList))))) = _
    rw [runOps_cons_opcode_eq, stepNonIf_opcode, runOpcode_verify_vBool]
    rw [runOps_cons_opcode_eq, stepNonIf_opcode]
    rw [show runOpcode "OP_EQUALVERIFY" s
          = (if decide (a.toList = b.toList)
              then .ok ({ s with stack := rest_top } : StackState)
              else .error .assertFailed) from by
            rw [runOpcode_EQUALVERIFY_def,
                popN_two_cons s (.vBytes b) (.vOpaque a) rest_top hBO]
            simp [asBytes?]]
  · -- vOpaque :: vBytes
    rw [runOps_cons_opcode_eq, stepNonIf_opcode]
    rw [show runOpcode "OP_EQUAL" s
          = .ok (({ s with stack := rest_top } : StackState).push
                  (.vBool (decide (a.toList = b.toList)))) from by
            rw [runOpcode_EQUAL_def, popN_two_cons s (.vOpaque b) (.vBytes a) rest_top hOB]
            simp [asBytes?]]
    show runOps (.opcode "OP_VERIFY" :: rest)
          ((({ s with stack := rest_top } : StackState).push
              (.vBool (decide (a.toList = b.toList))))) = _
    rw [runOps_cons_opcode_eq, stepNonIf_opcode, runOpcode_verify_vBool]
    rw [runOps_cons_opcode_eq, stepNonIf_opcode]
    rw [show runOpcode "OP_EQUALVERIFY" s
          = (if decide (a.toList = b.toList)
              then .ok ({ s with stack := rest_top } : StackState)
              else .error .assertFailed) from by
            rw [runOpcode_EQUALVERIFY_def,
                popN_two_cons s (.vOpaque b) (.vBytes a) rest_top hOB]
            simp [asBytes?]]
  · -- vOpaque :: vOpaque
    rw [runOps_cons_opcode_eq, stepNonIf_opcode]
    rw [show runOpcode "OP_EQUAL" s
          = .ok (({ s with stack := rest_top } : StackState).push
                  (.vBool (decide (a.toList = b.toList)))) from by
            rw [runOpcode_EQUAL_def, popN_two_cons s (.vOpaque b) (.vOpaque a) rest_top hOO]
            simp [asBytes?]]
    show runOps (.opcode "OP_VERIFY" :: rest)
          ((({ s with stack := rest_top } : StackState).push
              (.vBool (decide (a.toList = b.toList))))) = _
    rw [runOps_cons_opcode_eq, stepNonIf_opcode, runOpcode_verify_vBool]
    rw [runOps_cons_opcode_eq, stepNonIf_opcode]
    rw [show runOpcode "OP_EQUALVERIFY" s
          = (if decide (a.toList = b.toList)
              then .ok ({ s with stack := rest_top } : StackState)
              else .error .assertFailed) from by
            rw [runOpcode_EQUALVERIFY_def,
                popN_two_cons s (.vOpaque b) (.vOpaque a) rest_top hOO]
            simp [asBytes?]]

/-- Helper: reduce stepNonIf OP_EQUAL on two-bytes-mixed stacks to a uniform shape. -/
private theorem stepNonIf_OPEQUAL_anyBytes
    (s : StackState) (a b : ByteArray) (rest_top : List ANF.Eval.Value)
    (hs : (s.stack = .vBytes b :: .vBytes a :: rest_top) ∨
          (s.stack = .vBytes b :: .vOpaque a :: rest_top) ∨
          (s.stack = .vOpaque b :: .vBytes a :: rest_top) ∨
          (s.stack = .vOpaque b :: .vOpaque a :: rest_top)) :
    stepNonIf (.opcode "OP_EQUAL") s
    = .ok ((({ s with stack := rest_top } : StackState).push
              (.vBool (decide (a.toList = b.toList))))) := by
  rw [stepNonIf_opcode]
  rcases hs with hBB | hBO | hOB | hOO
  · rw [runOpcode_EQUAL_def, popN_two_cons s (.vBytes b) (.vBytes a) rest_top hBB]
    simp [asBytes?]
  · rw [runOpcode_EQUAL_def, popN_two_cons s (.vBytes b) (.vOpaque a) rest_top hBO]
    simp [asBytes?]
  · rw [runOpcode_EQUAL_def, popN_two_cons s (.vOpaque b) (.vBytes a) rest_top hOB]
    simp [asBytes?]
  · rw [runOpcode_EQUAL_def, popN_two_cons s (.vOpaque b) (.vOpaque a) rest_top hOO]
    simp [asBytes?]

/-! ### `equalVerifyFuse_bytesStrict` precondition

Bytes analog of `equalVerifyFuse_intStrict`: at every OP_EQUAL position,
the top two stack elements must be in `precondMet .twoBytes` form (vBytes
or vOpaque mixed). -/
def equalVerifyFuse_bytesStrict (ops : List StackOp) (s : StackState) : Prop :=
  match ops with
  | [] => True
  | op :: rest =>
      (if isOpEqual op then precondMet .twoBytes s else True) ∧
      (∀ s', stepNonIf op s = .ok s' → equalVerifyFuse_bytesStrict rest s')

theorem equalVerifyFuse_bytesStrict_nil (s : StackState) :
    equalVerifyFuse_bytesStrict [] s := True.intro

theorem equalVerifyFuse_bytesStrict_cons (op : StackOp) (rest : List StackOp) (s : StackState) :
    equalVerifyFuse_bytesStrict (op :: rest) s ↔
      ((if isOpEqual op then precondMet .twoBytes s else True) ∧
        (∀ s', stepNonIf op s = .ok s' → equalVerifyFuse_bytesStrict rest s')) :=
  Iff.rfl

/-- Bytes variant of `equalVerifyFuse_pass_sound_int`. Same recipe, with
`precondMet .twoBytes` and `precondMet_twoBytes_extract_strict` covering
the 4-way vBytes/vOpaque pairings via `equalVerifyFuse_extends_anyBytes`
and `stepNonIf_OPEQUAL_anyBytes`. -/
theorem equalVerifyFuse_pass_sound_bytes :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        equalVerifyFuse_bytesStrict ops s →
        runOps (applyEqualVerifyFuse ops) s = runOps ops s := by
  intro ops
  induction ops using applyEqualVerifyFuse.induct with
  | case1 => intros _ _ _ _; rfl
  | case2 rest' ih =>
    intro hNoIf s hWT hStrict
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.opcode "OP_EQUAL" :: .opcode "OP_VERIFY" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    -- Extract `.twoBytes` precondition from hStrict at OP_EQUAL position.
    have ⟨hPrecondGuard, hStrictTail⟩ :=
      (equalVerifyFuse_bytesStrict_cons (.opcode "OP_EQUAL") _ s).mp hStrict
    have hPrecondBytes : precondMet .twoBytes s := by
      have hOpEq : isOpEqual (.opcode "OP_EQUAL") = true := isOpEqual_opcode_equal
      rw [hOpEq] at hPrecondGuard
      simpa using hPrecondGuard
    obtain ⟨b, a, rest_top, hStack⟩ := precondMet_twoBytes_extract_strict s hPrecondBytes
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    show runOps (.opcode "OP_EQUALVERIFY" :: applyEqualVerifyFuse rest') s
         = runOps (.opcode "OP_EQUAL" :: .opcode "OP_VERIFY" :: rest') s
    rw [equalVerifyFuse_extends_anyBytes s a b rest_top rest' hStack]
    apply runOps_cons_opcode_cong_typed
    intro s' hStepEV
    have hStepDef : stepNonIf (.opcode "OP_EQUALVERIFY") s
                  = (if decide (a.toList = b.toList) then
                      .ok ({ s with stack := rest_top } : StackState)
                     else .error .assertFailed) := by
      rw [stepNonIf_opcode]
      rcases hStack with hBB | hBO | hOB | hOO
      · rw [runOpcode_EQUALVERIFY_def, popN_two_cons s (.vBytes b) (.vBytes a) rest_top hBB]
        simp [asBytes?]
      · rw [runOpcode_EQUALVERIFY_def, popN_two_cons s (.vBytes b) (.vOpaque a) rest_top hBO]
        simp [asBytes?]
      · rw [runOpcode_EQUALVERIFY_def, popN_two_cons s (.vOpaque b) (.vBytes a) rest_top hOB]
        simp [asBytes?]
      · rw [runOpcode_EQUALVERIFY_def, popN_two_cons s (.vOpaque b) (.vOpaque a) rest_top hOO]
        simp [asBytes?]
    rw [hStepDef] at hStepEV
    by_cases hEq : decide (a.toList = b.toList) = true
    · rw [hEq] at hStepEV
      simp at hStepEV
      have hSEq : s' = ({ s with stack := rest_top } : StackState) := hStepEV.symm
      have hStep1 : stepNonIf (.opcode "OP_EQUAL") s
                  = .ok ((({ s with stack := rest_top } : StackState).push
                           (.vBool (decide (a.toList = b.toList))))) :=
        stepNonIf_OPEQUAL_anyBytes s a b rest_top hStack
      have hStrictTail' : equalVerifyFuse_bytesStrict (.opcode "OP_VERIFY" :: rest')
                            ((({ s with stack := rest_top } : StackState).push
                                (.vBool (decide (a.toList = b.toList))))) :=
        hStrictTail _ hStep1
      have ⟨_, hStrictTail2⟩ :=
        (equalVerifyFuse_bytesStrict_cons (.opcode "OP_VERIFY") rest' _).mp hStrictTail'
      have hStep2 : stepNonIf (.opcode "OP_VERIFY")
                      (({ s with stack := rest_top } : StackState).push
                        (.vBool (decide (a.toList = b.toList))))
                  = .ok ({ s with stack := rest_top } : StackState) := by
        rw [stepNonIf_opcode, runOpcode_verify_vBool, hEq]
        rfl
      have hStrictRest' : equalVerifyFuse_bytesStrict rest'
                            ({ s with stack := rest_top } : StackState) :=
        hStrictTail2 _ hStep2
      have hWell1 := hCont _ hStep1
      have ⟨_, hCont1⟩ := wellTypedRun_cons _ _ _ |>.mp hWell1
      have hWellRest : wellTypedRun rest' ({ s with stack := rest_top } : StackState) :=
        hCont1 _ hStep2
      rw [hSEq]
      exact ih hRestNoIf _ hWellRest hStrictRest'
    · rw [show decide (a.toList = b.toList) = false from by
            rcases h : decide (a.toList = b.toList) with _ | _
            · rfl
            · exact absurd h hEq] at hStepEV
      simp at hStepEV
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT hStrict
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have hStrictTail : ∀ s', stepNonIf op s = .ok s' → equalVerifyFuse_bytesStrict rest' s' :=
      ((equalVerifyFuse_bytesStrict_cons op rest' s).mp hStrict).2
    have ihTyped : ∀ s', stepNonIf op s = .ok s' →
        runOps (applyEqualVerifyFuse rest') s' = runOps rest' s' := by
      intro s' hStep
      exact ih hRestNoIf s' (hCont s' hStep) (hStrictTail s' hStep)
    match op with
    | .ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
    | .push v   =>
        show runOps (.push v :: applyEqualVerifyFuse rest') s = runOps (.push v :: rest') s
        exact runOps_cons_push_cong_typed v _ _ s ihTyped
    | .dup      =>
        show runOps (.dup :: applyEqualVerifyFuse rest') s = runOps (.dup :: rest') s
        exact runOps_cons_dup_cong_typed _ _ s ihTyped
    | .swap     =>
        show runOps (.swap :: applyEqualVerifyFuse rest') s = runOps (.swap :: rest') s
        exact runOps_cons_swap_cong_typed _ _ s ihTyped
    | .drop     =>
        show runOps (.drop :: applyEqualVerifyFuse rest') s = runOps (.drop :: rest') s
        exact runOps_cons_drop_cong_typed _ _ s ihTyped
    | .nip      =>
        show runOps (.nip :: applyEqualVerifyFuse rest') s = runOps (.nip :: rest') s
        exact runOps_cons_nip_cong_typed _ _ s ihTyped
    | .over     =>
        show runOps (.over :: applyEqualVerifyFuse rest') s = runOps (.over :: rest') s
        exact runOps_cons_over_cong_typed _ _ s ihTyped
    | .rot      =>
        show runOps (.rot :: applyEqualVerifyFuse rest') s = runOps (.rot :: rest') s
        exact runOps_cons_rot_cong_typed _ _ s ihTyped
    | .tuck     =>
        show runOps (.tuck :: applyEqualVerifyFuse rest') s = runOps (.tuck :: rest') s
        exact runOps_cons_tuck_cong_typed _ _ s ihTyped
    | .roll d   =>
        show runOps (.roll d :: applyEqualVerifyFuse rest') s = runOps (.roll d :: rest') s
        exact runOps_cons_roll_cong_typed d _ _ s ihTyped
    | .pick d   =>
        show runOps (.pick d :: applyEqualVerifyFuse rest') s = runOps (.pick d :: rest') s
        exact runOps_cons_pick_cong_typed d _ _ s ihTyped
    | .pickStruct d =>
        show runOps (.pickStruct d :: applyEqualVerifyFuse rest') s = runOps (.pickStruct d :: rest') s
        exact runOps_cons_pickStruct_cong_typed d _ _ s ihTyped
    | .opcode code =>
        rw [applyEqualVerifyFuse_cons_no_match (.opcode code) rest'
              (fun rt hOp hRest => h_no_match rt hOp hRest)]
        exact runOps_cons_opcode_cong_typed code _ _ s ihTyped
    | .placeholder i n =>
        show runOps (.placeholder i n :: applyEqualVerifyFuse rest') s
             = runOps (.placeholder i n :: rest') s
        exact runOps_cons_placeholder_cong_typed i n _ _ s ihTyped
    | .pushCodesepIndex =>
        show runOps (.pushCodesepIndex :: applyEqualVerifyFuse rest') s
             = runOps (.pushCodesepIndex :: rest') s
        exact runOps_cons_pushCodesepIndex_cong_typed _ _ s ihTyped
    | .rawBytes b =>
        show runOps (.rawBytes b :: applyEqualVerifyFuse rest') s
             = runOps (.rawBytes b :: rest') s
        exact runOps_cons_rawBytes_cong_typed b _ _ s ihTyped

/-! ### `equalVerifyFuse_eitherStrict` — unified precondition

Combines int and bytes: at every OP_EQUAL position, either the top two
elements are two ints (`precondMet .twoInts`) OR they are two
bytes/opaque (`precondMet .twoBytes`). This is the natural typing
discipline for OP_EQUAL: it accepts either int or bytes operands. -/
def equalVerifyFuse_eitherStrict (ops : List StackOp) (s : StackState) : Prop :=
  match ops with
  | [] => True
  | op :: rest =>
      (if isOpEqual op then (precondMet .twoInts s ∨ precondMet .twoBytes s) else True) ∧
      (∀ s', stepNonIf op s = .ok s' → equalVerifyFuse_eitherStrict rest s')

theorem equalVerifyFuse_eitherStrict_nil (s : StackState) :
    equalVerifyFuse_eitherStrict [] s := True.intro

theorem equalVerifyFuse_eitherStrict_cons (op : StackOp) (rest : List StackOp) (s : StackState) :
    equalVerifyFuse_eitherStrict (op :: rest) s ↔
      ((if isOpEqual op then (precondMet .twoInts s ∨ precondMet .twoBytes s) else True) ∧
        (∀ s', stepNonIf op s = .ok s' → equalVerifyFuse_eitherStrict rest s')) :=
  Iff.rfl

/-! F1 decidability — same `Bool`-mirror pattern as `wellTypedRun`. The
`if isOpEqual op then …` head check decides via the existing
`precondMet` Decidable instance, and the `∀ s'` tail collapses on
`stepNonIf`'s functional result. -/

def equalVerifyFuse_eitherStrictBool : List StackOp → StackState → Bool
  | [], _ => true
  | op :: rest, s =>
      (if isOpEqual op
        then decide (precondMet .twoInts s ∨ precondMet .twoBytes s)
        else true) &&
      (match stepNonIf op s with
       | .ok s' => equalVerifyFuse_eitherStrictBool rest s'
       | .error _ => true)

theorem equalVerifyFuse_eitherStrictBool_iff :
    ∀ (ops : List StackOp) (s : StackState),
      equalVerifyFuse_eitherStrictBool ops s = true ↔
        equalVerifyFuse_eitherStrict ops s
  | [], _ => by simp [equalVerifyFuse_eitherStrictBool, equalVerifyFuse_eitherStrict]
  | op :: rest, s => by
    unfold equalVerifyFuse_eitherStrictBool equalVerifyFuse_eitherStrict
    constructor
    · intro h
      rw [Bool.and_eq_true] at h
      obtain ⟨hHead, hRest⟩ := h
      refine ⟨?_, ?_⟩
      · by_cases hEq : isOpEqual op
        · rw [if_pos hEq] at hHead ⊢
          exact of_decide_eq_true hHead
        · rw [if_neg hEq]; trivial
      · intro s' hStep
        have : equalVerifyFuse_eitherStrictBool rest s' = true := by
          rw [hStep] at hRest; exact hRest
        exact (equalVerifyFuse_eitherStrictBool_iff rest s').mp this
    · intro ⟨hHead, hStep⟩
      rw [Bool.and_eq_true]
      refine ⟨?_, ?_⟩
      · by_cases hEq : isOpEqual op
        · rw [if_pos hEq] at hHead ⊢
          exact decide_eq_true hHead
        · rw [if_neg hEq]
      · cases hRes : stepNonIf op s with
        | error _ => rfl
        | ok s' =>
            have := hStep s' hRes
            exact (equalVerifyFuse_eitherStrictBool_iff rest s').mpr this

instance equalVerifyFuse_eitherStrict_decidable
    (ops : List StackOp) (s : StackState) :
    Decidable (equalVerifyFuse_eitherStrict ops s) :=
  decidable_of_iff (equalVerifyFuse_eitherStrictBool ops s = true)
    (equalVerifyFuse_eitherStrictBool_iff ops s)

/-- Unified `equalVerifyFuse_pass_sound`. At each OP_EQUAL firing position,
case-split on the `eitherStrict` disjunction and apply the int or bytes
recipe. Non-firing positions inherit the same Phase 3s `case3` dispatcher. -/
theorem equalVerifyFuse_pass_sound :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        equalVerifyFuse_eitherStrict ops s →
        runOps (applyEqualVerifyFuse ops) s = runOps ops s := by
  intro ops
  induction ops using applyEqualVerifyFuse.induct with
  | case1 => intros _ _ _ _; rfl
  | case2 rest' ih =>
    intro hNoIf s hWT hStrict
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.opcode "OP_EQUAL" :: .opcode "OP_VERIFY" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    -- Extract `eitherStrict` at OP_EQUAL position: twoInts ∨ twoBytes.
    have ⟨hPrecondGuard, hStrictTail⟩ :=
      (equalVerifyFuse_eitherStrict_cons (.opcode "OP_EQUAL") _ s).mp hStrict
    have hPrecondEither : precondMet .twoInts s ∨ precondMet .twoBytes s := by
      have hOpEq : isOpEqual (.opcode "OP_EQUAL") = true := isOpEqual_opcode_equal
      rw [hOpEq] at hPrecondGuard
      simpa using hPrecondGuard
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    -- Case-split on the disjunction.
    rcases hPrecondEither with hInts | hBytes
    · -- Int path: same as equalVerifyFuse_pass_sound_int's case2.
      obtain ⟨a, b, rest_top, hStack⟩ := precondMet_twoInts_extract s hInts
      show runOps (.opcode "OP_EQUALVERIFY" :: applyEqualVerifyFuse rest') s
           = runOps (.opcode "OP_EQUAL" :: .opcode "OP_VERIFY" :: rest') s
      rw [equalVerifyFuse_extends_int s a b rest_top rest' hStack]
      apply runOps_cons_opcode_cong_typed
      intro s' hStepEV
      have hStepDef : stepNonIf (.opcode "OP_EQUALVERIFY") s
                    = (if decide (a = b) then
                        .ok ({ s with stack := rest_top } : StackState)
                       else .error .assertFailed) := by
        rw [stepNonIf_opcode, runOpcode_equalVerify_int s a b rest_top hStack]
      rw [hStepDef] at hStepEV
      by_cases hEq : decide (a = b) = true
      · rw [hEq] at hStepEV
        simp at hStepEV
        have hSEq : s' = ({ s with stack := rest_top } : StackState) := hStepEV.symm
        have hStep1 : stepNonIf (.opcode "OP_EQUAL") s
                    = .ok ((({ s with stack := rest_top } : StackState).push
                             (.vBool (decide (a = b))))) := by
          rw [stepNonIf_opcode, runOpcode_equal_int s a b rest_top hStack]
        have hStrictTail' : equalVerifyFuse_eitherStrict (.opcode "OP_VERIFY" :: rest')
                              ((({ s with stack := rest_top } : StackState).push
                                  (.vBool (decide (a = b))))) :=
          hStrictTail _ hStep1
        have ⟨_, hStrictTail2⟩ :=
          (equalVerifyFuse_eitherStrict_cons (.opcode "OP_VERIFY") rest' _).mp hStrictTail'
        have hStep2 : stepNonIf (.opcode "OP_VERIFY")
                        (({ s with stack := rest_top } : StackState).push
                          (.vBool (decide (a = b))))
                    = .ok ({ s with stack := rest_top } : StackState) := by
          rw [stepNonIf_opcode, runOpcode_verify_vBool, hEq]
          rfl
        have hStrictRest' : equalVerifyFuse_eitherStrict rest'
                              ({ s with stack := rest_top } : StackState) :=
          hStrictTail2 _ hStep2
        have hWell1 := hCont _ hStep1
        have ⟨_, hCont1⟩ := wellTypedRun_cons _ _ _ |>.mp hWell1
        have hWellRest : wellTypedRun rest' ({ s with stack := rest_top } : StackState) :=
          hCont1 _ hStep2
        rw [hSEq]
        exact ih hRestNoIf _ hWellRest hStrictRest'
      · rw [show decide (a = b) = false from by
              rcases h : decide (a = b) with _ | _
              · rfl
              · exact absurd h hEq] at hStepEV
        simp at hStepEV
    · -- Bytes path: same as equalVerifyFuse_pass_sound_bytes's case2.
      obtain ⟨b, a, rest_top, hStack⟩ := precondMet_twoBytes_extract_strict s hBytes
      show runOps (.opcode "OP_EQUALVERIFY" :: applyEqualVerifyFuse rest') s
           = runOps (.opcode "OP_EQUAL" :: .opcode "OP_VERIFY" :: rest') s
      rw [equalVerifyFuse_extends_anyBytes s a b rest_top rest' hStack]
      apply runOps_cons_opcode_cong_typed
      intro s' hStepEV
      have hStepDef : stepNonIf (.opcode "OP_EQUALVERIFY") s
                    = (if decide (a.toList = b.toList) then
                        .ok ({ s with stack := rest_top } : StackState)
                       else .error .assertFailed) := by
        rw [stepNonIf_opcode]
        rcases hStack with hBB | hBO | hOB | hOO
        · rw [runOpcode_EQUALVERIFY_def, popN_two_cons s (.vBytes b) (.vBytes a) rest_top hBB]
          simp [asBytes?]
        · rw [runOpcode_EQUALVERIFY_def, popN_two_cons s (.vBytes b) (.vOpaque a) rest_top hBO]
          simp [asBytes?]
        · rw [runOpcode_EQUALVERIFY_def, popN_two_cons s (.vOpaque b) (.vBytes a) rest_top hOB]
          simp [asBytes?]
        · rw [runOpcode_EQUALVERIFY_def, popN_two_cons s (.vOpaque b) (.vOpaque a) rest_top hOO]
          simp [asBytes?]
      rw [hStepDef] at hStepEV
      by_cases hEq : decide (a.toList = b.toList) = true
      · rw [hEq] at hStepEV
        simp at hStepEV
        have hSEq : s' = ({ s with stack := rest_top } : StackState) := hStepEV.symm
        have hStep1 : stepNonIf (.opcode "OP_EQUAL") s
                    = .ok ((({ s with stack := rest_top } : StackState).push
                             (.vBool (decide (a.toList = b.toList))))) :=
          stepNonIf_OPEQUAL_anyBytes s a b rest_top hStack
        have hStrictTail' : equalVerifyFuse_eitherStrict (.opcode "OP_VERIFY" :: rest')
                              ((({ s with stack := rest_top } : StackState).push
                                  (.vBool (decide (a.toList = b.toList))))) :=
          hStrictTail _ hStep1
        have ⟨_, hStrictTail2⟩ :=
          (equalVerifyFuse_eitherStrict_cons (.opcode "OP_VERIFY") rest' _).mp hStrictTail'
        have hStep2 : stepNonIf (.opcode "OP_VERIFY")
                        (({ s with stack := rest_top } : StackState).push
                          (.vBool (decide (a.toList = b.toList))))
                    = .ok ({ s with stack := rest_top } : StackState) := by
          rw [stepNonIf_opcode, runOpcode_verify_vBool, hEq]
          rfl
        have hStrictRest' : equalVerifyFuse_eitherStrict rest'
                              ({ s with stack := rest_top } : StackState) :=
          hStrictTail2 _ hStep2
        have hWell1 := hCont _ hStep1
        have ⟨_, hCont1⟩ := wellTypedRun_cons _ _ _ |>.mp hWell1
        have hWellRest : wellTypedRun rest' ({ s with stack := rest_top } : StackState) :=
          hCont1 _ hStep2
        rw [hSEq]
        exact ih hRestNoIf _ hWellRest hStrictRest'
      · rw [show decide (a.toList = b.toList) = false from by
              rcases h : decide (a.toList = b.toList) with _ | _
              · rfl
              · exact absurd h hEq] at hStepEV
        simp at hStepEV
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT hStrict
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have hStrictTail : ∀ s', stepNonIf op s = .ok s' → equalVerifyFuse_eitherStrict rest' s' :=
      ((equalVerifyFuse_eitherStrict_cons op rest' s).mp hStrict).2
    have ihTyped : ∀ s', stepNonIf op s = .ok s' →
        runOps (applyEqualVerifyFuse rest') s' = runOps rest' s' := by
      intro s' hStep
      exact ih hRestNoIf s' (hCont s' hStep) (hStrictTail s' hStep)
    match op with
    | .ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
    | .push v   =>
        show runOps (.push v :: applyEqualVerifyFuse rest') s = runOps (.push v :: rest') s
        exact runOps_cons_push_cong_typed v _ _ s ihTyped
    | .dup      =>
        show runOps (.dup :: applyEqualVerifyFuse rest') s = runOps (.dup :: rest') s
        exact runOps_cons_dup_cong_typed _ _ s ihTyped
    | .swap     =>
        show runOps (.swap :: applyEqualVerifyFuse rest') s = runOps (.swap :: rest') s
        exact runOps_cons_swap_cong_typed _ _ s ihTyped
    | .drop     =>
        show runOps (.drop :: applyEqualVerifyFuse rest') s = runOps (.drop :: rest') s
        exact runOps_cons_drop_cong_typed _ _ s ihTyped
    | .nip      =>
        show runOps (.nip :: applyEqualVerifyFuse rest') s = runOps (.nip :: rest') s
        exact runOps_cons_nip_cong_typed _ _ s ihTyped
    | .over     =>
        show runOps (.over :: applyEqualVerifyFuse rest') s = runOps (.over :: rest') s
        exact runOps_cons_over_cong_typed _ _ s ihTyped
    | .rot      =>
        show runOps (.rot :: applyEqualVerifyFuse rest') s = runOps (.rot :: rest') s
        exact runOps_cons_rot_cong_typed _ _ s ihTyped
    | .tuck     =>
        show runOps (.tuck :: applyEqualVerifyFuse rest') s = runOps (.tuck :: rest') s
        exact runOps_cons_tuck_cong_typed _ _ s ihTyped
    | .roll d   =>
        show runOps (.roll d :: applyEqualVerifyFuse rest') s = runOps (.roll d :: rest') s
        exact runOps_cons_roll_cong_typed d _ _ s ihTyped
    | .pick d   =>
        show runOps (.pick d :: applyEqualVerifyFuse rest') s = runOps (.pick d :: rest') s
        exact runOps_cons_pick_cong_typed d _ _ s ihTyped
    | .pickStruct d =>
        show runOps (.pickStruct d :: applyEqualVerifyFuse rest') s = runOps (.pickStruct d :: rest') s
        exact runOps_cons_pickStruct_cong_typed d _ _ s ihTyped
    | .opcode code =>
        rw [applyEqualVerifyFuse_cons_no_match (.opcode code) rest'
              (fun rt hOp hRest => h_no_match rt hOp hRest)]
        exact runOps_cons_opcode_cong_typed code _ _ s ihTyped
    | .placeholder i n =>
        show runOps (.placeholder i n :: applyEqualVerifyFuse rest') s
             = runOps (.placeholder i n :: rest') s
        exact runOps_cons_placeholder_cong_typed i n _ _ s ihTyped
    | .pushCodesepIndex =>
        show runOps (.pushCodesepIndex :: applyEqualVerifyFuse rest') s
             = runOps (.pushCodesepIndex :: rest') s
        exact runOps_cons_pushCodesepIndex_cong_typed _ _ s ihTyped
    | .rawBytes b =>
        show runOps (.rawBytes b :: applyEqualVerifyFuse rest') s
             = runOps (.rawBytes b :: rest') s
        exact runOps_cons_rawBytes_cong_typed b _ _ s ihTyped

/-! ## Phase 3u — additional 2-op rules from `peephole.ts`

This section ports four additional 2-op peephole rules from
`packages/runar-compiler/src/optimizer/peephole.ts` to Lean and proves
each one's `_pass_sound` theorem under the established recipe.

* `oneSub`        — `[push 1, OP_SUB] → [OP_1SUB]`        (mirrors `oneAdd`)
* `doubleOver`    — `[over, over]    → [OP_2DUP]`         (twoElems precond)
* `doubleDrop`    — `[drop, drop]    → [OP_2DROP]`        (twoElems precond)
* `zeroNumEqual`  — `[push 0, OP_NUMEQUAL] → [OP_NOT]`    (bigint precond)

The 3-op constant folds (`pushPushAdd`/`pushPushSub`/`pushPushMul`)
follow this section. The previously-deferred `checkMultiSigVerifyFuse`
rule is landed in the **Phase 3z-B** section below
`pushPushMul_pass_sound`, after the backing `Stack/Eval.lean` extension
(`OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY` semantics). The 5
roll/pick depth simplifications are single-op rewrites on the bundled
`.roll d` / `.pick d` ops — see `rollPickRewriteOne` and the Phase 7.9.d
section.
-/

/-! ### `oneSub_pass_sound` — Phase 3u

Non-identity rewrite `[push 1, OP_SUB] → [OP_1SUB]` under `.vBigint a :: _`
precondition. Mirrors `oneAdd_pass_sound`. -/


theorem applyOneSub_empty : applyOneSub [] = [] := rfl

theorem applyOneSub_match (rest : List StackOp) :
    applyOneSub (.push (.bigint 1) :: .opcode "OP_SUB" :: rest)
    = .opcode "OP_1SUB" :: applyOneSub rest := rfl

theorem runOpcode_1SUB_def (s : StackState) :
    runOpcode "OP_1SUB" s = liftIntUnary s (fun i => .vBigint (i - 1)) := rfl

/-- `[push 1, OP_SUB]` extends to `[OP_1SUB]` under `.vBigint a :: rest_stack` precondition. -/
theorem oneSub_extends (s : StackState) (a : Int) (rest_stack : List ANF.Eval.Value)
    (rest : List StackOp) (hs : s.stack = .vBigint a :: rest_stack) :
    runOps (.push (.bigint 1) :: .opcode "OP_SUB" :: rest) s
    = runOps (.opcode "OP_1SUB" :: rest) s := by
  rw [runOps_cons_PUSHbigint]
  have hs' : (s.push (.vBigint 1)).stack = .vBigint 1 :: .vBigint a :: rest_stack := by
    unfold StackState.push; simp [hs]
  rw [runOps_cons_OPSUB_two_ints (s.push (.vBigint 1)) a 1 rest_stack rest hs']
  rw [runOps_cons_opcode_eq, stepNonIf_opcode]
  rw [runOpcode_1SUB_def]
  unfold liftIntUnary StackState.pop?
  rw [hs]
  simp [asInt?]
  cases s
  simp_all [StackState.push]

private theorem applyOneSub_cons_no_match
    (op : StackOp) (rest : List StackOp)
    (h : ∀ rt, op = .push (.bigint 1) → rest = .opcode "OP_SUB" :: rt → False) :
    applyOneSub (op :: rest) = op :: applyOneSub rest :=
  applyOneSub.eq_3 op rest h

theorem oneSub_pass_sound :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        runOps (applyOneSub ops) s = runOps ops s := by
  intro ops
  induction ops using applyOneSub.induct with
  | case1 => intros _ _ _; rfl
  | case2 rest' ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.push (.bigint 1) :: .opcode "OP_SUB" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have hStepPush : stepNonIf (.push (.bigint 1)) s = .ok (s.push (.vBigint 1)) :=
      stepNonIf_push_bigint s 1
    have hWellSub : wellTypedRun (.opcode "OP_SUB" :: rest') (s.push (.vBigint 1)) :=
      hCont _ hStepPush
    have ⟨hPrecondSub, _⟩ := wellTypedRun_cons _ _ _ |>.mp hWellSub
    obtain ⟨a, b, rest_stack, hStackPush⟩ :=
      precondMet_twoInts_extract _ hPrecondSub
    have hPushStack : (s.push (.vBigint 1)).stack = .vBigint 1 :: s.stack := by
      unfold StackState.push; simp
    have hStackEq : .vBigint 1 :: s.stack = .vBigint b :: .vBigint a :: rest_stack := by
      rw [← hPushStack]; exact hStackPush
    have hb : b = 1 := by
      have hHead := List.head_eq_of_cons_eq hStackEq
      injection hHead with h
      exact h.symm
    have hSStack : s.stack = .vBigint a :: rest_stack :=
      List.tail_eq_of_cons_eq hStackEq
    have hStackForSub : (s.push (.vBigint 1)).stack
                      = .vBigint 1 :: .vBigint a :: rest_stack := by
      rw [hPushStack, hSStack]
    show runOps (.opcode "OP_1SUB" :: applyOneSub rest') s
         = runOps (.push (.bigint 1) :: .opcode "OP_SUB" :: rest') s
    rw [oneSub_extends s a rest_stack rest' hSStack]
    apply runOps_cons_opcode_cong_typed
    intro s' hStep1SUB
    have ⟨_, hContSub⟩ := wellTypedRun_cons _ _ _ |>.mp hWellSub
    have hStepSub : stepNonIf (.opcode "OP_SUB") (s.push (.vBigint 1)) = .ok s' := by
      rw [stepNonIf_opcode]
      rw [runOpcode_sub_int_concrete (s.push (.vBigint 1)) a 1 rest_stack hStackForSub]
      have hStepDef : stepNonIf (.opcode "OP_1SUB") s
                    = .ok (({ s with stack := rest_stack } : StackState).push (.vBigint (a - 1))) := by
        rw [stepNonIf_opcode, runOpcode_1SUB_def]
        unfold liftIntUnary StackState.pop?
        rw [hSStack]
        simp [asInt?, StackState.push]
      have hSEq : s' = ({ s with stack := rest_stack } : StackState).push (.vBigint (a - 1)) := by
        rw [hStepDef] at hStep1SUB
        exact ((Except.ok.injEq _ _).mp hStep1SUB).symm
      rw [hSEq]
      cases s
      simp_all [StackState.push]
    have hWellRest : wellTypedRun rest' s' := hContSub s' hStepSub
    exact ih hRestNoIf s' hWellRest
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have ihTyped : ∀ s', stepNonIf op s = .ok s' →
        runOps (applyOneSub rest') s' = runOps rest' s' := by
      intro s' hStep
      exact ih hRestNoIf s' (hCont s' hStep)
    match op with
    | .ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
    | .push v   =>
        rw [applyOneSub_cons_no_match (.push v) rest'
              (fun rt hOp hRest => h_no_match rt hOp hRest)]
        exact runOps_cons_push_cong_typed v _ _ s ihTyped
    | .dup      =>
        show runOps (.dup :: applyOneSub rest') s = runOps (.dup :: rest') s
        exact runOps_cons_dup_cong_typed _ _ s ihTyped
    | .swap     =>
        show runOps (.swap :: applyOneSub rest') s = runOps (.swap :: rest') s
        exact runOps_cons_swap_cong_typed _ _ s ihTyped
    | .drop     =>
        show runOps (.drop :: applyOneSub rest') s = runOps (.drop :: rest') s
        exact runOps_cons_drop_cong_typed _ _ s ihTyped
    | .nip      =>
        show runOps (.nip :: applyOneSub rest') s = runOps (.nip :: rest') s
        exact runOps_cons_nip_cong_typed _ _ s ihTyped
    | .over     =>
        show runOps (.over :: applyOneSub rest') s = runOps (.over :: rest') s
        exact runOps_cons_over_cong_typed _ _ s ihTyped
    | .rot      =>
        show runOps (.rot :: applyOneSub rest') s = runOps (.rot :: rest') s
        exact runOps_cons_rot_cong_typed _ _ s ihTyped
    | .tuck     =>
        show runOps (.tuck :: applyOneSub rest') s = runOps (.tuck :: rest') s
        exact runOps_cons_tuck_cong_typed _ _ s ihTyped
    | .roll d   =>
        show runOps (.roll d :: applyOneSub rest') s = runOps (.roll d :: rest') s
        exact runOps_cons_roll_cong_typed d _ _ s ihTyped
    | .pick d   =>
        show runOps (.pick d :: applyOneSub rest') s = runOps (.pick d :: rest') s
        exact runOps_cons_pick_cong_typed d _ _ s ihTyped
    | .pickStruct d =>
        show runOps (.pickStruct d :: applyOneSub rest') s = runOps (.pickStruct d :: rest') s
        exact runOps_cons_pickStruct_cong_typed d _ _ s ihTyped
    | .opcode code =>
        show runOps (.opcode code :: applyOneSub rest') s = runOps (.opcode code :: rest') s
        exact runOps_cons_opcode_cong_typed code _ _ s ihTyped
    | .placeholder i n =>
        show runOps (.placeholder i n :: applyOneSub rest') s
             = runOps (.placeholder i n :: rest') s
        exact runOps_cons_placeholder_cong_typed i n _ _ s ihTyped
    | .pushCodesepIndex =>
        show runOps (.pushCodesepIndex :: applyOneSub rest') s
             = runOps (.pushCodesepIndex :: rest') s
        exact runOps_cons_pushCodesepIndex_cong_typed _ _ s ihTyped
    | .rawBytes b =>
        show runOps (.rawBytes b :: applyOneSub rest') s
             = runOps (.rawBytes b :: rest') s
        exact runOps_cons_rawBytes_cong_typed b _ _ s ihTyped

/-! ### `doubleOver_pass_sound` — Phase 3u

Non-identity rewrite `[over, over] → [OP_2DUP]` under `.twoElems` precondition. -/


theorem applyDoubleOver_empty : applyDoubleOver [] = [] := rfl

theorem applyDoubleOver_match (rest : List StackOp) :
    applyDoubleOver (.over :: .over :: rest)
    = .opcode "OP_2DUP" :: applyDoubleOver rest := rfl

theorem runOpcode_2DUP_def (s : StackState) :
    runOpcode "OP_2DUP" s
    = (match applyOver s with
       | .error e => .error e
       | .ok s1 => applyOver s1) := rfl

/-- `applyOver` on a 2+-element stack `a :: b :: rest_top`. -/
private theorem applyOver_cons2 (s : StackState) (a b : ANF.Eval.Value)
    (rest_top : List ANF.Eval.Value) (hs : s.stack = a :: b :: rest_top) :
    applyOver s = .ok ({ s with stack := b :: a :: b :: rest_top } : StackState) := by
  unfold applyOver
  rw [hs]

private theorem stepNonIf_over_def (s : StackState) :
    stepNonIf .over s = applyOver s := rfl

/-- `[over, over]` extends to `[OP_2DUP]` under `.twoElems` precondition. -/
theorem doubleOver_extends (s : StackState) (a b : ANF.Eval.Value)
    (rest_top : List ANF.Eval.Value) (rest : List StackOp)
    (hs : s.stack = a :: b :: rest_top) :
    runOps (.over :: .over :: rest) s
    = runOps (.opcode "OP_2DUP" :: rest) s := by
  have hs1 : ({ s with stack := b :: a :: b :: rest_top } : StackState).stack
           = b :: a :: b :: rest_top := rfl
  -- Both sides reduce to `runOps rest ({ s with stack := a :: b :: a :: b :: rest_top })`.
  have hLHS : runOps (.over :: .over :: rest) s
            = runOps rest ({ s with stack := a :: b :: a :: b :: rest_top } : StackState) := by
    rw [runOps_cons_over_eq, stepNonIf_over_def, applyOver_cons2 s a b rest_top hs]
    show runOps (.over :: rest) ({ s with stack := b :: a :: b :: rest_top } : StackState)
         = runOps rest ({ s with stack := a :: b :: a :: b :: rest_top } : StackState)
    rw [runOps_cons_over_eq, stepNonIf_over_def,
        applyOver_cons2 _ b a (b :: rest_top) hs1]
  have hRHS : runOps (.opcode "OP_2DUP" :: rest) s
            = runOps rest ({ s with stack := a :: b :: a :: b :: rest_top } : StackState) := by
    rw [runOps_cons_opcode_eq, stepNonIf_opcode, runOpcode_2DUP_def]
    rw [applyOver_cons2 s a b rest_top hs]
    show (match applyOver ({ s with stack := b :: a :: b :: rest_top } : StackState) with
          | Except.error e => Except.error e
          | Except.ok s'   => runOps rest s')
       = runOps rest ({ s with stack := a :: b :: a :: b :: rest_top } : StackState)
    rw [applyOver_cons2 _ b a (b :: rest_top) hs1]
  rw [hLHS, hRHS]

private theorem applyDoubleOver_cons_no_match
    (op : StackOp) (rest : List StackOp)
    (h : ∀ rt, op = .over → rest = .over :: rt → False) :
    applyDoubleOver (op :: rest) = op :: applyDoubleOver rest :=
  applyDoubleOver.eq_3 op rest h

theorem doubleOver_pass_sound :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        runOps (applyDoubleOver ops) s = runOps ops s := by
  intro ops
  induction ops using applyDoubleOver.induct with
  | case1 => intros _ _ _; rfl
  | case2 rest' ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.over :: .over :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    have ⟨hPrecond, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    obtain ⟨a, b, rest_top, hStack⟩ := precondMet_twoElems_extract s hPrecond
    -- After first over: stack = b :: a :: b :: rest_top.
    let s1 : StackState := { s with stack := b :: a :: b :: rest_top }
    have hStepOver1 : stepNonIf .over s = .ok s1 := by
      rw [stepNonIf_over_def]; exact applyOver_cons2 s a b rest_top hStack
    have hWell1 : wellTypedRun (.over :: rest') s1 := hCont s1 hStepOver1
    have ⟨_, hCont1⟩ := wellTypedRun_cons _ _ _ |>.mp hWell1
    -- After second over: stack = a :: b :: a :: b :: rest_top.
    let s2 : StackState := { s with stack := a :: b :: a :: b :: rest_top }
    have hs1stack : s1.stack = b :: a :: b :: rest_top := rfl
    have hStepOver2 : stepNonIf .over s1 = .ok s2 := by
      rw [stepNonIf_over_def]
      rw [applyOver_cons2 s1 b a (b :: rest_top) hs1stack]
    have hWellRest : wellTypedRun rest' s2 := hCont1 s2 hStepOver2
    show runOps (.opcode "OP_2DUP" :: applyDoubleOver rest') s
         = runOps (.over :: .over :: rest') s
    rw [doubleOver_extends s a b rest_top rest' hStack]
    apply runOps_cons_opcode_cong_typed
    intro s' hStep2DUP
    -- s' = s2 from hStep2DUP.
    have hStepDef : stepNonIf (.opcode "OP_2DUP") s = .ok s2 := by
      rw [stepNonIf_opcode, runOpcode_2DUP_def]
      rw [applyOver_cons2 s a b rest_top hStack]
      show applyOver ({ s with stack := b :: a :: b :: rest_top } : StackState) = Except.ok s2
      rw [applyOver_cons2 _ b a (b :: rest_top) hs1stack]
    have hSEq : s' = s2 := by
      rw [hStepDef] at hStep2DUP
      exact ((Except.ok.injEq _ _).mp hStep2DUP).symm
    rw [hSEq]
    exact ih hRestNoIf s2 hWellRest
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have ihTyped : ∀ s', stepNonIf op s = .ok s' →
        runOps (applyDoubleOver rest') s' = runOps rest' s' := by
      intro s' hStep
      exact ih hRestNoIf s' (hCont s' hStep)
    match op with
    | .ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
    | .push v   =>
        show runOps (.push v :: applyDoubleOver rest') s = runOps (.push v :: rest') s
        exact runOps_cons_push_cong_typed v _ _ s ihTyped
    | .dup      =>
        show runOps (.dup :: applyDoubleOver rest') s = runOps (.dup :: rest') s
        exact runOps_cons_dup_cong_typed _ _ s ihTyped
    | .swap     =>
        show runOps (.swap :: applyDoubleOver rest') s = runOps (.swap :: rest') s
        exact runOps_cons_swap_cong_typed _ _ s ihTyped
    | .drop     =>
        show runOps (.drop :: applyDoubleOver rest') s = runOps (.drop :: rest') s
        exact runOps_cons_drop_cong_typed _ _ s ihTyped
    | .nip      =>
        show runOps (.nip :: applyDoubleOver rest') s = runOps (.nip :: rest') s
        exact runOps_cons_nip_cong_typed _ _ s ihTyped
    | .over     =>
        rw [applyDoubleOver_cons_no_match .over rest'
              (fun rt hOp hRest => h_no_match rt hOp hRest)]
        exact runOps_cons_over_cong_typed _ _ s ihTyped
    | .rot      =>
        show runOps (.rot :: applyDoubleOver rest') s = runOps (.rot :: rest') s
        exact runOps_cons_rot_cong_typed _ _ s ihTyped
    | .tuck     =>
        show runOps (.tuck :: applyDoubleOver rest') s = runOps (.tuck :: rest') s
        exact runOps_cons_tuck_cong_typed _ _ s ihTyped
    | .roll d   =>
        show runOps (.roll d :: applyDoubleOver rest') s = runOps (.roll d :: rest') s
        exact runOps_cons_roll_cong_typed d _ _ s ihTyped
    | .pick d   =>
        show runOps (.pick d :: applyDoubleOver rest') s = runOps (.pick d :: rest') s
        exact runOps_cons_pick_cong_typed d _ _ s ihTyped
    | .pickStruct d =>
        show runOps (.pickStruct d :: applyDoubleOver rest') s = runOps (.pickStruct d :: rest') s
        exact runOps_cons_pickStruct_cong_typed d _ _ s ihTyped
    | .opcode code =>
        show runOps (.opcode code :: applyDoubleOver rest') s = runOps (.opcode code :: rest') s
        exact runOps_cons_opcode_cong_typed code _ _ s ihTyped
    | .placeholder i n =>
        show runOps (.placeholder i n :: applyDoubleOver rest') s
             = runOps (.placeholder i n :: rest') s
        exact runOps_cons_placeholder_cong_typed i n _ _ s ihTyped
    | .pushCodesepIndex =>
        show runOps (.pushCodesepIndex :: applyDoubleOver rest') s
             = runOps (.pushCodesepIndex :: rest') s
        exact runOps_cons_pushCodesepIndex_cong_typed _ _ s ihTyped
    | .rawBytes b =>
        show runOps (.rawBytes b :: applyDoubleOver rest') s
             = runOps (.rawBytes b :: rest') s
        exact runOps_cons_rawBytes_cong_typed b _ _ s ihTyped

/-! ### `doubleDrop_pass_sound` — Phase 3u

Non-identity rewrite `[drop, drop] → [OP_2DROP]` under `.twoElems` precondition. -/


theorem applyDoubleDrop_empty : applyDoubleDrop [] = [] := rfl

theorem applyDoubleDrop_match (rest : List StackOp) :
    applyDoubleDrop (.drop :: .drop :: rest)
    = .opcode "OP_2DROP" :: applyDoubleDrop rest := rfl

theorem runOpcode_2DROP_def (s : StackState) :
    runOpcode "OP_2DROP" s
    = (match applyDrop s with
       | .error e => .error e
       | .ok s1 => applyDrop s1) := rfl

/-- `[drop, drop]` extends to `[OP_2DROP]` under `.twoElems` precondition. -/
theorem doubleDrop_extends (s : StackState) (a b : ANF.Eval.Value)
    (rest_top : List ANF.Eval.Value) (rest : List StackOp)
    (hs : s.stack = a :: b :: rest_top) :
    runOps (.drop :: .drop :: rest) s
    = runOps (.opcode "OP_2DROP" :: rest) s := by
  -- Both sides reduce to `runOps rest ({ s with stack := rest_top })`.
  have hs1 : ({ s with stack := b :: rest_top } : StackState).stack = b :: rest_top := rfl
  -- LHS reduction: drop removes top twice.
  have hLHS : runOps (.drop :: .drop :: rest) s
            = runOps rest ({ s with stack := rest_top } : StackState) := by
    rw [runOps_cons_drop_eq, stepNonIf_drop,
        applyDrop_cons s a (b :: rest_top) hs]
    show runOps (.drop :: rest) ({ s with stack := b :: rest_top } : StackState)
         = runOps rest ({ s with stack := rest_top } : StackState)
    rw [runOps_cons_drop_eq, stepNonIf_drop,
        applyDrop_cons _ b rest_top hs1]
  -- RHS reduction: OP_2DROP = drop ∘ drop.
  have hRHS : runOps (.opcode "OP_2DROP" :: rest) s
            = runOps rest ({ s with stack := rest_top } : StackState) := by
    rw [runOps_cons_opcode_eq, stepNonIf_opcode, runOpcode_2DROP_def]
    rw [applyDrop_cons s a (b :: rest_top) hs]
    -- After rewrite, goal is `match match .ok s1 with | .ok => applyDrop s1 with ... = ...`
    -- The inner match reduces to `applyDrop s1`. We rewrite that.
    show (match applyDrop ({ s with stack := b :: rest_top } : StackState) with
          | Except.error e => Except.error e
          | Except.ok s'   => runOps rest s')
       = runOps rest ({ s with stack := rest_top } : StackState)
    rw [applyDrop_cons _ b rest_top hs1]
  rw [hLHS, hRHS]

private theorem applyDoubleDrop_cons_no_match
    (op : StackOp) (rest : List StackOp)
    (h : ∀ rt, op = .drop → rest = .drop :: rt → False) :
    applyDoubleDrop (op :: rest) = op :: applyDoubleDrop rest :=
  applyDoubleDrop.eq_3 op rest h

theorem doubleDrop_pass_sound :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        runOps (applyDoubleDrop ops) s = runOps ops s := by
  intro ops
  induction ops using applyDoubleDrop.induct with
  | case1 => intros _ _ _; rfl
  | case2 rest' ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.drop :: .drop :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    -- The first drop's precond is `.nonEmpty` (from opPrecondition .drop), not `.twoElems`.
    -- So we extract the second drop's precond from hCont after first stepNonIf.
    have ⟨hPrecond1, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    obtain ⟨a, rest_after_one, hStack1⟩ := precondMet_nonEmpty_extract s hPrecond1
    -- After first drop: stack = rest_after_one.
    let s1 : StackState := { s with stack := rest_after_one }
    have hStepDrop1 : stepNonIf .drop s = .ok s1 := by
      rw [stepNonIf_drop]; exact applyDrop_cons s a rest_after_one hStack1
    have hWell1 : wellTypedRun (.drop :: rest') s1 := hCont s1 hStepDrop1
    have ⟨hPrecond2, hCont1⟩ := wellTypedRun_cons _ _ _ |>.mp hWell1
    -- s1's stack is rest_after_one; the second drop needs nonEmpty on this.
    have hs1stack : s1.stack = rest_after_one := rfl
    obtain ⟨b, rest_top, hStack2⟩ := precondMet_nonEmpty_extract s1 hPrecond2
    have hRestEq : rest_after_one = b :: rest_top := by
      rw [← hs1stack]; exact hStack2
    have hStackOrig : s.stack = a :: b :: rest_top := by
      rw [hStack1, hRestEq]
    -- After second drop: stack = rest_top.
    let s2 : StackState := { s with stack := rest_top }
    have hStepDrop2 : stepNonIf .drop s1 = .ok s2 := by
      rw [stepNonIf_drop]
      rw [applyDrop_cons s1 b rest_top hStack2]
    have hWellRest : wellTypedRun rest' s2 := hCont1 s2 hStepDrop2
    show runOps (.opcode "OP_2DROP" :: applyDoubleDrop rest') s
         = runOps (.drop :: .drop :: rest') s
    rw [doubleDrop_extends s a b rest_top rest' hStackOrig]
    apply runOps_cons_opcode_cong_typed
    intro s' hStep2DROP
    have hStepDef : stepNonIf (.opcode "OP_2DROP") s = .ok s2 := by
      rw [stepNonIf_opcode, runOpcode_2DROP_def]
      rw [applyDrop_cons s a (b :: rest_top) hStackOrig]
      -- Goal: match Except.ok ({ s with stack := b :: rest_top }) with | .ok s1 => applyDrop s1 = .ok s2.
      have hs1' : ({ s with stack := b :: rest_top } : StackState).stack = b :: rest_top := rfl
      show applyDrop ({ s with stack := b :: rest_top } : StackState) = Except.ok s2
      rw [applyDrop_cons _ b rest_top hs1']
    have hSEq : s' = s2 := by
      rw [hStepDef] at hStep2DROP
      exact ((Except.ok.injEq _ _).mp hStep2DROP).symm
    rw [hSEq]
    exact ih hRestNoIf s2 hWellRest
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have ihTyped : ∀ s', stepNonIf op s = .ok s' →
        runOps (applyDoubleDrop rest') s' = runOps rest' s' := by
      intro s' hStep
      exact ih hRestNoIf s' (hCont s' hStep)
    match op with
    | .ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
    | .push v   =>
        show runOps (.push v :: applyDoubleDrop rest') s = runOps (.push v :: rest') s
        exact runOps_cons_push_cong_typed v _ _ s ihTyped
    | .dup      =>
        show runOps (.dup :: applyDoubleDrop rest') s = runOps (.dup :: rest') s
        exact runOps_cons_dup_cong_typed _ _ s ihTyped
    | .swap     =>
        show runOps (.swap :: applyDoubleDrop rest') s = runOps (.swap :: rest') s
        exact runOps_cons_swap_cong_typed _ _ s ihTyped
    | .drop     =>
        rw [applyDoubleDrop_cons_no_match .drop rest'
              (fun rt hOp hRest => h_no_match rt hOp hRest)]
        exact runOps_cons_drop_cong_typed _ _ s ihTyped
    | .nip      =>
        show runOps (.nip :: applyDoubleDrop rest') s = runOps (.nip :: rest') s
        exact runOps_cons_nip_cong_typed _ _ s ihTyped
    | .over     =>
        show runOps (.over :: applyDoubleDrop rest') s = runOps (.over :: rest') s
        exact runOps_cons_over_cong_typed _ _ s ihTyped
    | .rot      =>
        show runOps (.rot :: applyDoubleDrop rest') s = runOps (.rot :: rest') s
        exact runOps_cons_rot_cong_typed _ _ s ihTyped
    | .tuck     =>
        show runOps (.tuck :: applyDoubleDrop rest') s = runOps (.tuck :: rest') s
        exact runOps_cons_tuck_cong_typed _ _ s ihTyped
    | .roll d   =>
        show runOps (.roll d :: applyDoubleDrop rest') s = runOps (.roll d :: rest') s
        exact runOps_cons_roll_cong_typed d _ _ s ihTyped
    | .pick d   =>
        show runOps (.pick d :: applyDoubleDrop rest') s = runOps (.pick d :: rest') s
        exact runOps_cons_pick_cong_typed d _ _ s ihTyped
    | .pickStruct d =>
        show runOps (.pickStruct d :: applyDoubleDrop rest') s = runOps (.pickStruct d :: rest') s
        exact runOps_cons_pickStruct_cong_typed d _ _ s ihTyped
    | .opcode code =>
        show runOps (.opcode code :: applyDoubleDrop rest') s = runOps (.opcode code :: rest') s
        exact runOps_cons_opcode_cong_typed code _ _ s ihTyped
    | .placeholder i n =>
        show runOps (.placeholder i n :: applyDoubleDrop rest') s
             = runOps (.placeholder i n :: rest') s
        exact runOps_cons_placeholder_cong_typed i n _ _ s ihTyped
    | .pushCodesepIndex =>
        show runOps (.pushCodesepIndex :: applyDoubleDrop rest') s
             = runOps (.pushCodesepIndex :: rest') s
        exact runOps_cons_pushCodesepIndex_cong_typed _ _ s ihTyped
    | .rawBytes b =>
        show runOps (.rawBytes b :: applyDoubleDrop rest') s
             = runOps (.rawBytes b :: rest') s
        exact runOps_cons_rawBytes_cong_typed b _ _ s ihTyped

/-! ### `zeroNumEqual_pass_sound` — Phase 3u

Non-identity rewrite `[push 0, OP_NUMEQUAL] → [OP_NOT]` under `.bigint` precondition.
Both sides leave `.vBool (decide (i = 0))` on top. -/


theorem applyZeroNumEqual_empty : applyZeroNumEqual [] = [] := rfl

theorem applyZeroNumEqual_match_verify (rest : List StackOp) :
    applyZeroNumEqual
      (.push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: .opcode "OP_VERIFY" :: rest)
    = .push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: .opcode "OP_VERIFY" ::
        applyZeroNumEqual rest := rfl

theorem applyZeroNumEqual_match (rest : List StackOp)
    (h : ∀ t, rest = .opcode "OP_VERIFY" :: t → False) :
    applyZeroNumEqual (.push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: rest)
    = .opcode "OP_NOT" :: applyZeroNumEqual rest :=
  applyZeroNumEqual.eq_3 rest h

/-- `[push 0, OP_NUMEQUAL]` extends to `[OP_NOT]` under `.vBigint i :: rest_top` precondition. -/
theorem zeroNumEqual_extends (s : StackState) (i : Int) (rest_top : List ANF.Eval.Value)
    (rest : List StackOp) (hs : s.stack = .vBigint i :: rest_top) :
    runOps (.push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: rest) s
    = runOps (.opcode "OP_NOT" :: rest) s := by
  -- Both sides reduce to `runOps rest ({s with stack := .vBool (decide (i = 0)) :: rest_top})`.
  have hBool : (decide (i = 0) : Bool) = !decide (i ≠ 0) := by
    by_cases h : i = 0
    · simp [h]
    · simp [h]
  -- LHS: push 0 → NUMEQUAL.
  have hLHS : runOps (.push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: rest) s
            = runOps rest
                ((({ s with stack := rest_top } : StackState).push
                    (.vBool (decide (i = 0))))) := by
    rw [runOps_cons_PUSHbigint]
    have hs' : (s.push (.vBigint 0)).stack = .vBigint 0 :: .vBigint i :: rest_top := by
      unfold StackState.push; simp [hs]
    rw [runOps_cons_opcode_eq, stepNonIf_opcode,
        runOpcode_numEqual_int (s.push (.vBigint 0)) i 0 rest_top hs']
    -- The post-NUMEQUAL state's stack is rest_top, and the underlying base record
    -- equals s (before push) — show by case-split on s.
    cases s
    simp_all [StackState.push]
  -- RHS: OP_NOT on `.vBigint i`.
  have hRHS : runOps (.opcode "OP_NOT" :: rest) s
            = runOps rest
                ((({ s with stack := rest_top } : StackState).push
                    (.vBool (!decide (i ≠ 0))))) := by
    rw [runOps_cons_opcode_eq, stepNonIf_opcode, runOpcode_NOT_def]
    unfold StackState.pop?
    rw [hs]
    simp [asBool?, StackState.push]
  rw [hLHS, hRHS, hBool]

private theorem applyZeroNumEqual_cons_no_match
    (op : StackOp) (rest : List StackOp)
    (h : ∀ rt, op = .push (.bigint 0) → rest = .opcode "OP_NUMEQUAL" :: rt → False) :
    applyZeroNumEqual (op :: rest) = op :: applyZeroNumEqual rest :=
  applyZeroNumEqual.eq_4 op rest
    (fun rt hOp hRest => h (.opcode "OP_VERIFY" :: rt) hOp hRest) h

theorem zeroNumEqual_pass_sound :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        runOps (applyZeroNumEqual ops) s = runOps ops s := by
  intro ops
  induction ops using applyZeroNumEqual.induct with
  | case1 => intros _ _ _; rfl
  | case2 rest' ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.push (.bigint 0) :: .opcode "OP_NUMEQUAL" ::
        .opcode "OP_VERIFY" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    have ⟨_, hCont0⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    exact runOps_cons_push_cong_typed (.bigint 0) _ _ s fun s1 hStep1 => by
      have hWT1 := hCont0 s1 hStep1
      have ⟨_, hCont1⟩ := wellTypedRun_cons _ _ _ |>.mp hWT1
      exact runOps_cons_opcode_cong_typed "OP_NUMEQUAL" _ _ s1 fun s2 hStep2 => by
        have hWT2 := hCont1 s2 hStep2
        have ⟨_, hCont2⟩ := wellTypedRun_cons _ _ _ |>.mp hWT2
        exact runOps_cons_opcode_cong_typed "OP_VERIFY" _ _ s2 fun s3 hStep3 =>
          ih hRestNoIf s3 (hCont2 s3 hStep3)
  | case3 rest' hNotVerify ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    rw [applyZeroNumEqual_match rest' hNotVerify]
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have hStepPush : stepNonIf (.push (.bigint 0)) s = .ok (s.push (.vBigint 0)) :=
      stepNonIf_push_bigint s 0
    have hWellNumEq : wellTypedRun (.opcode "OP_NUMEQUAL" :: rest') (s.push (.vBigint 0)) :=
      hCont _ hStepPush
    have ⟨hPrecondNumEq, hContNumEq⟩ := wellTypedRun_cons _ _ _ |>.mp hWellNumEq
    obtain ⟨a, b, rest_stack, hStackPush⟩ :=
      precondMet_twoInts_extract _ hPrecondNumEq
    have hPushStack : (s.push (.vBigint 0)).stack = .vBigint 0 :: s.stack := by
      unfold StackState.push; simp
    have hStackEq : .vBigint 0 :: s.stack = .vBigint b :: .vBigint a :: rest_stack := by
      rw [← hPushStack]; exact hStackPush
    have hb : b = 0 := by
      have hHead := List.head_eq_of_cons_eq hStackEq
      injection hHead with h
      exact h.symm
    have hSStack : s.stack = .vBigint a :: rest_stack :=
      List.tail_eq_of_cons_eq hStackEq
    rw [zeroNumEqual_extends s a rest_stack rest' hSStack]
    apply runOps_cons_opcode_cong_typed
    intro s' hStepNOT
    have hStackFor : (s.push (.vBigint 0)).stack = .vBigint 0 :: .vBigint a :: rest_stack := by
      rw [hPushStack, hSStack]
    have hStepNumEq : stepNonIf (.opcode "OP_NUMEQUAL") (s.push (.vBigint 0))
                    = .ok ((({ s with stack := rest_stack } : StackState).push
                              (.vBool (decide (a = 0))))) := by
      rw [stepNonIf_opcode, runOpcode_numEqual_int (s.push (.vBigint 0)) a 0 rest_stack hStackFor]
      cases s
      simp_all [StackState.push]
    have hWellRest1 : wellTypedRun rest'
                        (({ s with stack := rest_stack } : StackState).push
                              (.vBool (decide (a = 0)))) := hContNumEq _ hStepNumEq
    have hStepNOTDef : stepNonIf (.opcode "OP_NOT") s
                     = .ok ((({ s with stack := rest_stack } : StackState).push
                              (.vBool (!decide (a ≠ 0))))) := by
      rw [stepNonIf_opcode, runOpcode_NOT_def]
      unfold StackState.pop?
      rw [hSStack]
      simp [asBool?, StackState.push]
    have hSEq : s' = (({ s with stack := rest_stack } : StackState).push
                       (.vBool (!decide (a ≠ 0)))) := by
      rw [hStepNOTDef] at hStepNOT
      exact ((Except.ok.injEq _ _).mp hStepNOT).symm
    have hBoolEq : decide (a = 0) = !decide (a ≠ 0) := by
      by_cases h : a = 0
      · simp [h]
      · simp [h]
    rw [hSEq, ← hBoolEq]
    exact ih hRestNoIf _ hWellRest1
  | case4 op rest' h_weak h_strong ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have ihTyped : ∀ s', stepNonIf op s = .ok s' →
        runOps (applyZeroNumEqual rest') s' = runOps rest' s' := by
      intro s' hStep
      exact ih hRestNoIf s' (hCont s' hStep)
    match op with
    | .ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
    | .push v   =>
        rw [applyZeroNumEqual_cons_no_match (.push v) rest' h_strong]
        exact runOps_cons_push_cong_typed v _ _ s ihTyped
    | .dup      =>
        show runOps (.dup :: applyZeroNumEqual rest') s = runOps (.dup :: rest') s
        exact runOps_cons_dup_cong_typed _ _ s ihTyped
    | .swap     =>
        show runOps (.swap :: applyZeroNumEqual rest') s = runOps (.swap :: rest') s
        exact runOps_cons_swap_cong_typed _ _ s ihTyped
    | .drop     =>
        show runOps (.drop :: applyZeroNumEqual rest') s = runOps (.drop :: rest') s
        exact runOps_cons_drop_cong_typed _ _ s ihTyped
    | .nip      =>
        show runOps (.nip :: applyZeroNumEqual rest') s = runOps (.nip :: rest') s
        exact runOps_cons_nip_cong_typed _ _ s ihTyped
    | .over     =>
        show runOps (.over :: applyZeroNumEqual rest') s = runOps (.over :: rest') s
        exact runOps_cons_over_cong_typed _ _ s ihTyped
    | .rot      =>
        show runOps (.rot :: applyZeroNumEqual rest') s = runOps (.rot :: rest') s
        exact runOps_cons_rot_cong_typed _ _ s ihTyped
    | .tuck     =>
        show runOps (.tuck :: applyZeroNumEqual rest') s = runOps (.tuck :: rest') s
        exact runOps_cons_tuck_cong_typed _ _ s ihTyped
    | .roll d   =>
        show runOps (.roll d :: applyZeroNumEqual rest') s = runOps (.roll d :: rest') s
        exact runOps_cons_roll_cong_typed d _ _ s ihTyped
    | .pick d   =>
        show runOps (.pick d :: applyZeroNumEqual rest') s = runOps (.pick d :: rest') s
        exact runOps_cons_pick_cong_typed d _ _ s ihTyped
    | .pickStruct d =>
        show runOps (.pickStruct d :: applyZeroNumEqual rest') s = runOps (.pickStruct d :: rest') s
        exact runOps_cons_pickStruct_cong_typed d _ _ s ihTyped
    | .opcode code =>
        show runOps (.opcode code :: applyZeroNumEqual rest') s = runOps (.opcode code :: rest') s
        exact runOps_cons_opcode_cong_typed code _ _ s ihTyped
    | .placeholder i n =>
        show runOps (.placeholder i n :: applyZeroNumEqual rest') s
             = runOps (.placeholder i n :: rest') s
        exact runOps_cons_placeholder_cong_typed i n _ _ s ihTyped
    | .pushCodesepIndex =>
        show runOps (.pushCodesepIndex :: applyZeroNumEqual rest') s
             = runOps (.pushCodesepIndex :: rest') s
        exact runOps_cons_pushCodesepIndex_cong_typed _ _ s ihTyped
    | .rawBytes b =>
        show runOps (.rawBytes b :: applyZeroNumEqual rest') s
             = runOps (.rawBytes b :: rest') s
        exact runOps_cons_rawBytes_cong_typed b _ _ s ihTyped

/-! ### `pushPushAdd_pass_sound` — Phase 3u stretch

3-op constant fold `[push a, push b, OP_ADD] → [push (a+b)]`.
Both reduce to `s.push (.vBigint (a+b))` on top, with no precondition
beyond what's structurally encoded (OP_ADD on two ints, automatic from
push pattern). -/


theorem applyPushPushAdd_empty : applyPushPushAdd [] = [] := rfl

theorem applyPushPushAdd_match (a b : Int) (rest : List StackOp) :
    applyPushPushAdd (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_ADD" :: rest)
    = .push (.bigint (a + b)) :: applyPushPushAdd rest := rfl

theorem pushPushAdd_extends (s : StackState) (a b : Int) (rest : List StackOp) :
    runOps (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_ADD" :: rest) s
    = runOps (.push (.bigint (a + b)) :: rest) s := by
  rw [runOps_cons_PUSHbigint, runOps_cons_PUSHbigint]
  -- After two pushes, stack = .vBigint b :: .vBigint a :: s.stack.
  have hs' : ((s.push (.vBigint a)).push (.vBigint b)).stack
           = .vBigint b :: .vBigint a :: s.stack := by
    unfold StackState.push; simp
  rw [runOps_cons_opcode_eq, stepNonIf_opcode,
      runOpcode_add_int_concrete _ a b s.stack hs']
  rw [runOps_cons_PUSHbigint]
  -- Both sides should equal `runOps rest (s.push (.vBigint (a + b)))`.
  cases s
  simp [StackState.push]

private theorem applyPushPushAdd_cons_no_match
    (op : StackOp) (rest : List StackOp)
    (h : ∀ a b rt, op = .push (.bigint a) → rest = .push (.bigint b) :: .opcode "OP_ADD" :: rt → False) :
    applyPushPushAdd (op :: rest) = op :: applyPushPushAdd rest :=
  applyPushPushAdd.eq_3 op rest h

/-- Simpler-soundness theorem with structural recursion: not using `.induct` since
the case-3 dispatch on push-shapes is non-trivial. We instead recurse on the
op list directly using a strong-induction setup keyed by length. -/
theorem pushPushAdd_pass_sound :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        runOps (applyPushPushAdd ops) s = runOps ops s := by
  intro ops
  induction ops using applyPushPushAdd.induct with
  | case1 => intros _ _ _; rfl
  | case2 a b rest' ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_ADD" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    -- Continuation chain: push a, push b, OP_ADD all chained.
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have hStepPushA : stepNonIf (.push (.bigint a)) s = .ok (s.push (.vBigint a)) :=
      stepNonIf_push_bigint s a
    have hWell1 : wellTypedRun (.push (.bigint b) :: .opcode "OP_ADD" :: rest')
                    (s.push (.vBigint a)) := hCont _ hStepPushA
    have ⟨_, hCont1⟩ := wellTypedRun_cons _ _ _ |>.mp hWell1
    have hStepPushB : stepNonIf (.push (.bigint b)) (s.push (.vBigint a))
                    = .ok ((s.push (.vBigint a)).push (.vBigint b)) :=
      stepNonIf_push_bigint _ b
    have hWell2 : wellTypedRun (.opcode "OP_ADD" :: rest')
                    ((s.push (.vBigint a)).push (.vBigint b)) := hCont1 _ hStepPushB
    have ⟨_, hCont2⟩ := wellTypedRun_cons _ _ _ |>.mp hWell2
    have hPostStack : ((s.push (.vBigint a)).push (.vBigint b)).stack
                    = .vBigint b :: .vBigint a :: s.stack := by
      unfold StackState.push; simp
    have hStepAdd : stepNonIf (.opcode "OP_ADD") ((s.push (.vBigint a)).push (.vBigint b))
                  = .ok (s.push (.vBigint (a + b))) := by
      rw [stepNonIf_opcode]
      rw [runOpcode_add_int_concrete _ a b s.stack hPostStack]
      cases s
      simp [StackState.push]
    have hWellRest : wellTypedRun rest' (s.push (.vBigint (a + b))) := hCont2 _ hStepAdd
    show runOps (.push (.bigint (a + b)) :: applyPushPushAdd rest') s
         = runOps (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_ADD" :: rest') s
    rw [pushPushAdd_extends s a b rest']
    apply runOps_cons_push_cong_typed
    intro s' hStepPushAB
    -- s' = s.push (.vBigint (a+b)).
    have hSEq : s' = s.push (.vBigint (a + b)) := by
      have : stepNonIf (.push (.bigint (a + b))) s = .ok (s.push (.vBigint (a + b))) :=
        stepNonIf_push_bigint s (a + b)
      rw [this] at hStepPushAB
      exact ((Except.ok.injEq _ _).mp hStepPushAB).symm
    rw [hSEq]
    exact ih hRestNoIf _ hWellRest
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have ihTyped : ∀ s', stepNonIf op s = .ok s' →
        runOps (applyPushPushAdd rest') s' = runOps rest' s' := by
      intro s' hStep
      exact ih hRestNoIf s' (hCont s' hStep)
    match op with
    | .ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
    | .push v   =>
        rw [applyPushPushAdd_cons_no_match (.push v) rest'
              (fun a b rt hOp hRest => h_no_match a b rt hOp hRest)]
        exact runOps_cons_push_cong_typed v _ _ s ihTyped
    | .dup      =>
        show runOps (.dup :: applyPushPushAdd rest') s = runOps (.dup :: rest') s
        exact runOps_cons_dup_cong_typed _ _ s ihTyped
    | .swap     =>
        show runOps (.swap :: applyPushPushAdd rest') s = runOps (.swap :: rest') s
        exact runOps_cons_swap_cong_typed _ _ s ihTyped
    | .drop     =>
        show runOps (.drop :: applyPushPushAdd rest') s = runOps (.drop :: rest') s
        exact runOps_cons_drop_cong_typed _ _ s ihTyped
    | .nip      =>
        show runOps (.nip :: applyPushPushAdd rest') s = runOps (.nip :: rest') s
        exact runOps_cons_nip_cong_typed _ _ s ihTyped
    | .over     =>
        show runOps (.over :: applyPushPushAdd rest') s = runOps (.over :: rest') s
        exact runOps_cons_over_cong_typed _ _ s ihTyped
    | .rot      =>
        show runOps (.rot :: applyPushPushAdd rest') s = runOps (.rot :: rest') s
        exact runOps_cons_rot_cong_typed _ _ s ihTyped
    | .tuck     =>
        show runOps (.tuck :: applyPushPushAdd rest') s = runOps (.tuck :: rest') s
        exact runOps_cons_tuck_cong_typed _ _ s ihTyped
    | .roll d   =>
        show runOps (.roll d :: applyPushPushAdd rest') s = runOps (.roll d :: rest') s
        exact runOps_cons_roll_cong_typed d _ _ s ihTyped
    | .pick d   =>
        show runOps (.pick d :: applyPushPushAdd rest') s = runOps (.pick d :: rest') s
        exact runOps_cons_pick_cong_typed d _ _ s ihTyped
    | .pickStruct d =>
        show runOps (.pickStruct d :: applyPushPushAdd rest') s = runOps (.pickStruct d :: rest') s
        exact runOps_cons_pickStruct_cong_typed d _ _ s ihTyped
    | .opcode code =>
        show runOps (.opcode code :: applyPushPushAdd rest') s = runOps (.opcode code :: rest') s
        exact runOps_cons_opcode_cong_typed code _ _ s ihTyped
    | .placeholder i n =>
        show runOps (.placeholder i n :: applyPushPushAdd rest') s
             = runOps (.placeholder i n :: rest') s
        exact runOps_cons_placeholder_cong_typed i n _ _ s ihTyped
    | .pushCodesepIndex =>
        show runOps (.pushCodesepIndex :: applyPushPushAdd rest') s
             = runOps (.pushCodesepIndex :: rest') s
        exact runOps_cons_pushCodesepIndex_cong_typed _ _ s ihTyped
    | .rawBytes b =>
        show runOps (.rawBytes b :: applyPushPushAdd rest') s
             = runOps (.rawBytes b :: rest') s
        exact runOps_cons_rawBytes_cong_typed b _ _ s ihTyped

/-! ### `pushPushSub_pass_sound` — Phase 3u stretch

3-op constant fold `[push a, push b, OP_SUB] → [push (a-b)]`. -/


theorem applyPushPushSub_empty : applyPushPushSub [] = [] := rfl

theorem applyPushPushSub_match (a b : Int) (rest : List StackOp) :
    applyPushPushSub (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_SUB" :: rest)
    = .push (.bigint (a - b)) :: applyPushPushSub rest := rfl

theorem pushPushSub_extends (s : StackState) (a b : Int) (rest : List StackOp) :
    runOps (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_SUB" :: rest) s
    = runOps (.push (.bigint (a - b)) :: rest) s := by
  rw [runOps_cons_PUSHbigint, runOps_cons_PUSHbigint]
  have hs' : ((s.push (.vBigint a)).push (.vBigint b)).stack
           = .vBigint b :: .vBigint a :: s.stack := by
    unfold StackState.push; simp
  rw [runOps_cons_opcode_eq, stepNonIf_opcode,
      runOpcode_sub_int_concrete _ a b s.stack hs']
  rw [runOps_cons_PUSHbigint]
  cases s
  simp [StackState.push]

private theorem applyPushPushSub_cons_no_match
    (op : StackOp) (rest : List StackOp)
    (h : ∀ a b rt, op = .push (.bigint a) → rest = .push (.bigint b) :: .opcode "OP_SUB" :: rt → False) :
    applyPushPushSub (op :: rest) = op :: applyPushPushSub rest :=
  applyPushPushSub.eq_3 op rest h

theorem pushPushSub_pass_sound :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        runOps (applyPushPushSub ops) s = runOps ops s := by
  intro ops
  induction ops using applyPushPushSub.induct with
  | case1 => intros _ _ _; rfl
  | case2 a b rest' ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_SUB" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have hStepPushA : stepNonIf (.push (.bigint a)) s = .ok (s.push (.vBigint a)) :=
      stepNonIf_push_bigint s a
    have hWell1 : wellTypedRun (.push (.bigint b) :: .opcode "OP_SUB" :: rest')
                    (s.push (.vBigint a)) := hCont _ hStepPushA
    have ⟨_, hCont1⟩ := wellTypedRun_cons _ _ _ |>.mp hWell1
    have hStepPushB : stepNonIf (.push (.bigint b)) (s.push (.vBigint a))
                    = .ok ((s.push (.vBigint a)).push (.vBigint b)) :=
      stepNonIf_push_bigint _ b
    have hWell2 : wellTypedRun (.opcode "OP_SUB" :: rest')
                    ((s.push (.vBigint a)).push (.vBigint b)) := hCont1 _ hStepPushB
    have ⟨_, hCont2⟩ := wellTypedRun_cons _ _ _ |>.mp hWell2
    have hPostStack : ((s.push (.vBigint a)).push (.vBigint b)).stack
                    = .vBigint b :: .vBigint a :: s.stack := by
      unfold StackState.push; simp
    have hStepSub : stepNonIf (.opcode "OP_SUB") ((s.push (.vBigint a)).push (.vBigint b))
                  = .ok (s.push (.vBigint (a - b))) := by
      rw [stepNonIf_opcode]
      rw [runOpcode_sub_int_concrete _ a b s.stack hPostStack]
      cases s
      simp [StackState.push]
    have hWellRest : wellTypedRun rest' (s.push (.vBigint (a - b))) := hCont2 _ hStepSub
    show runOps (.push (.bigint (a - b)) :: applyPushPushSub rest') s
         = runOps (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_SUB" :: rest') s
    rw [pushPushSub_extends s a b rest']
    apply runOps_cons_push_cong_typed
    intro s' hStepPushAB
    have hSEq : s' = s.push (.vBigint (a - b)) := by
      have : stepNonIf (.push (.bigint (a - b))) s = .ok (s.push (.vBigint (a - b))) :=
        stepNonIf_push_bigint s (a - b)
      rw [this] at hStepPushAB
      exact ((Except.ok.injEq _ _).mp hStepPushAB).symm
    rw [hSEq]
    exact ih hRestNoIf _ hWellRest
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have ihTyped : ∀ s', stepNonIf op s = .ok s' →
        runOps (applyPushPushSub rest') s' = runOps rest' s' := by
      intro s' hStep
      exact ih hRestNoIf s' (hCont s' hStep)
    match op with
    | .ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
    | .push v   =>
        rw [applyPushPushSub_cons_no_match (.push v) rest'
              (fun a b rt hOp hRest => h_no_match a b rt hOp hRest)]
        exact runOps_cons_push_cong_typed v _ _ s ihTyped
    | .dup      =>
        show runOps (.dup :: applyPushPushSub rest') s = runOps (.dup :: rest') s
        exact runOps_cons_dup_cong_typed _ _ s ihTyped
    | .swap     =>
        show runOps (.swap :: applyPushPushSub rest') s = runOps (.swap :: rest') s
        exact runOps_cons_swap_cong_typed _ _ s ihTyped
    | .drop     =>
        show runOps (.drop :: applyPushPushSub rest') s = runOps (.drop :: rest') s
        exact runOps_cons_drop_cong_typed _ _ s ihTyped
    | .nip      =>
        show runOps (.nip :: applyPushPushSub rest') s = runOps (.nip :: rest') s
        exact runOps_cons_nip_cong_typed _ _ s ihTyped
    | .over     =>
        show runOps (.over :: applyPushPushSub rest') s = runOps (.over :: rest') s
        exact runOps_cons_over_cong_typed _ _ s ihTyped
    | .rot      =>
        show runOps (.rot :: applyPushPushSub rest') s = runOps (.rot :: rest') s
        exact runOps_cons_rot_cong_typed _ _ s ihTyped
    | .tuck     =>
        show runOps (.tuck :: applyPushPushSub rest') s = runOps (.tuck :: rest') s
        exact runOps_cons_tuck_cong_typed _ _ s ihTyped
    | .roll d   =>
        show runOps (.roll d :: applyPushPushSub rest') s = runOps (.roll d :: rest') s
        exact runOps_cons_roll_cong_typed d _ _ s ihTyped
    | .pick d   =>
        show runOps (.pick d :: applyPushPushSub rest') s = runOps (.pick d :: rest') s
        exact runOps_cons_pick_cong_typed d _ _ s ihTyped
    | .pickStruct d =>
        show runOps (.pickStruct d :: applyPushPushSub rest') s = runOps (.pickStruct d :: rest') s
        exact runOps_cons_pickStruct_cong_typed d _ _ s ihTyped
    | .opcode code =>
        show runOps (.opcode code :: applyPushPushSub rest') s = runOps (.opcode code :: rest') s
        exact runOps_cons_opcode_cong_typed code _ _ s ihTyped
    | .placeholder i n =>
        show runOps (.placeholder i n :: applyPushPushSub rest') s
             = runOps (.placeholder i n :: rest') s
        exact runOps_cons_placeholder_cong_typed i n _ _ s ihTyped
    | .pushCodesepIndex =>
        show runOps (.pushCodesepIndex :: applyPushPushSub rest') s
             = runOps (.pushCodesepIndex :: rest') s
        exact runOps_cons_pushCodesepIndex_cong_typed _ _ s ihTyped
    | .rawBytes b =>
        show runOps (.rawBytes b :: applyPushPushSub rest') s
             = runOps (.rawBytes b :: rest') s
        exact runOps_cons_rawBytes_cong_typed b _ _ s ihTyped

/-! ### `pushPushMul_pass_sound` — Phase 3u stretch

3-op constant fold `[push a, push b, OP_MUL] → [push (a*b)]`. -/


theorem applyPushPushMul_empty : applyPushPushMul [] = [] := rfl

theorem applyPushPushMul_match (a b : Int) (rest : List StackOp) :
    applyPushPushMul (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_MUL" :: rest)
    = .push (.bigint (a * b)) :: applyPushPushMul rest := rfl

theorem runOpcode_MUL_def (s : StackState) :
    runOpcode "OP_MUL" s = liftIntBinNum s (fun a b => .vBigint (a * b)) := rfl

theorem runOpcode_mul_int_concrete
    (s : StackState) (a b : Int) (rest : List ANF.Eval.Value)
    (hs : s.stack = .vBigint b :: .vBigint a :: rest) :
    runOpcode "OP_MUL" s
    = .ok (({ s with stack := rest } : StackState).push (.vBigint (a * b))) := by
  rw [runOpcode_MUL_def]
  unfold liftIntBinNum
  rw [popN_two_cons s (.vBigint b) (.vBigint a) rest hs]
  simp [asNum?, asInt?]

theorem pushPushMul_extends (s : StackState) (a b : Int) (rest : List StackOp) :
    runOps (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_MUL" :: rest) s
    = runOps (.push (.bigint (a * b)) :: rest) s := by
  rw [runOps_cons_PUSHbigint, runOps_cons_PUSHbigint]
  have hs' : ((s.push (.vBigint a)).push (.vBigint b)).stack
           = .vBigint b :: .vBigint a :: s.stack := by
    unfold StackState.push; simp
  rw [runOps_cons_opcode_eq, stepNonIf_opcode,
      runOpcode_mul_int_concrete _ a b s.stack hs']
  rw [runOps_cons_PUSHbigint]
  cases s
  simp [StackState.push]

private theorem applyPushPushMul_cons_no_match
    (op : StackOp) (rest : List StackOp)
    (h : ∀ a b rt, op = .push (.bigint a) → rest = .push (.bigint b) :: .opcode "OP_MUL" :: rt → False) :
    applyPushPushMul (op :: rest) = op :: applyPushPushMul rest :=
  applyPushPushMul.eq_3 op rest h

theorem pushPushMul_pass_sound :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        runOps (applyPushPushMul ops) s = runOps ops s := by
  intro ops
  induction ops using applyPushPushMul.induct with
  | case1 => intros _ _ _; rfl
  | case2 a b rest' ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_MUL" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have hStepPushA : stepNonIf (.push (.bigint a)) s = .ok (s.push (.vBigint a)) :=
      stepNonIf_push_bigint s a
    have hWell1 : wellTypedRun (.push (.bigint b) :: .opcode "OP_MUL" :: rest')
                    (s.push (.vBigint a)) := hCont _ hStepPushA
    have ⟨_, hCont1⟩ := wellTypedRun_cons _ _ _ |>.mp hWell1
    have hStepPushB : stepNonIf (.push (.bigint b)) (s.push (.vBigint a))
                    = .ok ((s.push (.vBigint a)).push (.vBigint b)) :=
      stepNonIf_push_bigint _ b
    have hWell2 : wellTypedRun (.opcode "OP_MUL" :: rest')
                    ((s.push (.vBigint a)).push (.vBigint b)) := hCont1 _ hStepPushB
    have ⟨_, hCont2⟩ := wellTypedRun_cons _ _ _ |>.mp hWell2
    have hPostStack : ((s.push (.vBigint a)).push (.vBigint b)).stack
                    = .vBigint b :: .vBigint a :: s.stack := by
      unfold StackState.push; simp
    have hStepMul : stepNonIf (.opcode "OP_MUL") ((s.push (.vBigint a)).push (.vBigint b))
                  = .ok (s.push (.vBigint (a * b))) := by
      rw [stepNonIf_opcode]
      rw [runOpcode_mul_int_concrete _ a b s.stack hPostStack]
      cases s
      simp [StackState.push]
    have hWellRest : wellTypedRun rest' (s.push (.vBigint (a * b))) := hCont2 _ hStepMul
    show runOps (.push (.bigint (a * b)) :: applyPushPushMul rest') s
         = runOps (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_MUL" :: rest') s
    rw [pushPushMul_extends s a b rest']
    apply runOps_cons_push_cong_typed
    intro s' hStepPushAB
    have hSEq : s' = s.push (.vBigint (a * b)) := by
      have : stepNonIf (.push (.bigint (a * b))) s = .ok (s.push (.vBigint (a * b))) :=
        stepNonIf_push_bigint s (a * b)
      rw [this] at hStepPushAB
      exact ((Except.ok.injEq _ _).mp hStepPushAB).symm
    rw [hSEq]
    exact ih hRestNoIf _ hWellRest
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have ihTyped : ∀ s', stepNonIf op s = .ok s' →
        runOps (applyPushPushMul rest') s' = runOps rest' s' := by
      intro s' hStep
      exact ih hRestNoIf s' (hCont s' hStep)
    match op with
    | .ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
    | .push v   =>
        rw [applyPushPushMul_cons_no_match (.push v) rest'
              (fun a b rt hOp hRest => h_no_match a b rt hOp hRest)]
        exact runOps_cons_push_cong_typed v _ _ s ihTyped
    | .dup      =>
        show runOps (.dup :: applyPushPushMul rest') s = runOps (.dup :: rest') s
        exact runOps_cons_dup_cong_typed _ _ s ihTyped
    | .swap     =>
        show runOps (.swap :: applyPushPushMul rest') s = runOps (.swap :: rest') s
        exact runOps_cons_swap_cong_typed _ _ s ihTyped
    | .drop     =>
        show runOps (.drop :: applyPushPushMul rest') s = runOps (.drop :: rest') s
        exact runOps_cons_drop_cong_typed _ _ s ihTyped
    | .nip      =>
        show runOps (.nip :: applyPushPushMul rest') s = runOps (.nip :: rest') s
        exact runOps_cons_nip_cong_typed _ _ s ihTyped
    | .over     =>
        show runOps (.over :: applyPushPushMul rest') s = runOps (.over :: rest') s
        exact runOps_cons_over_cong_typed _ _ s ihTyped
    | .rot      =>
        show runOps (.rot :: applyPushPushMul rest') s = runOps (.rot :: rest') s
        exact runOps_cons_rot_cong_typed _ _ s ihTyped
    | .tuck     =>
        show runOps (.tuck :: applyPushPushMul rest') s = runOps (.tuck :: rest') s
        exact runOps_cons_tuck_cong_typed _ _ s ihTyped
    | .roll d   =>
        show runOps (.roll d :: applyPushPushMul rest') s = runOps (.roll d :: rest') s
        exact runOps_cons_roll_cong_typed d _ _ s ihTyped
    | .pick d   =>
        show runOps (.pick d :: applyPushPushMul rest') s = runOps (.pick d :: rest') s
        exact runOps_cons_pick_cong_typed d _ _ s ihTyped
    | .pickStruct d =>
        show runOps (.pickStruct d :: applyPushPushMul rest') s = runOps (.pickStruct d :: rest') s
        exact runOps_cons_pickStruct_cong_typed d _ _ s ihTyped
    | .opcode code =>
        show runOps (.opcode code :: applyPushPushMul rest') s = runOps (.opcode code :: rest') s
        exact runOps_cons_opcode_cong_typed code _ _ s ihTyped
    | .placeholder i n =>
        show runOps (.placeholder i n :: applyPushPushMul rest') s
             = runOps (.placeholder i n :: rest') s
        exact runOps_cons_placeholder_cong_typed i n _ _ s ihTyped
    | .pushCodesepIndex =>
        show runOps (.pushCodesepIndex :: applyPushPushMul rest') s
             = runOps (.pushCodesepIndex :: rest') s
        exact runOps_cons_pushCodesepIndex_cong_typed _ _ s ihTyped
    | .rawBytes b =>
        show runOps (.rawBytes b :: applyPushPushMul rest') s
             = runOps (.rawBytes b :: rest') s
        exact runOps_cons_rawBytes_cong_typed b _ _ s ihTyped

/-! ## Phase 7.9.b — 4-op chain folding (TS reference `peephole.ts:402-432`)

These rules collapse two adjacent `[push, OP_ADD]` (resp. `OP_SUB`) pairs
into a single fused push + opcode:

* `[push a, OP_ADD, push b, OP_ADD] → [push (a + b), OP_ADD]`
* `[push a, OP_SUB, push b, OP_SUB] → [push (a + b), OP_SUB]`

They mirror `chainAdd` / `chainSub` in the TS reference (the `windowSize:
4` rules at the bottom of `optimizer/peephole.ts`). The 3-op
`pushPushAdd` / `pushPushSub` rules above only fire when the two
constants are syntactically adjacent on the input stack; the chain rules
fire when the constants are separated by an `OP_ADD` / `OP_SUB` arity-2
opcode whose left input is whatever is below the first pushed constant.

The chain pattern shows up heavily in EC scalar-mul codegen (`k + n + n
+ n` style rebasing in `cEmitMul` for secp256k1, P-256, and P-384) — see
`compilers/.../ec-codegen.ts` and `p256-p384-codegen.ts`. Without these
rules the Lean port emits one push per addend instead of one push of the
sum, producing 654-byte divergences vs the TS reference on the
`p256-primitives`, `p256-wallet`, and (likely) `p384-*` fixtures.

These rules are byte-equivalence-only mirrors of the TS reference and
are NOT included in the proven `peepholePassFullPlus_sound` 12-rule
chain (nor in `passAllInner15`). They live in `peepholePassAllFlat` so
the byte-exact pipelineGolden check picks them up. Adding them is
purely subtractive on the trust surface — no new axioms, no new opaque
defs.
-/

/-- 4-op chain fold: `[push a, OP_ADD, push b, OP_ADD] → [push (a + b),
OP_ADD]`. -/

theorem applyPushAddPushAdd_empty : applyPushAddPushAdd [] = [] := rfl

/-- 4-op chain fold: `[push a, OP_SUB, push b, OP_SUB] → [push (a + b),
OP_SUB]`. The constants accumulate as a SUM (not a difference) because
both subtractions remove their respective constants from the same below-
value: `(x - a) - b = x - (a + b)`. -/

theorem applyPushAddPushSub_empty : applyPushAddPushSub [] = [] := rfl

/-! ## Phase 3z-B — 6 deferred peephole rules from `peephole.ts`

The previously-deferred 6 rules from Phase 3v (per HANDOFF.md §"Phase 3u
— Phase 3v deferred peephole rules") are landed here:

1. `checkMultiSigVerifyFuse` — `[OP_CHECKMULTISIG, OP_VERIFY] →
   [OP_CHECKMULTISIGVERIFY]`. Path A: `Stack/Eval.lean` was extended with
   abstract single-pop semantics for both opcodes (mirroring the existing
   `OP_CHECKSIG` / `OP_CHECKSIGVERIFY` pair) so the fusion's `runOps LHS
   = runOps RHS` shape becomes provable. The semantics use
   `checkMultiSigStub : ByteArray → Bool` as a local adapter into the
   explicit auth backend.

2-6. roll/pick depth simplifications — the bundled `.roll d` / `.pick d`
   ops fold directly to their byte-equivalent specialised opcodes
   (`.roll 0 → []`, `.roll 1 → .swap`, `.roll 2 → .rot`,
   `.pick 0 → .dup`, `.pick 1 → .over`) via `rollPickRewriteOne`. Under
   the corrected no-pop `applyRoll`/`applyPick` evaluator semantics each
   rewrite is exactly `runOps`-preserving given `s.stack.length ≥ d + 1`
   at the firing position (`rollPickRewriteOne_runOps_eq`).

The `checkMultiSigVerifyFuse` rule follows the standard `wellTypedRun`
recipe (`.bytes` precondition on the multi-sig opcode entry).
-/

/-! ### `checkMultiSigVerifyFuse_pass_sound` — Phase 3z-B (Path A)

`[OP_CHECKMULTISIG, OP_VERIFY] → [OP_CHECKMULTISIGVERIFY]` under
`.bytes`-on-top precondition. The opcode semantics (in `Stack/Eval.lean`)
mirror `OP_CHECKSIG`'s single-pop abstraction with `checkMultiSigStub`
in place of parsed multisig stack operands. -/


theorem applyCheckMultiSigVerifyFuse_empty :
    applyCheckMultiSigVerifyFuse [] = [] := rfl

theorem applyCheckMultiSigVerifyFuse_match (rest : List StackOp) :
    applyCheckMultiSigVerifyFuse
        (.opcode "OP_CHECKMULTISIG" :: .opcode "OP_VERIFY" :: rest)
    = .opcode "OP_CHECKMULTISIGVERIFY" :: applyCheckMultiSigVerifyFuse rest := rfl

theorem runOpcode_CHECKMULTISIG_bytes
    (s : StackState) (b : ByteArray) (rest_top : List ANF.Eval.Value)
    (hs : s.stack = .vBytes b :: rest_top ∨ s.stack = .vOpaque b :: rest_top) :
    runOpcode "OP_CHECKMULTISIG" s
    = .ok (({ s with stack := rest_top } : StackState).push
        (.vBool (checkMultiSigStub b))) := by
  unfold runOpcode runCheckMultiSig runCheckMultiSigFallback
  unfold StackState.pop?
  rcases hs with hB | hO
  · rw [hB]
    simp [asNonNegativeNat?, asInt?, asBytes?]
  · rw [hO]
    simp [asNonNegativeNat?, asInt?, asBytes?]

theorem runOpcode_CHECKMULTISIGVERIFY_bytes
    (s : StackState) (b : ByteArray) (rest_top : List ANF.Eval.Value)
    (hs : s.stack = .vBytes b :: rest_top ∨ s.stack = .vOpaque b :: rest_top) :
    runOpcode "OP_CHECKMULTISIGVERIFY" s
    = if checkMultiSigStub b then
        .ok ({ s with stack := rest_top } : StackState)
      else
        .error .assertFailed := by
  unfold runOpcode runCheckMultiSig runCheckMultiSigFallback
  unfold StackState.pop?
  rcases hs with hB | hO
  · rw [hB]
    simp [asNonNegativeNat?, asInt?, asBytes?]
  · rw [hO]
    simp [asNonNegativeNat?, asInt?, asBytes?]

/-- Both .vBytes and .vOpaque single-byte top forms reduce uniformly. -/
private theorem checkMultiSigVerifyFuse_extends_anyBytes
    (s : StackState) (b : ByteArray) (rest_top : List ANF.Eval.Value)
    (rest : List StackOp)
    (hs : s.stack = .vBytes b :: rest_top ∨ s.stack = .vOpaque b :: rest_top) :
    runOps (.opcode "OP_CHECKMULTISIG" :: .opcode "OP_VERIFY" :: rest) s
    = runOps (.opcode "OP_CHECKMULTISIGVERIFY" :: rest) s := by
  rcases hs with hB | hO
  · rw [runOps_cons_opcode_eq, stepNonIf_opcode]
    rw [show runOpcode "OP_CHECKMULTISIG" s
          = .ok (({ s with stack := rest_top } : StackState).push
                  (.vBool (checkMultiSigStub b))) from by
            exact runOpcode_CHECKMULTISIG_bytes s b rest_top (Or.inl hB)]
    show runOps (.opcode "OP_VERIFY" :: rest)
          ((({ s with stack := rest_top } : StackState).push
            (.vBool (checkMultiSigStub b)))) = _
    rw [runOps_cons_opcode_eq, stepNonIf_opcode, runOpcode_verify_vBool]
    rw [runOps_cons_opcode_eq, stepNonIf_opcode]
    rw [show runOpcode "OP_CHECKMULTISIGVERIFY" s
          = (if checkMultiSigStub b then
              .ok ({ s with stack := rest_top } : StackState)
             else .error .assertFailed) from by
            exact runOpcode_CHECKMULTISIGVERIFY_bytes s b rest_top (Or.inl hB)]
  · rw [runOps_cons_opcode_eq, stepNonIf_opcode]
    rw [show runOpcode "OP_CHECKMULTISIG" s
          = .ok (({ s with stack := rest_top } : StackState).push
                  (.vBool (checkMultiSigStub b))) from by
            exact runOpcode_CHECKMULTISIG_bytes s b rest_top (Or.inr hO)]
    show runOps (.opcode "OP_VERIFY" :: rest)
          ((({ s with stack := rest_top } : StackState).push
            (.vBool (checkMultiSigStub b)))) = _
    rw [runOps_cons_opcode_eq, stepNonIf_opcode, runOpcode_verify_vBool]
    rw [runOps_cons_opcode_eq, stepNonIf_opcode]
    rw [show runOpcode "OP_CHECKMULTISIGVERIFY" s
          = (if checkMultiSigStub b then
              .ok ({ s with stack := rest_top } : StackState)
             else .error .assertFailed) from by
            exact runOpcode_CHECKMULTISIGVERIFY_bytes s b rest_top (Or.inr hO)]

/-- Reduce stepNonIf OP_CHECKMULTISIG on bytes-mixed top to a uniform shape. -/
private theorem stepNonIf_OPCHECKMULTISIG_anyBytes
    (s : StackState) (b : ByteArray) (rest_top : List ANF.Eval.Value)
    (hs : s.stack = .vBytes b :: rest_top ∨ s.stack = .vOpaque b :: rest_top) :
    stepNonIf (.opcode "OP_CHECKMULTISIG") s
    = .ok ((({ s with stack := rest_top } : StackState).push
              (.vBool (checkMultiSigStub b)))) := by
  rw [stepNonIf_opcode]
  exact runOpcode_CHECKMULTISIG_bytes s b rest_top hs

private theorem applyCheckMultiSigVerifyFuse_cons_no_match
    (op : StackOp) (rest : List StackOp)
    (h : ∀ rt, op = .opcode "OP_CHECKMULTISIG" →
              rest = .opcode "OP_VERIFY" :: rt → False) :
    applyCheckMultiSigVerifyFuse (op :: rest)
    = op :: applyCheckMultiSigVerifyFuse rest :=
  applyCheckMultiSigVerifyFuse.eq_3 op rest h

theorem checkMultiSigVerifyFuse_pass_sound :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        runOps (applyCheckMultiSigVerifyFuse ops) s = runOps ops s := by
  intro ops
  induction ops using applyCheckMultiSigVerifyFuse.induct with
  | case1 => intros _ _ _; rfl
  | case2 rest' ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.opcode "OP_CHECKMULTISIG" :: .opcode "OP_VERIFY" :: rest')
        at hNoIf
      change noIfOp rest'
      exact hNoIf
    have ⟨hPrecond, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    obtain ⟨b, rest_top, hStack⟩ := precondMet_bytes_extract s hPrecond
    show runOps (.opcode "OP_CHECKMULTISIGVERIFY" :: applyCheckMultiSigVerifyFuse rest') s
         = runOps (.opcode "OP_CHECKMULTISIG" :: .opcode "OP_VERIFY" :: rest') s
    rw [checkMultiSigVerifyFuse_extends_anyBytes s b rest_top rest' hStack]
    apply runOps_cons_opcode_cong_typed
    intro s' hStepCMV
    have hStepDef : stepNonIf (.opcode "OP_CHECKMULTISIGVERIFY") s
                  = (if checkMultiSigStub b then
                      .ok ({ s with stack := rest_top } : StackState)
                     else .error .assertFailed) := by
      rw [stepNonIf_opcode]
      exact runOpcode_CHECKMULTISIGVERIFY_bytes s b rest_top hStack
    rw [hStepDef] at hStepCMV
    by_cases hSig : checkMultiSigStub b = true
    · rw [hSig] at hStepCMV
      simp at hStepCMV
      have hSEq : s' = ({ s with stack := rest_top } : StackState) := hStepCMV.symm
      apply ih hRestNoIf s'
      have hStep1 : stepNonIf (.opcode "OP_CHECKMULTISIG") s
                  = .ok (({ s with stack := rest_top } : StackState).push
                          (.vBool (checkMultiSigStub b))) :=
        stepNonIf_OPCHECKMULTISIG_anyBytes s b rest_top hStack
      have hWell1 := hCont _ hStep1
      have ⟨_, hCont1⟩ := wellTypedRun_cons _ _ _ |>.mp hWell1
      have hStep2 : stepNonIf (.opcode "OP_VERIFY")
                      (({ s with stack := rest_top } : StackState).push
                        (.vBool (checkMultiSigStub b)))
                  = .ok ({ s with stack := rest_top } : StackState) := by
        rw [stepNonIf_opcode, runOpcode_verify_vBool, hSig]
        rfl
      have hWellRest : wellTypedRun rest' ({ s with stack := rest_top } : StackState) :=
        hCont1 _ hStep2
      rw [hSEq]
      exact hWellRest
    · rw [show checkMultiSigStub b = false from by
            rcases h : checkMultiSigStub b with _ | _
            · rfl
            · exact absurd h hSig] at hStepCMV
      simp at hStepCMV
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have ihTyped : ∀ s', stepNonIf op s = .ok s' →
        runOps (applyCheckMultiSigVerifyFuse rest') s' = runOps rest' s' := by
      intro s' hStep
      exact ih hRestNoIf s' (hCont s' hStep)
    match op with
    | .ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
    | .push v   =>
        show runOps (.push v :: applyCheckMultiSigVerifyFuse rest') s
             = runOps (.push v :: rest') s
        exact runOps_cons_push_cong_typed v _ _ s ihTyped
    | .dup      =>
        show runOps (.dup :: applyCheckMultiSigVerifyFuse rest') s
             = runOps (.dup :: rest') s
        exact runOps_cons_dup_cong_typed _ _ s ihTyped
    | .swap     =>
        show runOps (.swap :: applyCheckMultiSigVerifyFuse rest') s
             = runOps (.swap :: rest') s
        exact runOps_cons_swap_cong_typed _ _ s ihTyped
    | .drop     =>
        show runOps (.drop :: applyCheckMultiSigVerifyFuse rest') s
             = runOps (.drop :: rest') s
        exact runOps_cons_drop_cong_typed _ _ s ihTyped
    | .nip      =>
        show runOps (.nip :: applyCheckMultiSigVerifyFuse rest') s
             = runOps (.nip :: rest') s
        exact runOps_cons_nip_cong_typed _ _ s ihTyped
    | .over     =>
        show runOps (.over :: applyCheckMultiSigVerifyFuse rest') s
             = runOps (.over :: rest') s
        exact runOps_cons_over_cong_typed _ _ s ihTyped
    | .rot      =>
        show runOps (.rot :: applyCheckMultiSigVerifyFuse rest') s
             = runOps (.rot :: rest') s
        exact runOps_cons_rot_cong_typed _ _ s ihTyped
    | .tuck     =>
        show runOps (.tuck :: applyCheckMultiSigVerifyFuse rest') s
             = runOps (.tuck :: rest') s
        exact runOps_cons_tuck_cong_typed _ _ s ihTyped
    | .roll d   =>
        show runOps (.roll d :: applyCheckMultiSigVerifyFuse rest') s
             = runOps (.roll d :: rest') s
        exact runOps_cons_roll_cong_typed d _ _ s ihTyped
    | .pick d   =>
        show runOps (.pick d :: applyCheckMultiSigVerifyFuse rest') s
             = runOps (.pick d :: rest') s
        exact runOps_cons_pick_cong_typed d _ _ s ihTyped
    | .pickStruct d =>
        show runOps (.pickStruct d :: applyCheckMultiSigVerifyFuse rest') s
             = runOps (.pickStruct d :: rest') s
        exact runOps_cons_pickStruct_cong_typed d _ _ s ihTyped
    | .opcode code =>
        rw [applyCheckMultiSigVerifyFuse_cons_no_match (.opcode code) rest'
              (fun rt hOp hRest => h_no_match rt hOp hRest)]
        exact runOps_cons_opcode_cong_typed code _ _ s ihTyped
    | .placeholder i n =>
        show runOps (.placeholder i n :: applyCheckMultiSigVerifyFuse rest') s
             = runOps (.placeholder i n :: rest') s
        exact runOps_cons_placeholder_cong_typed i n _ _ s ihTyped
    | .pushCodesepIndex =>
        show runOps (.pushCodesepIndex :: applyCheckMultiSigVerifyFuse rest') s
             = runOps (.pushCodesepIndex :: rest') s
        exact runOps_cons_pushCodesepIndex_cong_typed _ _ s ihTyped
    | .rawBytes b =>
        show runOps (.rawBytes b :: applyCheckMultiSigVerifyFuse rest') s
             = runOps (.rawBytes b :: rest') s
        exact runOps_cons_rawBytes_cong_typed b _ _ s ihTyped

/-! ### `checkMultiSigVerifyFuse` preserves `noIfOp` and `wellTypedRun` (N-457)

The two facts `passAllInner15` needs to carry the rule inside the
WT-preserving chain of `peepholePassAllFlat`. Same recipe as the
`checkSigVerifyFuse` pair; `OP_CHECKMULTISIGVERIFY` has the same `.bytes`
precondition as `OP_CHECKMULTISIG`. -/

theorem applyCheckMultiSigVerifyFuse_preserves_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops →
      noIfOp (applyCheckMultiSigVerifyFuse ops) := by
  intro ops
  induction ops using applyCheckMultiSigVerifyFuse.induct with
  | case1 => intro _; exact True.intro
  | case2 rest' ih =>
    intro h
    have hRest' : noIfOp rest' := by
      change noIfOp (.opcode "OP_CHECKMULTISIG" :: .opcode "OP_VERIFY" :: rest') at h
      change noIfOp rest'
      exact h
    have ihRes : noIfOp (applyCheckMultiSigVerifyFuse rest') := ih hRest'
    show noIfOp (.opcode "OP_CHECKMULTISIGVERIFY" :: applyCheckMultiSigVerifyFuse rest')
    simpa [noIfOp] using ihRes
  | case3 op rest' h_no_match ih =>
    intro h
    have hRest' : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd h (by simp [noIfOp])
      | _ => simpa [noIfOp] using h
    have ihRes : noIfOp (applyCheckMultiSigVerifyFuse rest') := ih hRest'
    have hRewrite :
        applyCheckMultiSigVerifyFuse (op :: rest')
        = op :: applyCheckMultiSigVerifyFuse rest' :=
      applyCheckMultiSigVerifyFuse.eq_3 op rest' h_no_match
    rw [hRewrite]
    cases op with
    | ifOp _ _ => exact absurd h (by simp [noIfOp])
    | _ => simpa [noIfOp] using ihRes

theorem applyCheckMultiSigVerifyFuse_preserves_wellTypedRun :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        wellTypedRun (applyCheckMultiSigVerifyFuse ops) s := by
  intro ops
  induction ops using applyCheckMultiSigVerifyFuse.induct with
  | case1 => intro _ s _; exact True.intro
  | case2 rest' ih =>
    intro hNoIf s hWT
    have hRest' : noIfOp rest' := by
      change noIfOp (.opcode "OP_CHECKMULTISIG" :: .opcode "OP_VERIFY" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    have ⟨hPrecond, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    obtain ⟨b, rest_top, hStack⟩ := precondMet_bytes_extract s hPrecond
    show wellTypedRun (.opcode "OP_CHECKMULTISIGVERIFY" :: applyCheckMultiSigVerifyFuse rest') s
    refine (wellTypedRun_cons _ _ _).mpr ⟨?_, ?_⟩
    · show precondMet .bytes s
      exact hPrecond
    · intro s' hStepCMV
      have hStepDef : stepNonIf (.opcode "OP_CHECKMULTISIGVERIFY") s
                    = (if checkMultiSigStub b then
                        .ok ({ s with stack := rest_top } : StackState)
                       else .error .assertFailed) := by
        rw [stepNonIf_opcode]
        exact runOpcode_CHECKMULTISIGVERIFY_bytes s b rest_top hStack
      rw [hStepDef] at hStepCMV
      by_cases hSig : checkMultiSigStub b = true
      · rw [hSig] at hStepCMV
        simp at hStepCMV
        have hSEq : s' = ({ s with stack := rest_top } : StackState) := hStepCMV.symm
        have hStep1 : stepNonIf (.opcode "OP_CHECKMULTISIG") s
                    = .ok (({ s with stack := rest_top } : StackState).push
                            (.vBool (checkMultiSigStub b))) :=
          stepNonIf_OPCHECKMULTISIG_anyBytes s b rest_top hStack
        have hWell1 := hCont _ hStep1
        have ⟨_, hCont1⟩ := wellTypedRun_cons _ _ _ |>.mp hWell1
        have hStep2 : stepNonIf (.opcode "OP_VERIFY")
                        (({ s with stack := rest_top } : StackState).push
                          (.vBool (checkMultiSigStub b)))
                    = .ok ({ s with stack := rest_top } : StackState) := by
          rw [stepNonIf_opcode, runOpcode_verify_vBool, hSig]; rfl
        have hWellRest : wellTypedRun rest' ({ s with stack := rest_top } : StackState) :=
          hCont1 _ hStep2
        rw [hSEq]
        exact ih hRest' _ hWellRest
      · rw [show checkMultiSigStub b = false from by
              rcases h : checkMultiSigStub b with _ | _
              · rfl
              · exact absurd h hSig] at hStepCMV
        simp at hStepCMV
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRest' : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have hRewrite :
        applyCheckMultiSigVerifyFuse (op :: rest')
        = op :: applyCheckMultiSigVerifyFuse rest' :=
      applyCheckMultiSigVerifyFuse.eq_3 op rest' h_no_match
    rw [hRewrite]
    exact wellTypedRun_cons_via_ih op rest' (applyCheckMultiSigVerifyFuse rest') s hWT
      (fun s' _ hWTRest => ih hRest' s' hWTRest)

/-! ### Roll/Pick combinator rules

The Lean stack lowerer emits a *bare* bundled `.roll d` / `.pick d` op,
never the TS-shaped `[push d, .roll d]` 2-op pair. The 5 roll/pick depth
simplifications are therefore expressed as single-op rewrites in
`rollPickRewriteOne` (further below), whose `runOps` soundness is
`rollPickRewriteOne_runOps_eq`. The earlier `zeroRoll0` / `oneRoll1` /
`twoRoll2` / `zeroPick0` / `onePick1` 2-op-pair rewrites — a workaround
for the previous bytecode-style `applyRoll`/`applyPick` that popped a
runtime depth literal — were removed when the evaluator was corrected to
treat the bundled `.roll d` / `.pick d` ops as no-pop structural
operations (see `Stack/Eval.lean`).
-/

/-! #### Definitional reduction lemmas for `.roll` / `.pick` -/

/-- `stepNonIf .roll d s = applyRoll s d` (definitional). -/
private theorem stepNonIf_roll_def (s : StackState) (d : Nat) :
    stepNonIf (.roll d) s = applyRoll s d := rfl

/-- `stepNonIf .pick d s = applyPick s d` (definitional). -/
private theorem stepNonIf_pick_def (s : StackState) (d : Nat) :
    stepNonIf (.pick d) s = applyPick s d := rfl

/-! ### Phase 3t pragmatic fallback note

Inductive proofs of `applyEqualVerifyFuse_preserves_wellTypedRun` and
`applyEqualVerifyFuse_preserves_eitherStrict` were attempted but proved
intractable due to OP_EQUAL's permissive type semantics: `asInt?`
accepts `.vBool`, `asBytes?` accepts `.vOpaque`, so 12+ Value-pair
combinations all succeed under `precondMet .twoElems`. Each one needs
its own success-branch handling.

Instead, `peepholePassFullPlus_sound` below uses the **prompt's
pragmatic fallback formulation**: chain `applyEqualVerifyFuse` outermost
and require the caller to supply `wellTypedRun (applyEqualVerifyFuse ops) s`
as a separate hypothesis (alongside `wellTypedRun ops s` and
`equalVerifyFuse_eitherStrict ops s`). For inputs that come from a
front-end whose stack typing is provided externally, this is a thin
extra obligation; the sound theorem is otherwise unchanged. -/

/-! ### Phase 4-C — `wellTypedRun` preservation for the 7 Phase-3u rules.

These are the 7 rules added in Phase 3u that didn't carry preservation
lemmas yet. The recipe mirrors the existing 12 (Phase 3r/3s):
* Identity rules (none here): post-rule state = `s`.
* Non-identity 2-op rules (`oneSub`, `doubleOver`, `doubleDrop`,
  `zeroNumEqual`): the post-output-op state on `s` equals the post-2-op
  state on `s`, derived from the rule's `_extends` lemma.
* 3-op constant folds (`pushPushAdd`/`Sub`/`Mul`): output is a single
  `.push`. Push has no precondition, and the post-push state is
  `s.push (.vBigint result)`, which equals the post-3-op state. -/

/-- `applyOneSub` preserves `wellTypedRun`. Non-identity rule
`[push 1, OP_SUB] → [OP_1SUB]`. Mirror of `applyOneAdd_preserves_wellTypedRun`. -/
theorem applyOneSub_preserves_wellTypedRun :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        wellTypedRun (applyOneSub ops) s := by
  intro ops
  induction ops using applyOneSub.induct with
  | case1 => intro _ s _; exact True.intro
  | case2 rest' ih =>
    intro hNoIf s hWT
    have hRest' : noIfOp rest' := by
      change noIfOp (.push (.bigint 1) :: .opcode "OP_SUB" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have hStepPush : stepNonIf (.push (.bigint 1)) s = .ok (s.push (.vBigint 1)) :=
      stepNonIf_push_bigint s 1
    have hWellSub : wellTypedRun (.opcode "OP_SUB" :: rest') (s.push (.vBigint 1)) :=
      hCont _ hStepPush
    have ⟨hPrecondSub, hContSub⟩ := wellTypedRun_cons _ _ _ |>.mp hWellSub
    obtain ⟨a, b, rest_stack, hStackPush⟩ :=
      precondMet_twoInts_extract _ hPrecondSub
    have hPushStack : (s.push (.vBigint 1)).stack = .vBigint 1 :: s.stack := by
      unfold StackState.push; simp
    have hStackEq : .vBigint 1 :: s.stack = .vBigint b :: .vBigint a :: rest_stack := by
      rw [← hPushStack]; exact hStackPush
    have hSStack : s.stack = .vBigint a :: rest_stack :=
      List.tail_eq_of_cons_eq hStackEq
    have hStackForSub : (s.push (.vBigint 1)).stack
                      = .vBigint 1 :: .vBigint a :: rest_stack := by
      rw [hPushStack, hSStack]
    -- Output: .opcode "OP_1SUB" :: applyOneSub rest'.
    show wellTypedRun (.opcode "OP_1SUB" :: applyOneSub rest') s
    refine (wellTypedRun_cons _ _ _).mpr ⟨?_, ?_⟩
    · show precondMet .bigint s
      simp [precondMet, hSStack]
    · intro s' hStep1SUB
      have hStepDef : stepNonIf (.opcode "OP_1SUB") s
                    = .ok (({ s with stack := rest_stack } : StackState).push (.vBigint (a - 1))) := by
        rw [stepNonIf_opcode, runOpcode_1SUB_def]
        unfold liftIntUnary StackState.pop?
        rw [hSStack]
        simp [asInt?, StackState.push]
      have hSEq : s' = ({ s with stack := rest_stack } : StackState).push (.vBigint (a - 1)) := by
        rw [hStepDef] at hStep1SUB
        exact ((Except.ok.injEq _ _).mp hStep1SUB).symm
      have hStepSub : stepNonIf (.opcode "OP_SUB") (s.push (.vBigint 1)) = .ok s' := by
        rw [stepNonIf_opcode]
        rw [runOpcode_sub_int_concrete (s.push (.vBigint 1)) a 1 rest_stack hStackForSub]
        rw [hSEq]
        cases s
        simp_all [StackState.push]
      have hWellRest : wellTypedRun rest' s' := hContSub s' hStepSub
      exact ih hRest' s' hWellRest
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRest' : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have hRewrite :
        applyOneSub (op :: rest')
        = op :: applyOneSub rest' :=
      applyOneSub.eq_3 op rest' h_no_match
    rw [hRewrite]
    exact wellTypedRun_cons_via_ih op rest' (applyOneSub rest') s hWT
      (fun s' _ hWTRest => ih hRest' s' hWTRest)

/-- `applyDoubleOver` preserves `wellTypedRun`. Non-identity rule
`[over, over] → [OP_2DUP]`. Both produce the same post state from
`a :: b :: rest_top`: `a :: b :: a :: b :: rest_top`. -/
theorem applyDoubleOver_preserves_wellTypedRun :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        wellTypedRun (applyDoubleOver ops) s := by
  intro ops
  induction ops using applyDoubleOver.induct with
  | case1 => intro _ s _; exact True.intro
  | case2 rest' ih =>
    intro hNoIf s hWT
    have hRest' : noIfOp rest' := by
      change noIfOp (.over :: .over :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    have ⟨hPrecond, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    obtain ⟨a, b, rest_top, hStack⟩ := precondMet_twoElems_extract s hPrecond
    let s1 : StackState := { s with stack := b :: a :: b :: rest_top }
    have hs1stack : s1.stack = b :: a :: b :: rest_top := rfl
    have hStepOver1 : stepNonIf .over s = .ok s1 := by
      rw [stepNonIf_over_def]; exact applyOver_cons2 s a b rest_top hStack
    have hWell1 : wellTypedRun (.over :: rest') s1 := hCont s1 hStepOver1
    have ⟨_, hCont1⟩ := wellTypedRun_cons _ _ _ |>.mp hWell1
    let s2 : StackState := { s with stack := a :: b :: a :: b :: rest_top }
    have hStepOver2 : stepNonIf .over s1 = .ok s2 := by
      rw [stepNonIf_over_def]
      rw [applyOver_cons2 s1 b a (b :: rest_top) hs1stack]
    have hWellRest : wellTypedRun rest' s2 := hCont1 s2 hStepOver2
    -- Output: .opcode "OP_2DUP" :: applyDoubleOver rest'.
    show wellTypedRun (.opcode "OP_2DUP" :: applyDoubleOver rest') s
    refine (wellTypedRun_cons _ _ _).mpr ⟨?_, ?_⟩
    · -- OP_2DUP's opPrecondition falls through to .none.
      show precondMet .none s
      exact True.intro
    · intro s' hStep2DUP
      have hStepDef : stepNonIf (.opcode "OP_2DUP") s = .ok s2 := by
        rw [stepNonIf_opcode, runOpcode_2DUP_def]
        rw [applyOver_cons2 s a b rest_top hStack]
        show applyOver ({ s with stack := b :: a :: b :: rest_top } : StackState) = Except.ok s2
        rw [applyOver_cons2 _ b a (b :: rest_top) hs1stack]
      have hSEq : s' = s2 := by
        rw [hStepDef] at hStep2DUP
        exact ((Except.ok.injEq _ _).mp hStep2DUP).symm
      rw [hSEq]
      exact ih hRest' s2 hWellRest
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRest' : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have hRewrite :
        applyDoubleOver (op :: rest')
        = op :: applyDoubleOver rest' :=
      applyDoubleOver.eq_3 op rest' h_no_match
    rw [hRewrite]
    exact wellTypedRun_cons_via_ih op rest' (applyDoubleOver rest') s hWT
      (fun s' _ hWTRest => ih hRest' s' hWTRest)

/-- `applyDoubleDrop` preserves `wellTypedRun`. Non-identity rule
`[drop, drop] → [OP_2DROP]`. Both produce the same post state. -/
theorem applyDoubleDrop_preserves_wellTypedRun :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        wellTypedRun (applyDoubleDrop ops) s := by
  intro ops
  induction ops using applyDoubleDrop.induct with
  | case1 => intro _ s _; exact True.intro
  | case2 rest' ih =>
    intro hNoIf s hWT
    have hRest' : noIfOp rest' := by
      change noIfOp (.drop :: .drop :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    have ⟨hPrecond1, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    obtain ⟨a, rest_after_one, hStack1⟩ := precondMet_nonEmpty_extract s hPrecond1
    let s1 : StackState := { s with stack := rest_after_one }
    have hStepDrop1 : stepNonIf .drop s = .ok s1 := by
      rw [stepNonIf_drop]; exact applyDrop_cons s a rest_after_one hStack1
    have hWell1 : wellTypedRun (.drop :: rest') s1 := hCont s1 hStepDrop1
    have ⟨hPrecond2, hCont1⟩ := wellTypedRun_cons _ _ _ |>.mp hWell1
    have hs1stack : s1.stack = rest_after_one := rfl
    obtain ⟨b, rest_top, hStack2⟩ := precondMet_nonEmpty_extract s1 hPrecond2
    have hRestEq : rest_after_one = b :: rest_top := by
      rw [← hs1stack]; exact hStack2
    have hStackOrig : s.stack = a :: b :: rest_top := by
      rw [hStack1, hRestEq]
    let s2 : StackState := { s with stack := rest_top }
    have hStepDrop2 : stepNonIf .drop s1 = .ok s2 := by
      rw [stepNonIf_drop]
      rw [applyDrop_cons s1 b rest_top hStack2]
    have hWellRest : wellTypedRun rest' s2 := hCont1 s2 hStepDrop2
    -- Output: .opcode "OP_2DROP" :: applyDoubleDrop rest'.
    show wellTypedRun (.opcode "OP_2DROP" :: applyDoubleDrop rest') s
    refine (wellTypedRun_cons _ _ _).mpr ⟨?_, ?_⟩
    · -- OP_2DROP's opPrecondition falls through to .none.
      show precondMet .none s
      exact True.intro
    · intro s' hStep2DROP
      have hStepDef : stepNonIf (.opcode "OP_2DROP") s = .ok s2 := by
        rw [stepNonIf_opcode, runOpcode_2DROP_def]
        rw [applyDrop_cons s a (b :: rest_top) hStackOrig]
        have hs1' : ({ s with stack := b :: rest_top } : StackState).stack = b :: rest_top := rfl
        show applyDrop ({ s with stack := b :: rest_top } : StackState) = Except.ok s2
        rw [applyDrop_cons _ b rest_top hs1']
      have hSEq : s' = s2 := by
        rw [hStepDef] at hStep2DROP
        exact ((Except.ok.injEq _ _).mp hStep2DROP).symm
      rw [hSEq]
      exact ih hRest' s2 hWellRest
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRest' : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have hRewrite :
        applyDoubleDrop (op :: rest')
        = op :: applyDoubleDrop rest' :=
      applyDoubleDrop.eq_3 op rest' h_no_match
    rw [hRewrite]
    exact wellTypedRun_cons_via_ih op rest' (applyDoubleDrop rest') s hWT
      (fun s' _ hWTRest => ih hRest' s' hWTRest)

/-! ### Note: `applyZeroNumEqual_preserves_wellTypedRun` is NOT provable.

The rule `[push 0, OP_NUMEQUAL] → [OP_NOT]` rewrites a 2-op chain into a
single OP_NOT. The post-rewrite output's precondition is `precondMet .bool`,
which strictly requires `.vBool _ :: _`, but the input firing position has
`.vBigint a :: _` on top (since OP_NUMEQUAL's twoInts precond was met).
`asBool?` accepts `.vBigint` (so the runOps semantics line up), but
`precondMet .bool` does not — so the wellTypedRun predicate is strictly
**stronger** for the output than the input.

This is the same situation as `equalVerifyFuse` (Phase 3t pragmatic fallback),
and the same pragmatic fix applies: when chaining `applyZeroNumEqual` into
`peepholePassAll_sound`, we apply it **outermost** and take the post-rewrite
`wellTypedRun` as an external precondition supplied by the caller.

`pushPushAdd`/`pushPushSub`/`pushPushMul` produce `.push` outputs (precond
`.none`) so their wellTypedRun preservation IS provable — see below. -/

/-! ### Phase 4-C — `noIfOp` preservation for the 7 Phase-3u rules.

Each rule's `_preserves_noIfOp` follows the same recipe as the Phase 3r/3s
preservation lemmas: induct on the rule's `apply.induct`, dispatch on the
fire/no-fire case, and observe that no `.ifOp` is ever introduced. -/

theorem applyOneSub_preserves_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops → noIfOp (applyOneSub ops) := by
  intro ops
  induction ops using applyOneSub.induct with
  | case1 => intro _; exact True.intro
  | case2 rest' ih =>
    intro h
    have hRest' : noIfOp rest' := by
      change noIfOp (.push (.bigint 1) :: .opcode "OP_SUB" :: rest') at h
      change noIfOp rest'
      exact h
    have ihRes : noIfOp (applyOneSub rest') := ih hRest'
    show noIfOp (.opcode "OP_1SUB" :: applyOneSub rest')
    simpa [noIfOp] using ihRes
  | case3 op rest' h_no_match ih =>
    intro h
    have hRest' : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd h (by simp [noIfOp])
      | _ => simpa [noIfOp] using h
    have ihRes : noIfOp (applyOneSub rest') := ih hRest'
    have hRewrite :
        applyOneSub (op :: rest')
        = op :: applyOneSub rest' :=
      applyOneSub.eq_3 op rest' h_no_match
    rw [hRewrite]
    cases op with
    | ifOp _ _ => exact absurd h (by simp [noIfOp])
    | _ => simpa [noIfOp] using ihRes

theorem applyDoubleOver_preserves_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops → noIfOp (applyDoubleOver ops) := by
  intro ops
  induction ops using applyDoubleOver.induct with
  | case1 => intro _; exact True.intro
  | case2 rest' ih =>
    intro h
    have hRest' : noIfOp rest' := by
      change noIfOp (.over :: .over :: rest') at h
      change noIfOp rest'
      exact h
    have ihRes : noIfOp (applyDoubleOver rest') := ih hRest'
    show noIfOp (.opcode "OP_2DUP" :: applyDoubleOver rest')
    simpa [noIfOp] using ihRes
  | case3 op rest' h_no_match ih =>
    intro h
    have hRest' : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd h (by simp [noIfOp])
      | _ => simpa [noIfOp] using h
    have ihRes : noIfOp (applyDoubleOver rest') := ih hRest'
    have hRewrite :
        applyDoubleOver (op :: rest')
        = op :: applyDoubleOver rest' :=
      applyDoubleOver.eq_3 op rest' h_no_match
    rw [hRewrite]
    cases op with
    | ifOp _ _ => exact absurd h (by simp [noIfOp])
    | _ => simpa [noIfOp] using ihRes

theorem applyDoubleDrop_preserves_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops → noIfOp (applyDoubleDrop ops) := by
  intro ops
  induction ops using applyDoubleDrop.induct with
  | case1 => intro _; exact True.intro
  | case2 rest' ih =>
    intro h
    have hRest' : noIfOp rest' := by
      change noIfOp (.drop :: .drop :: rest') at h
      change noIfOp rest'
      exact h
    have ihRes : noIfOp (applyDoubleDrop rest') := ih hRest'
    show noIfOp (.opcode "OP_2DROP" :: applyDoubleDrop rest')
    simpa [noIfOp] using ihRes
  | case3 op rest' h_no_match ih =>
    intro h
    have hRest' : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd h (by simp [noIfOp])
      | _ => simpa [noIfOp] using h
    have ihRes : noIfOp (applyDoubleDrop rest') := ih hRest'
    have hRewrite :
        applyDoubleDrop (op :: rest')
        = op :: applyDoubleDrop rest' :=
      applyDoubleDrop.eq_3 op rest' h_no_match
    rw [hRewrite]
    cases op with
    | ifOp _ _ => exact absurd h (by simp [noIfOp])
    | _ => simpa [noIfOp] using ihRes

theorem applyZeroNumEqual_preserves_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops → noIfOp (applyZeroNumEqual ops) := by
  intro ops
  induction ops using applyZeroNumEqual.induct with
  | case1 => intro _; exact True.intro
  | case2 rest' ih =>
    intro h
    have hRest' : noIfOp rest' := by
      change noIfOp (.push (.bigint 0) :: .opcode "OP_NUMEQUAL" ::
        .opcode "OP_VERIFY" :: rest') at h
      change noIfOp rest'
      exact h
    have ihRes : noIfOp (applyZeroNumEqual rest') := ih hRest'
    simpa [noIfOp] using ihRes
  | case3 rest' hNotVerify ih =>
    intro h
    have hRest' : noIfOp rest' := by
      change noIfOp (.push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: rest') at h
      change noIfOp rest'
      exact h
    have ihRes : noIfOp (applyZeroNumEqual rest') := ih hRest'
    rw [applyZeroNumEqual_match rest' hNotVerify]
    simpa [noIfOp] using ihRes
  | case4 op rest' h_weak h_strong ih =>
    intro h
    have hRest' : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd h (by simp [noIfOp])
      | _ => simpa [noIfOp] using h
    have ihRes : noIfOp (applyZeroNumEqual rest') := ih hRest'
    have hRewrite :
        applyZeroNumEqual (op :: rest')
        = op :: applyZeroNumEqual rest' :=
      applyZeroNumEqual.eq_4 op rest' h_weak h_strong
    rw [hRewrite]
    cases op with
    | ifOp _ _ => exact absurd h (by simp [noIfOp])
    | _ => simpa [noIfOp] using ihRes

theorem applyPushPushAdd_preserves_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops → noIfOp (applyPushPushAdd ops) := by
  intro ops
  induction ops using applyPushPushAdd.induct with
  | case1 => intro _; exact True.intro
  | case2 a b rest' ih =>
    intro h
    have hRest' : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_ADD" :: rest') at h
      change noIfOp rest'
      exact h
    have ihRes : noIfOp (applyPushPushAdd rest') := ih hRest'
    show noIfOp (.push (.bigint (a + b)) :: applyPushPushAdd rest')
    simpa [noIfOp] using ihRes
  | case3 op rest' h_no_match ih =>
    intro h
    have hRest' : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd h (by simp [noIfOp])
      | _ => simpa [noIfOp] using h
    have ihRes : noIfOp (applyPushPushAdd rest') := ih hRest'
    have hRewrite :
        applyPushPushAdd (op :: rest')
        = op :: applyPushPushAdd rest' :=
      applyPushPushAdd.eq_3 op rest' h_no_match
    rw [hRewrite]
    cases op with
    | ifOp _ _ => exact absurd h (by simp [noIfOp])
    | _ => simpa [noIfOp] using ihRes

theorem applyPushPushSub_preserves_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops → noIfOp (applyPushPushSub ops) := by
  intro ops
  induction ops using applyPushPushSub.induct with
  | case1 => intro _; exact True.intro
  | case2 a b rest' ih =>
    intro h
    have hRest' : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_SUB" :: rest') at h
      change noIfOp rest'
      exact h
    have ihRes : noIfOp (applyPushPushSub rest') := ih hRest'
    show noIfOp (.push (.bigint (a - b)) :: applyPushPushSub rest')
    simpa [noIfOp] using ihRes
  | case3 op rest' h_no_match ih =>
    intro h
    have hRest' : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd h (by simp [noIfOp])
      | _ => simpa [noIfOp] using h
    have ihRes : noIfOp (applyPushPushSub rest') := ih hRest'
    have hRewrite :
        applyPushPushSub (op :: rest')
        = op :: applyPushPushSub rest' :=
      applyPushPushSub.eq_3 op rest' h_no_match
    rw [hRewrite]
    cases op with
    | ifOp _ _ => exact absurd h (by simp [noIfOp])
    | _ => simpa [noIfOp] using ihRes

theorem applyPushPushMul_preserves_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops → noIfOp (applyPushPushMul ops) := by
  intro ops
  induction ops using applyPushPushMul.induct with
  | case1 => intro _; exact True.intro
  | case2 a b rest' ih =>
    intro h
    have hRest' : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_MUL" :: rest') at h
      change noIfOp rest'
      exact h
    have ihRes : noIfOp (applyPushPushMul rest') := ih hRest'
    show noIfOp (.push (.bigint (a * b)) :: applyPushPushMul rest')
    simpa [noIfOp] using ihRes
  | case3 op rest' h_no_match ih =>
    intro h
    have hRest' : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd h (by simp [noIfOp])
      | _ => simpa [noIfOp] using h
    have ihRes : noIfOp (applyPushPushMul rest') := ih hRest'
    have hRewrite :
        applyPushPushMul (op :: rest')
        = op :: applyPushPushMul rest' :=
      applyPushPushMul.eq_3 op rest' h_no_match
    rw [hRewrite]
    cases op with
    | ifOp _ _ => exact absurd h (by simp [noIfOp])
    | _ => simpa [noIfOp] using ihRes

/-! ### Phase 4-C — `wellTypedRun` preservation for the 3-op constant folds.

`pushPushAdd`/`pushPushSub`/`pushPushMul` rewrite `[push a, push b, OP_X]`
to `[push (a OP b)]`. The output is a single `.push`, whose precondition
falls through to `.none` (trivially met), and the post-push state is
`s.push (.vBigint result)`, which equals the post-3-op state on `s`. -/

theorem applyPushPushAdd_preserves_wellTypedRun :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        wellTypedRun (applyPushPushAdd ops) s := by
  intro ops
  induction ops using applyPushPushAdd.induct with
  | case1 => intro _ s _; exact True.intro
  | case2 a b rest' ih =>
    intro hNoIf s hWT
    have hRest' : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_ADD" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have hStepPushA : stepNonIf (.push (.bigint a)) s = .ok (s.push (.vBigint a)) :=
      stepNonIf_push_bigint s a
    have hWell1 : wellTypedRun (.push (.bigint b) :: .opcode "OP_ADD" :: rest')
                    (s.push (.vBigint a)) := hCont _ hStepPushA
    have ⟨_, hCont1⟩ := wellTypedRun_cons _ _ _ |>.mp hWell1
    have hStepPushB : stepNonIf (.push (.bigint b)) (s.push (.vBigint a))
                    = .ok ((s.push (.vBigint a)).push (.vBigint b)) :=
      stepNonIf_push_bigint _ b
    have hWell2 : wellTypedRun (.opcode "OP_ADD" :: rest')
                    ((s.push (.vBigint a)).push (.vBigint b)) := hCont1 _ hStepPushB
    have ⟨_, hCont2⟩ := wellTypedRun_cons _ _ _ |>.mp hWell2
    have hPostStack : ((s.push (.vBigint a)).push (.vBigint b)).stack
                    = .vBigint b :: .vBigint a :: s.stack := by
      unfold StackState.push; simp
    have hStepAdd : stepNonIf (.opcode "OP_ADD") ((s.push (.vBigint a)).push (.vBigint b))
                  = .ok (s.push (.vBigint (a + b))) := by
      rw [stepNonIf_opcode]
      rw [runOpcode_add_int_concrete _ a b s.stack hPostStack]
      cases s
      simp [StackState.push]
    have hWellRest : wellTypedRun rest' (s.push (.vBigint (a + b))) := hCont2 _ hStepAdd
    show wellTypedRun (.push (.bigint (a + b)) :: applyPushPushAdd rest') s
    refine (wellTypedRun_cons _ _ _).mpr ⟨?_, ?_⟩
    · show precondMet .none s
      exact True.intro
    · intro s' hStepPush
      have hStepDef : stepNonIf (.push (.bigint (a + b))) s = .ok (s.push (.vBigint (a + b))) :=
        stepNonIf_push_bigint s (a + b)
      have hSEq : s' = s.push (.vBigint (a + b)) := by
        rw [hStepDef] at hStepPush
        exact ((Except.ok.injEq _ _).mp hStepPush).symm
      rw [hSEq]
      exact ih hRest' _ hWellRest
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRest' : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have hRewrite :
        applyPushPushAdd (op :: rest')
        = op :: applyPushPushAdd rest' :=
      applyPushPushAdd.eq_3 op rest' h_no_match
    rw [hRewrite]
    exact wellTypedRun_cons_via_ih op rest' (applyPushPushAdd rest') s hWT
      (fun s' _ hWTRest => ih hRest' s' hWTRest)

theorem applyPushPushSub_preserves_wellTypedRun :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        wellTypedRun (applyPushPushSub ops) s := by
  intro ops
  induction ops using applyPushPushSub.induct with
  | case1 => intro _ s _; exact True.intro
  | case2 a b rest' ih =>
    intro hNoIf s hWT
    have hRest' : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_SUB" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have hStepPushA : stepNonIf (.push (.bigint a)) s = .ok (s.push (.vBigint a)) :=
      stepNonIf_push_bigint s a
    have hWell1 : wellTypedRun (.push (.bigint b) :: .opcode "OP_SUB" :: rest')
                    (s.push (.vBigint a)) := hCont _ hStepPushA
    have ⟨_, hCont1⟩ := wellTypedRun_cons _ _ _ |>.mp hWell1
    have hStepPushB : stepNonIf (.push (.bigint b)) (s.push (.vBigint a))
                    = .ok ((s.push (.vBigint a)).push (.vBigint b)) :=
      stepNonIf_push_bigint _ b
    have hWell2 : wellTypedRun (.opcode "OP_SUB" :: rest')
                    ((s.push (.vBigint a)).push (.vBigint b)) := hCont1 _ hStepPushB
    have ⟨_, hCont2⟩ := wellTypedRun_cons _ _ _ |>.mp hWell2
    have hPostStack : ((s.push (.vBigint a)).push (.vBigint b)).stack
                    = .vBigint b :: .vBigint a :: s.stack := by
      unfold StackState.push; simp
    have hStepSub : stepNonIf (.opcode "OP_SUB") ((s.push (.vBigint a)).push (.vBigint b))
                  = .ok (s.push (.vBigint (a - b))) := by
      rw [stepNonIf_opcode]
      rw [runOpcode_sub_int_concrete _ a b s.stack hPostStack]
      cases s
      simp [StackState.push]
    have hWellRest : wellTypedRun rest' (s.push (.vBigint (a - b))) := hCont2 _ hStepSub
    show wellTypedRun (.push (.bigint (a - b)) :: applyPushPushSub rest') s
    refine (wellTypedRun_cons _ _ _).mpr ⟨?_, ?_⟩
    · show precondMet .none s
      exact True.intro
    · intro s' hStepPush
      have hStepDef : stepNonIf (.push (.bigint (a - b))) s = .ok (s.push (.vBigint (a - b))) :=
        stepNonIf_push_bigint s (a - b)
      have hSEq : s' = s.push (.vBigint (a - b)) := by
        rw [hStepDef] at hStepPush
        exact ((Except.ok.injEq _ _).mp hStepPush).symm
      rw [hSEq]
      exact ih hRest' _ hWellRest
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRest' : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have hRewrite :
        applyPushPushSub (op :: rest')
        = op :: applyPushPushSub rest' :=
      applyPushPushSub.eq_3 op rest' h_no_match
    rw [hRewrite]
    exact wellTypedRun_cons_via_ih op rest' (applyPushPushSub rest') s hWT
      (fun s' _ hWTRest => ih hRest' s' hWTRest)

theorem applyPushPushMul_preserves_wellTypedRun :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        wellTypedRun (applyPushPushMul ops) s := by
  intro ops
  induction ops using applyPushPushMul.induct with
  | case1 => intro _ s _; exact True.intro
  | case2 a b rest' ih =>
    intro hNoIf s hWT
    have hRest' : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .push (.bigint b) :: .opcode "OP_MUL" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have hStepPushA : stepNonIf (.push (.bigint a)) s = .ok (s.push (.vBigint a)) :=
      stepNonIf_push_bigint s a
    have hWell1 : wellTypedRun (.push (.bigint b) :: .opcode "OP_MUL" :: rest')
                    (s.push (.vBigint a)) := hCont _ hStepPushA
    have ⟨_, hCont1⟩ := wellTypedRun_cons _ _ _ |>.mp hWell1
    have hStepPushB : stepNonIf (.push (.bigint b)) (s.push (.vBigint a))
                    = .ok ((s.push (.vBigint a)).push (.vBigint b)) :=
      stepNonIf_push_bigint _ b
    have hWell2 : wellTypedRun (.opcode "OP_MUL" :: rest')
                    ((s.push (.vBigint a)).push (.vBigint b)) := hCont1 _ hStepPushB
    have ⟨_, hCont2⟩ := wellTypedRun_cons _ _ _ |>.mp hWell2
    have hPostStack : ((s.push (.vBigint a)).push (.vBigint b)).stack
                    = .vBigint b :: .vBigint a :: s.stack := by
      unfold StackState.push; simp
    have hStepMul : stepNonIf (.opcode "OP_MUL") ((s.push (.vBigint a)).push (.vBigint b))
                  = .ok (s.push (.vBigint (a * b))) := by
      rw [stepNonIf_opcode]
      rw [runOpcode_mul_int_concrete _ a b s.stack hPostStack]
      cases s
      simp [StackState.push]
    have hWellRest : wellTypedRun rest' (s.push (.vBigint (a * b))) := hCont2 _ hStepMul
    show wellTypedRun (.push (.bigint (a * b)) :: applyPushPushMul rest') s
    refine (wellTypedRun_cons _ _ _).mpr ⟨?_, ?_⟩
    · show precondMet .none s
      exact True.intro
    · intro s' hStepPush
      have hStepDef : stepNonIf (.push (.bigint (a * b))) s = .ok (s.push (.vBigint (a * b))) :=
        stepNonIf_push_bigint s (a * b)
      have hSEq : s' = s.push (.vBigint (a * b)) := by
        rw [hStepDef] at hStepPush
        exact ((Except.ok.injEq _ _).mp hStepPush).symm
      rw [hSEq]
      exact ih hRest' _ hWellRest
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRest' : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have hRewrite :
        applyPushPushMul (op :: rest')
        = op :: applyPushPushMul rest' :=
      applyPushPushMul.eq_3 op rest' h_no_match
    rw [hRewrite]
    exact wellTypedRun_cons_via_ih op rest' (applyPushPushMul rest') s hWT
      (fun s' _ hWTRest => ih hRest' s' hWTRest)

/-! ## Phase 3t — `peepholePassFullPlus` composition (12 rules)

`applyEqualVerifyFuse` is applied **first** (innermost) so that its
`eitherStrict` precondition is consumed before the 11-rule chain runs.
The 11 outer rules never introduce OP_EQUAL, so they preserve the post-fuse
program's `wellTypedRun` and don't need eitherStrict on their own. -/


theorem peepholePassFullPlus_empty :
    peepholePassFullPlus [] = [] := by
  simp [peepholePassFullPlus, applyDropAfterPush_empty, applyDoubleNot_empty,
        applyDoubleNegate_empty, applyAddZero_empty, applySubZero_empty,
        applyOneAdd_empty, applyDoubleSha256_empty, applyDupDrop_empty,
        applyDoubleSwap_empty, applyNumEqualVerifyFuse_empty,
        applyCheckSigVerifyFuse_empty, applyEqualVerifyFuse_empty]

/-- Soundness of `peepholePassFullPlus`: chains all 12 proven `_pass_sound`
results, using the unified `equalVerifyFuse_pass_sound` for the innermost
OP_EQUAL fusion stage. Per the Phase 3t pragmatic fallback, the caller
supplies three preconditions: the standard `wellTypedRun ops s`, the
`equalVerifyFuse_eitherStrict ops s` (for the OP_EQUAL fusion stage), and
`wellTypedRun (applyEqualVerifyFuse ops) s` (since the inductive
preservation theorem proved intractable for OP_EQUAL's permissive type
semantics). The eitherStrict is consumed once at the innermost stage, and
the 11 outer rules operate on the post-fuse program with the supplied
`wellTypedRun` invariant. -/
theorem peepholePassFullPlus_sound :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        equalVerifyFuse_eitherStrict ops s →
        wellTypedRun (applyEqualVerifyFuse ops) s →
        runOps (peepholePassFullPlus ops) s = runOps ops s := by
  intro ops hNoIf s hWT hStrict hWT0
  -- Stage 0: equalVerifyFuse (innermost, consumes eitherStrict).
  have hSound0 : runOps (applyEqualVerifyFuse ops) s = runOps ops s :=
    equalVerifyFuse_pass_sound ops hNoIf s hWT hStrict
  have hNoIf0 := applyEqualVerifyFuse_preserves_noIfOp ops hNoIf
  -- Now apply the 11 outer rules to (applyEqualVerifyFuse ops).
  let ops0 := applyEqualVerifyFuse ops
  have hSound1 : runOps (applyDropAfterPush ops0) s = runOps ops0 s :=
    dropAfterPush_pass_sound ops0 hNoIf0 s
  have hNoIf1 := applyDropAfterPush_preserves_noIfOp ops0 hNoIf0
  have hWT1 := applyDropAfterPush_preserves_wellTypedRun ops0 hNoIf0 s hWT0
  have hSound2 := doubleNot_pass_sound _ hNoIf1 s hWT1
  have hNoIf2 := applyDoubleNot_preserves_noIfOp _ hNoIf1
  have hWT2 := applyDoubleNot_preserves_wellTypedRun _ hNoIf1 s hWT1
  have hSound3 := doubleNegate_pass_sound _ hNoIf2 s hWT2
  have hNoIf3 := applyDoubleNegate_preserves_noIfOp _ hNoIf2
  have hWT3 := applyDoubleNegate_preserves_wellTypedRun _ hNoIf2 s hWT2
  have hSound4 := addZero_pass_sound _ hNoIf3 s hWT3
  have hNoIf4 := applyAddZero_preserves_noIfOp _ hNoIf3
  have hWT4 := applyAddZero_preserves_wellTypedRun _ hNoIf3 s hWT3
  have hSound5 := subZero_pass_sound _ hNoIf4 s hWT4
  have hNoIf5 := applySubZero_preserves_noIfOp _ hNoIf4
  have hWT5 := applySubZero_preserves_wellTypedRun _ hNoIf4 s hWT4
  have hSound6 := oneAdd_pass_sound _ hNoIf5 s hWT5
  have hNoIf6 := applyOneAdd_preserves_noIfOp _ hNoIf5
  have hWT6 := applyOneAdd_preserves_wellTypedRun _ hNoIf5 s hWT5
  have hSound7 := doubleSha256_pass_sound _ hNoIf6 s hWT6
  have hNoIf7 := applyDoubleSha256_preserves_noIfOp _ hNoIf6
  have hWT7 := applyDoubleSha256_preserves_wellTypedRun _ hNoIf6 s hWT6
  have hSound8 := dupDrop_pass_sound _ hNoIf7 s hWT7
  have hNoIf8 := applyDupDrop_preserves_noIfOp _ hNoIf7
  have hWT8 := applyDupDrop_preserves_wellTypedRun _ hNoIf7 s hWT7
  have hSound9 := doubleSwap_pass_sound _ hNoIf8 s hWT8
  have hNoIf9 := applyDoubleSwap_preserves_noIfOp _ hNoIf8
  have hWT9 := applyDoubleSwap_preserves_wellTypedRun _ hNoIf8 s hWT8
  have hSound10 := numEqualVerifyFuse_pass_sound _ hNoIf9 s hWT9
  have hNoIf10 := applyNumEqualVerifyFuse_preserves_noIfOp _ hNoIf9
  have hWT10 := applyNumEqualVerifyFuse_preserves_wellTypedRun _ hNoIf9 s hWT9
  have hSound11 := checkSigVerifyFuse_pass_sound _ hNoIf10 s hWT10
  -- Compose: peepholePassFullPlus ops = (11 outer)(applyEqualVerifyFuse ops).
  show runOps (applyCheckSigVerifyFuse (applyNumEqualVerifyFuse (applyDoubleSwap
        (applyDupDrop (applyDoubleSha256 (applyOneAdd (applySubZero (applyAddZero
          (applyDoubleNegate (applyDoubleNot (applyDropAfterPush
            (applyEqualVerifyFuse ops)))))))))))) s
       = runOps ops s
  exact hSound11.trans (hSound10.trans (hSound9.trans (hSound8.trans
    (hSound7.trans (hSound6.trans (hSound5.trans (hSound4.trans
      (hSound3.trans (hSound2.trans (hSound1.trans hSound0))))))))))


/-! ### Phase 7.1 post-fold operational soundness

The post-fold pass is part of the production peephole chain. On `noIfOp`
inputs, `postFoldList` is the identity, so the pass reduces to the two
flat consolidation rules `applyPushOneAdd` and `applyPushOneSub`. -/

private theorem pushOneAdd_extends (s : StackState) (a : Int)
    (rest : List StackOp) :
    runOps (.push (.bigint a) :: .opcode "OP_1ADD" :: rest) s
    = runOps (.push (.bigint (a + 1)) :: rest) s := by
  rw [runOps_cons_PUSHbigint]
  rw [runOps_cons_opcode_eq, stepNonIf_opcode, runOpcode_1ADD_def]
  unfold liftIntUnary StackState.pop?
  simp [asInt?]
  rw [runOps_cons_PUSHbigint]
  cases s
  simp [StackState.push]

private theorem pushOneSub_extends (s : StackState) (a : Int)
    (rest : List StackOp) :
    runOps (.push (.bigint a) :: .opcode "OP_1SUB" :: rest) s
    = runOps (.push (.bigint (a - 1)) :: rest) s := by
  rw [runOps_cons_PUSHbigint]
  rw [runOps_cons_opcode_eq, stepNonIf_opcode, runOpcode_1SUB_def]
  unfold liftIntUnary StackState.pop?
  simp [asInt?]
  rw [runOps_cons_PUSHbigint]
  cases s
  simp [StackState.push]

private theorem applyPushOneAdd_cons_no_match
    (op : StackOp) (rest : List StackOp)
    (h : ∀ a rt, op = .push (.bigint a) →
         rest = .opcode "OP_1ADD" :: rt → False) :
    applyPushOneAdd (op :: rest) = op :: applyPushOneAdd rest :=
  applyPushOneAdd.eq_3 op rest h

private theorem applyPushOneSub_cons_no_match
    (op : StackOp) (rest : List StackOp)
    (h : ∀ a rt, op = .push (.bigint a) →
         rest = .opcode "OP_1SUB" :: rt → False) :
    applyPushOneSub (op :: rest) = op :: applyPushOneSub rest :=
  applyPushOneSub.eq_3 op rest h

theorem applyPushOneAdd_runOps_eq :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState),
        runOps (applyPushOneAdd ops) s = runOps ops s := by
  intro ops
  induction ops using applyPushOneAdd.induct with
  | case1 => intros _ _; rfl
  | case2 a rest' ih =>
    intro hNoIf s
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .opcode "OP_1ADD" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    rw [show applyPushOneAdd
              (.push (.bigint a) :: .opcode "OP_1ADD" :: rest')
            = .push (.bigint (a + 1)) :: applyPushOneAdd rest' from rfl]
    rw [pushOneAdd_extends s a rest']
    apply runOps_cons_push_cong_typed
    intro s' hStep
    have hStepDef :
        stepNonIf (.push (.bigint (a + 1))) s
          = .ok (s.push (.vBigint (a + 1))) :=
      stepNonIf_push_bigint s (a + 1)
    have hs' : s' = s.push (.vBigint (a + 1)) := by
      rw [hStepDef] at hStep
      exact ((Except.ok.injEq _ _).mp hStep).symm
    rw [hs']
    exact ih hRestNoIf _
  | case3 op rest' hNoMatch ih =>
    intro hNoIf s
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    rw [applyPushOneAdd_cons_no_match op rest' hNoMatch]
    cases op with
    | push v => exact runOps_cons_push_cong v _ _ s (fun s' => ih hRestNoIf s')
    | dup => exact runOps_cons_dup_cong _ _ s (fun s' => ih hRestNoIf s')
    | swap => exact runOps_cons_swap_cong _ _ s (fun s' => ih hRestNoIf s')
    | drop => exact runOps_cons_drop_cong _ _ s (fun s' => ih hRestNoIf s')
    | nip => exact runOps_cons_nip_cong _ _ s (fun s' => ih hRestNoIf s')
    | over => exact runOps_cons_over_cong _ _ s (fun s' => ih hRestNoIf s')
    | rot => exact runOps_cons_rot_cong _ _ s (fun s' => ih hRestNoIf s')
    | tuck => exact runOps_cons_tuck_cong _ _ s (fun s' => ih hRestNoIf s')
    | roll d => exact runOps_cons_roll_cong d _ _ s (fun s' => ih hRestNoIf s')
    | pick d => exact runOps_cons_pick_cong d _ _ s (fun s' => ih hRestNoIf s')
    | pickStruct d => exact runOps_cons_pickStruct_cong d _ _ s (fun s' => ih hRestNoIf s')
    | opcode code => exact runOps_cons_opcode_cong code _ _ s (fun s' => ih hRestNoIf s')
    | placeholder i n => exact runOps_cons_placeholder_cong i n _ _ s (fun s' => ih hRestNoIf s')
    | pushCodesepIndex => exact runOps_cons_pushCodesepIndex_cong _ _ s (fun s' => ih hRestNoIf s')
    | rawBytes b => exact runOps_cons_rawBytes_cong b _ _ s (fun s' => ih hRestNoIf s')
    | ifOp thn els => exact absurd hNoIf (by simp [noIfOp])

theorem applyPushOneSub_runOps_eq :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState),
        runOps (applyPushOneSub ops) s = runOps ops s := by
  intro ops
  induction ops using applyPushOneSub.induct with
  | case1 => intros _ _; rfl
  | case2 a rest' ih =>
    intro hNoIf s
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .opcode "OP_1SUB" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    rw [show applyPushOneSub
              (.push (.bigint a) :: .opcode "OP_1SUB" :: rest')
            = .push (.bigint (a - 1)) :: applyPushOneSub rest' from rfl]
    rw [pushOneSub_extends s a rest']
    apply runOps_cons_push_cong_typed
    intro s' hStep
    have hStepDef :
        stepNonIf (.push (.bigint (a - 1))) s
          = .ok (s.push (.vBigint (a - 1))) :=
      stepNonIf_push_bigint s (a - 1)
    have hs' : s' = s.push (.vBigint (a - 1)) := by
      rw [hStepDef] at hStep
      exact ((Except.ok.injEq _ _).mp hStep).symm
    rw [hs']
    exact ih hRestNoIf _
  | case3 op rest' hNoMatch ih =>
    intro hNoIf s
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    rw [applyPushOneSub_cons_no_match op rest' hNoMatch]
    cases op with
    | push v => exact runOps_cons_push_cong v _ _ s (fun s' => ih hRestNoIf s')
    | dup => exact runOps_cons_dup_cong _ _ s (fun s' => ih hRestNoIf s')
    | swap => exact runOps_cons_swap_cong _ _ s (fun s' => ih hRestNoIf s')
    | drop => exact runOps_cons_drop_cong _ _ s (fun s' => ih hRestNoIf s')
    | nip => exact runOps_cons_nip_cong _ _ s (fun s' => ih hRestNoIf s')
    | over => exact runOps_cons_over_cong _ _ s (fun s' => ih hRestNoIf s')
    | rot => exact runOps_cons_rot_cong _ _ s (fun s' => ih hRestNoIf s')
    | tuck => exact runOps_cons_tuck_cong _ _ s (fun s' => ih hRestNoIf s')
    | roll d => exact runOps_cons_roll_cong d _ _ s (fun s' => ih hRestNoIf s')
    | pick d => exact runOps_cons_pick_cong d _ _ s (fun s' => ih hRestNoIf s')
    | pickStruct d => exact runOps_cons_pickStruct_cong d _ _ s (fun s' => ih hRestNoIf s')
    | opcode code => exact runOps_cons_opcode_cong code _ _ s (fun s' => ih hRestNoIf s')
    | placeholder i n => exact runOps_cons_placeholder_cong i n _ _ s (fun s' => ih hRestNoIf s')
    | pushCodesepIndex => exact runOps_cons_pushCodesepIndex_cong _ _ s (fun s' => ih hRestNoIf s')
    | rawBytes b => exact runOps_cons_rawBytes_cong b _ _ s (fun s' => ih hRestNoIf s')
    | ifOp thn els => exact absurd hNoIf (by simp [noIfOp])

theorem applyPushOneAdd_preserves_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops → noIfOp (applyPushOneAdd ops) := by
  intro ops
  induction ops using applyPushOneAdd.induct with
  | case1 => intro _; exact True.intro
  | case2 a rest' ih =>
    intro hNoIf
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .opcode "OP_1ADD" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    show noIfOp (.push (.bigint (a + 1)) :: applyPushOneAdd rest')
    exact ih hRestNoIf
  | case3 op rest' hNoMatch ih =>
    intro hNoIf
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    rw [applyPushOneAdd_cons_no_match op rest' hNoMatch]
    cases op with
    | push v => simpa [noIfOp] using ih hRestNoIf
    | dup => simpa [noIfOp] using ih hRestNoIf
    | swap => simpa [noIfOp] using ih hRestNoIf
    | drop => simpa [noIfOp] using ih hRestNoIf
    | nip => simpa [noIfOp] using ih hRestNoIf
    | over => simpa [noIfOp] using ih hRestNoIf
    | rot => simpa [noIfOp] using ih hRestNoIf
    | tuck => simpa [noIfOp] using ih hRestNoIf
    | roll d => simpa [noIfOp] using ih hRestNoIf
    | pick d => simpa [noIfOp] using ih hRestNoIf
    | pickStruct d => simpa [noIfOp] using ih hRestNoIf
    | opcode code => simpa [noIfOp] using ih hRestNoIf
    | placeholder i n => simpa [noIfOp] using ih hRestNoIf
    | pushCodesepIndex => simpa [noIfOp] using ih hRestNoIf
    | rawBytes b => simpa [noIfOp] using ih hRestNoIf
    | ifOp thn els => exact absurd hNoIf (by simp [noIfOp])

theorem applyPushOneSub_preserves_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops → noIfOp (applyPushOneSub ops) := by
  intro ops
  induction ops using applyPushOneSub.induct with
  | case1 => intro _; exact True.intro
  | case2 a rest' ih =>
    intro hNoIf
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .opcode "OP_1SUB" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    show noIfOp (.push (.bigint (a - 1)) :: applyPushOneSub rest')
    exact ih hRestNoIf
  | case3 op rest' hNoMatch ih =>
    intro hNoIf
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    rw [applyPushOneSub_cons_no_match op rest' hNoMatch]
    cases op with
    | push v => simpa [noIfOp] using ih hRestNoIf
    | dup => simpa [noIfOp] using ih hRestNoIf
    | swap => simpa [noIfOp] using ih hRestNoIf
    | drop => simpa [noIfOp] using ih hRestNoIf
    | nip => simpa [noIfOp] using ih hRestNoIf
    | over => simpa [noIfOp] using ih hRestNoIf
    | rot => simpa [noIfOp] using ih hRestNoIf
    | tuck => simpa [noIfOp] using ih hRestNoIf
    | roll d => simpa [noIfOp] using ih hRestNoIf
    | pick d => simpa [noIfOp] using ih hRestNoIf
    | pickStruct d => simpa [noIfOp] using ih hRestNoIf
    | opcode code => simpa [noIfOp] using ih hRestNoIf
    | placeholder i n => simpa [noIfOp] using ih hRestNoIf
    | pushCodesepIndex => simpa [noIfOp] using ih hRestNoIf
    | rawBytes b => simpa [noIfOp] using ih hRestNoIf
    | ifOp thn els => exact absurd hNoIf (by simp [noIfOp])

private theorem postFoldOp_id_of_not_ifOp (op : StackOp)
    (h : ∀ thn els, op ≠ .ifOp thn els) :
    postFoldOp op = op := by
  cases op with
  | ifOp thn els => exact absurd rfl (h thn els)
  | push v => rfl
  | dup => rfl
  | swap => rfl
  | drop => rfl
  | nip => rfl
  | over => rfl
  | rot => rfl
  | tuck => rfl
  | roll d => rfl
  | pick d => rfl
  | pickStruct d => rfl
  | opcode code => rfl
  | placeholder i n => rfl
  | pushCodesepIndex => rfl
  | rawBytes b => rfl

private theorem postFoldList_eq_of_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops → postFoldList ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
    intro hNoIf
    have hRest : noIfOp rest := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have hOp : postFoldOp op = op := by
      apply postFoldOp_id_of_not_ifOp
      intro thn els hEq
      rw [hEq] at hNoIf
      exact absurd hNoIf (by simp [noIfOp])
    unfold postFoldList
    rw [hOp, ih hRest]

theorem peepholePostFold_runOps_eq (ops : List StackOp) (s : StackState)
    (hNoIf : noIfOp ops) :
    runOps (peepholePostFold ops) s = runOps ops s := by
  unfold peepholePostFold
  rw [postFoldList_eq_of_noIfOp ops hNoIf]
  have hNoIfAdd : noIfOp (applyPushOneAdd ops) :=
    applyPushOneAdd_preserves_noIfOp ops hNoIf
  rw [applyPushOneSub_runOps_eq _ hNoIfAdd s]
  rw [applyPushOneAdd_runOps_eq ops hNoIf s]

theorem peepholePostFold_preserves_noIfOp
    (ops : List StackOp) (hNoIf : noIfOp ops) :
    noIfOp (peepholePostFold ops) := by
  unfold peepholePostFold
  rw [postFoldList_eq_of_noIfOp ops hNoIf]
  exact applyPushOneSub_preserves_noIfOp _
    (applyPushOneAdd_preserves_noIfOp ops hNoIf)

/-- On an if-free op list, `peepholePostFold` is exactly the two flat
`applyPushOneSub ∘ applyPushOneAdd` consolidations (the `.ifOp`-descending
`postFoldList` collapses to the identity).  Public so downstream callers
(`Pipeline`'s update_prop consume image reduction) can drive a fast
`simp`-based reduction of the post-fold shape without unfolding the private
`postFoldList`. -/
theorem peepholePostFold_eq_applyPushOne_of_noIfOp
    (ops : List StackOp) (hNoIf : noIfOp ops) :
    peepholePostFold ops = applyPushOneSub (applyPushOneAdd ops) := by
  unfold peepholePostFold
  rw [postFoldList_eq_of_noIfOp ops hNoIf]

/-- `peepholePostFold` is the identity on the empty op list. Used by the
absent-method case of `Pipeline.peepholeProgram_bodyOf`. -/
theorem peepholePostFold_nil : peepholePostFold ([] : List StackOp) = [] := by
  unfold peepholePostFold
  rw [postFoldList_eq_of_noIfOp [] (by simp [noIfOp])]
  rfl

/-! ## Phase 7.9.b — Chain-fold post-pass

The 4-op `applyPushAddPushAdd` / `applyPushAddPushSub` rules added above
need a separate driver that:

1. Iterates the rule to fixpoint within a single op list. A 6-op chain
   `[push a, OP_ADD, push b, OP_ADD, push c, OP_ADD]` requires two
   passes (`a, b → a+b; (a+b), c → a+b+c`).
2. Recurses into `.ifOp` branches.

Rationale for keeping this separate from `peepholePassAllFlat`: the
existing `peepholePassAllFlat_sound` theorem unfolds the exact chain
shape and inserting two new wrappers would require updating the
theorem statement (which downstream callers shape-match on). A standalone
post-pass leaves the proven 19-rule chain untouched.

The pass is purely subtractive: it fires only on syntactically literal
4-op windows of the form `[push (.bigint a), OP_ADD, push (.bigint b),
OP_ADD]` (resp. `OP_SUB`); programs without such windows are returned
unchanged. -/


/-! ## Phase 7.9.d — Roll/Pick fold post-pass

The TS reference (`packages/runar-compiler/src/optimizer/peephole.ts`,
"Roll/Pick depth simplification" block) folds 5 push-N → opcode-X pairs
that the stack lowerer leaves behind:

* `[push 0, OP_ROLL]` → `[]`        (depth-0 roll is a no-op)
* `[push 1, OP_ROLL]` → `[OP_SWAP]` (depth-1 roll == swap)
* `[push 2, OP_ROLL]` → `[OP_ROT]`  (depth-2 roll == rot)
* `[push 0, OP_PICK]` → `[OP_DUP]`  (depth-0 pick == dup)
* `[push 1, OP_PICK]` → `[OP_OVER]` (depth-1 pick == over)

In the Lean port, `.roll d` and `.pick d` are SINGLE bundled Stack-IR ops
that `Emit.emitStackOp` encodes as the byte pair `encodePushBigInt d ++
[opcode]` (see `Script/Emit.lean`), and the no-pop evaluator
(`Stack/Eval.lean`) treats them as the *combined* effect of that pair: a
direct structural roll/pick at depth `d`. The Lean stack lowerer emits a
bare `.roll d` / `.pick d`, so the fold operates directly on the bundled
op via `rollPickRewriteOne`:

* `.roll 0` → `[]`     (depth-0 roll on a non-empty stack is the identity)
* `.roll 1` → `.swap`
* `.roll 2` → `.rot`
* `.pick 0` → `.dup`
* `.pick 1` → `.over`

Without this pass, sphincs-wallet and post-quantum-slhdsa diverge at
byte ~44858 / ~44846 where TS emits `OP_ROT` (`7b`) but the Lean port
leaves `.roll 2` (encoded as `52 7a`). The pattern originates in the
SLH-DSA WOTS+ chain codegen (`Stack/SlhDsa.lean:686`,
`Stack/SlhDsa.lean:436`, etc.). -/


/-! Runtime soundness of the 5 single-op roll/pick rewrites.

Under the corrected no-pop `.roll d` / `.pick d` evaluator semantics
(`Stack/Eval.lean`), each bundled IR op rolls/picks at structural depth
`d` directly. The 5 rewrites are therefore exactly `runOps`-preserving
given enough stack depth at the firing position — proved by
`rollPickRewriteOne_runOps_eq` below. The general fixpoint-pass
soundness (`peepholeRollPickFold` over arbitrary lists, threading the
depth precondition) lands in M3 alongside the first-pass per-rule
soundness chain. -/

/-- Each single-op roll/pick rewrite preserves `runOps` behaviour, given
the byte-equivalent specialised opcode has enough operands at the firing
position. The depth precondition `s.stack.length ≥ d + 1` is exactly
what the bundled `.roll d` / `.pick d` op itself requires. -/
private theorem rollPickRewriteOne_runOps_eq
    (op : StackOp) (s : StackState) (rest : List StackOp)
    (hLen : ∀ d, (op = .roll d ∨ op = .pick d) → s.stack.length ≥ d + 1) :
    runOps (rollPickRewriteOne op ++ rest) s = runOps (op :: rest) s := by
  cases op with
  | roll d =>
    match d, hLen with
    | 0, hLen =>
      have h1 : s.stack.length ≥ 1 := hLen 0 (Or.inl rfl)
      rw [runOps_cons_roll_eq]
      show runOps rest s
        = (match stepNonIf (.roll 0) s with
           | .error e => .error e | .ok s' => runOps rest s')
      have hStep : stepNonIf (.roll 0) s = .ok s := by
        show applyRoll s 0 = .ok s
        cases s with
        | mk stack altstack outputs props preimage =>
          cases stack with
          | nil => simp at h1
          | cons a tl => simp [applyRoll]
      rw [hStep]
    | 1, hLen =>
      have h2 : s.stack.length ≥ 2 := hLen 1 (Or.inl rfl)
      show runOps (StackOp.swap :: rest) s = runOps (.roll 1 :: rest) s
      rw [runOps_cons_swap_eq, runOps_cons_roll_eq]
      have hEq : stepNonIf .swap s = stepNonIf (.roll 1) s := by
        show applySwap s = applyRoll s 1
        cases s with
        | mk stack altstack outputs props preimage =>
          match stack with
          | [] => simp at h2
          | [_] => simp at h2
          | a :: b :: tl => simp [applySwap, applyRoll]
      rw [hEq]
    | 2, hLen =>
      have h3 : s.stack.length ≥ 3 := hLen 2 (Or.inl rfl)
      show runOps (StackOp.rot :: rest) s = runOps (.roll 2 :: rest) s
      rw [runOps_cons_rot_eq, runOps_cons_roll_eq]
      have hEq : stepNonIf .rot s = stepNonIf (.roll 2) s := by
        show applyRot s = applyRoll s 2
        cases s with
        | mk stack altstack outputs props preimage =>
          match stack with
          | [] => simp at h3
          | [_] => simp at h3
          | [_, _] => simp at h3
          | a :: b :: c :: tl => simp [applyRot, applyRoll]
      rw [hEq]
    | (d + 3), _ => rfl
  | pick d =>
    match d, hLen with
    | 0, hLen =>
      have h1 : s.stack.length ≥ 1 := hLen 0 (Or.inr rfl)
      show runOps (StackOp.dup :: rest) s = runOps (.pick 0 :: rest) s
      rw [runOps_cons_dup_eq, runOps_cons_pick_eq]
      have hEq : stepNonIf .dup s = stepNonIf (.pick 0) s := by
        show applyDup s = applyPick s 0
        cases s with
        | mk stack altstack outputs props preimage =>
          cases stack with
          | nil => simp at h1
          | cons a tl => simp [applyDup, applyPick, StackState.push]
      rw [hEq]
    | 1, hLen =>
      have h2 : s.stack.length ≥ 2 := hLen 1 (Or.inr rfl)
      show runOps (StackOp.over :: rest) s = runOps (.pick 1 :: rest) s
      rw [runOps_cons_over_eq, runOps_cons_pick_eq]
      have hEq : stepNonIf .over s = stepNonIf (.pick 1) s := by
        show applyOver s = applyPick s 1
        cases s with
        | mk stack altstack outputs props preimage =>
          match stack with
          | [] => simp at h2
          | [_] => simp at h2
          | a :: b :: tl => simp [applyOver, applyPick, StackState.push]
      rw [hEq]
    | (d + 2), _ => rfl
  | _ => rfl


/-! ### N-376: `[rot, rot, rot] → []`

`OP_ROT` permutes the top three items `[a b c] ↦ [b c a]`, a 3-cycle, so
three of them in a row are the identity whenever the stack holds at least
three items (with fewer, the first `rot` errors). Stack lowering emits such
runs when a three-argument consumer's arguments are already the top three
slots in order (each `bringToTop` rolls from depth 2), and the seven
reference tiers delete them with the rule `ROT ROT ROT → []`.

The rule runs over the output of `applyRollPickFold`, so a `.roll 2` that
folds to `.rot` takes part exactly as the TS `PUSH 2 ROLL → ROT` fold feeds
the TS rule. Left-to-right greedy matching leaves a run of `n` rots as
`n mod 3`, which is what the tiers' fixed-point loop produces. -/

theorem applyRot3Elim_empty : applyRot3Elim [] = [] := rfl

/-- Per-position depth invariant for `applyRot3Elim`: every `.rot` executes
on a stack at least three deep. Threaded through `stepNonIf` exactly like
`rollPickDepthOK`. -/
def rotDepthOK : List StackOp → StackState → Prop
  | [], _ => True
  | op :: rest, s =>
      (op = .rot → s.stack.length ≥ 3) ∧
      (∀ s', stepNonIf op s = .ok s' → rotDepthOK rest s')

/-- Three `rot` steps on a stack at least three deep return the state. -/
theorem rot3_steps (s : StackState) (h : s.stack.length ≥ 3) :
    ∃ s1 s2, stepNonIf .rot s = .ok s1 ∧ stepNonIf .rot s1 = .ok s2
      ∧ stepNonIf .rot s2 = .ok s := by
  obtain ⟨stack, alt, outs, props, pre⟩ := s
  match stack, h with
  | _ :: _ :: _ :: _, _ => exact ⟨_, _, rfl, rfl, rfl⟩

private theorem runOps_cons_nonIf_cong (op : StackOp)
    (hop : ∀ thn els, op = .ifOp thn els → False)
    (a b : List StackOp) (s : StackState)
    (h : ∀ s', stepNonIf op s = .ok s' → runOps a s' = runOps b s') :
    runOps (op :: a) s = runOps (op :: b) s := by
  rw [runOps.eq_3 s op a hop, runOps.eq_3 s op b hop]
  cases hs : stepNonIf op s with
  | error e => rfl
  | ok s' => exact h s' hs

/-- `[rot, rot, rot]` is the identity on a stack at least three deep. -/
theorem runOps_rot3 (rest : List StackOp) (s : StackState)
    (h : s.stack.length ≥ 3) :
    runOps (.rot :: .rot :: .rot :: rest) s = runOps rest s := by
  obtain ⟨s1, s2, h1, h2, h3⟩ := rot3_steps s h
  have hr : ∀ thn els, StackOp.rot = .ifOp thn els → False :=
    fun _ _ he => StackOp.noConfusion he
  rw [runOps.eq_3 s .rot _ hr, h1]
  show runOps (.rot :: .rot :: rest) s1 = _
  rw [runOps.eq_3 s1 .rot _ hr, h2]
  show runOps (.rot :: rest) s2 = _
  rw [runOps.eq_3 s2 .rot _ hr, h3]

/-- Operational soundness of `applyRot3Elim` on `noIfOp` lists under the
`rotDepthOK` invariant. -/
theorem rot3Elim_pass_sound :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), rotDepthOK ops s →
        runOps (applyRot3Elim ops) s = runOps ops s := by
  intro ops
  induction ops using applyRot3Elim.induct with
  | case1 => intros; rfl
  | case2 rest ih =>
    intro hNoIf s hD
    have hRestNoIf : noIfOp rest := hNoIf
    have h3 : s.stack.length ≥ 3 := hD.1 rfl
    obtain ⟨s1, s2, h1, h2, h3'⟩ := rot3_steps s h3
    have hDr : rotDepthOK rest s := ((hD.2 s1 h1).2 s2 h2).2 s h3'
    show runOps (applyRot3Elim rest) s = _
    rw [ih hRestNoIf s hDr, runOps_rot3 rest s h3]
  | case3 op rest hnm ih =>
    intro hNoIf s hD
    have hop : ∀ thn els, op = .ifOp thn els → False := by
      intro thn els he; subst he; exact absurd hNoIf (by simp [noIfOp])
    have hRestNoIf : noIfOp rest := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    rw [applyRot3Elim.eq_3 op rest hnm]
    exact runOps_cons_nonIf_cong op hop _ _ s
      (fun s' hs => ih hRestNoIf s' (hD.2 s' hs))

/-- `applyRot3Elim` is the identity on a list with no `.rot`. -/
theorem applyRot3Elim_eq_self_of_noRot :
    ∀ (ops : List StackOp), (∀ op, op ∈ ops → op ≠ .rot) →
      applyRot3Elim ops = ops := by
  intro ops
  induction ops using applyRot3Elim.induct with
  | case1 => intros; rfl
  | case2 rest _ => intro h; exact absurd rfl (h .rot (by simp))
  | case3 op rest hnm ih =>
    intro h
    rw [applyRot3Elim.eq_3 op rest hnm, ih (fun o ho => h o (by simp [ho]))]

/-- `applyRot3Elim` is the identity on a list shorter than its window. -/
theorem applyRot3Elim_short (l : List StackOp) (h : l.length ≤ 2) :
    applyRot3Elim l = l := by
  match l, h with
  | [], _ => rfl
  | [a], _ =>
    rw [applyRot3Elim.eq_3 a [] (fun _ _ he => by simp at he)]; rfl
  | [a, b], _ =>
    rw [applyRot3Elim.eq_3 a [b] (fun _ _ he => by simp at he),
        applyRot3Elim.eq_3 b [] (fun _ _ he => by simp at he)]; rfl

theorem applyRot3Elim_preserves_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops → noIfOp (applyRot3Elim ops) := by
  intro ops
  induction ops using applyRot3Elim.induct with
  | case1 => intros; exact True.intro
  | case2 rest ih => intro h; exact ih h
  | case3 op rest hnm ih =>
    intro h
    rw [applyRot3Elim.eq_3 op rest hnm]
    cases op with
    | ifOp _ _ => exact absurd h (by simp [noIfOp])
    | _ => simpa [noIfOp] using ih (by simpa [noIfOp] using h)


/-- A singleton roll/pick op folds through `peepholeRollPickFold` to
exactly `rollPickRewriteOne` applied to that op. -/
private theorem peepholeRollPickFold_singleton_eq (op : StackOp) :
    peepholeRollPickFold [op] = rollPickRewriteOne (rollPickOp op) := by
  simp only [peepholeRollPickFold, rollPickFixpointFlat, rollPickListTRgo,
    applyRollPickFold, List.reverse_cons, List.reverse_nil, List.nil_append,
    List.append_nil]
  apply applyRot3Elim_short
  have hLen : ∀ o, (rollPickRewriteOne o).length ≤ 1 := by
    intro o; unfold rollPickRewriteOne; split <;> simp
  exact Nat.le_succ_of_le (hLen _)

/-- Fired `.roll 0` fold: under no-pop `.roll` semantics, the bundled
`.roll 0` op folds to `[]` with identical `runOps` behaviour. -/
theorem peepholeRollPickFold_singleton_roll0_runOps_eq
    (s : StackState) (rest : List StackOp) (hLen : s.stack.length ≥ 1) :
    runOps (peepholeRollPickFold [.roll 0] ++ rest) s
      = runOps (.roll 0 :: rest) s := by
  rw [peepholeRollPickFold_singleton_eq]
  exact rollPickRewriteOne_runOps_eq (.roll 0) s rest
    (fun d hd => by rcases hd with h | h
                    · injection h with h'; omega
                    · exact absurd h (by simp))

/-- Fired `.roll 1` fold: `.roll 1` folds to `[.swap]`. -/
theorem peepholeRollPickFold_singleton_roll1_runOps_eq
    (s : StackState) (rest : List StackOp) (hLen : s.stack.length ≥ 2) :
    runOps (peepholeRollPickFold [.roll 1] ++ rest) s
      = runOps (.roll 1 :: rest) s := by
  rw [peepholeRollPickFold_singleton_eq]
  exact rollPickRewriteOne_runOps_eq (.roll 1) s rest
    (fun d hd => by rcases hd with h | h
                    · injection h with h'; omega
                    · exact absurd h (by simp))

/-- Fired `.roll 2` fold: `.roll 2` folds to `[.rot]`. -/
theorem peepholeRollPickFold_singleton_roll2_runOps_eq
    (s : StackState) (rest : List StackOp) (hLen : s.stack.length ≥ 3) :
    runOps (peepholeRollPickFold [.roll 2] ++ rest) s
      = runOps (.roll 2 :: rest) s := by
  rw [peepholeRollPickFold_singleton_eq]
  exact rollPickRewriteOne_runOps_eq (.roll 2) s rest
    (fun d hd => by rcases hd with h | h
                    · injection h with h'; omega
                    · exact absurd h (by simp))

/-- Fired `.pick 0` fold: `.pick 0` folds to `[.dup]`. -/
theorem peepholeRollPickFold_singleton_pick0_runOps_eq
    (s : StackState) (rest : List StackOp) (hLen : s.stack.length ≥ 1) :
    runOps (peepholeRollPickFold [.pick 0] ++ rest) s
      = runOps (.pick 0 :: rest) s := by
  rw [peepholeRollPickFold_singleton_eq]
  exact rollPickRewriteOne_runOps_eq (.pick 0) s rest
    (fun d hd => by rcases hd with h | h
                    · exact absurd h (by simp)
                    · injection h with h'; omega)

/-- Fired `.pick 1` fold: `.pick 1` folds to `[.over]`. -/
theorem peepholeRollPickFold_singleton_pick1_runOps_eq
    (s : StackState) (rest : List StackOp) (hLen : s.stack.length ≥ 2) :
    runOps (peepholeRollPickFold [.pick 1] ++ rest) s
      = runOps (.pick 1 :: rest) s := by
  rw [peepholeRollPickFold_singleton_eq]
  exact rollPickRewriteOne_runOps_eq (.pick 1) s rest
    (fun d hd => by rcases hd with h | h
                    · exact absurd h (by simp)
                    · injection h with h'; omega)

/-! ### Phase 7.9.d bounded identity slice

This slice captures the case where `applyRollPickFold` has no flat
rewrite to perform — the post-chain op list contains none of the five
foldable low-depth roll/pick heads — so the pass is the identity. The
general fired-rewrite soundness is `rollPickRewriteOne_runOps_eq` above;
the full fixpoint-pass `runOps` soundness lands in M3. -/

/-- True when a single op is not one of the five flat roll/pick fold heads. -/
def rollPickFoldOpNoop : StackOp → Prop
  | .roll 0 => False
  | .roll 1 => False
  | .roll 2 => False
  | .pick 0 => False
  | .pick 1 => False
  -- N-376: a `.rot` may take part in a `[rot, rot, rot]` deletion, so a
  -- list that is a fixpoint of the whole roll/pick pass carries none.
  | .rot    => False
  | _       => True

/-- True when the roll/pick pass (`applyRollPickFold` then
`applyRot3Elim`) has no rewrite to perform. -/
def rollPickFoldFlatNoop (ops : List StackOp) : Prop :=
  ∀ op, op ∈ ops → rollPickFoldOpNoop op

private theorem rollPickRewriteOne_eq_singleton_of_opNoop
    (op : StackOp) (h : rollPickFoldOpNoop op) :
    rollPickRewriteOne op = [op] := by
  cases op with
  | push v => rfl
  | dup => rfl
  | swap => rfl
  | drop => rfl
  | nip => rfl
  | over => rfl
  | rot => rfl
  | tuck => rfl
  | roll d =>
      cases d with
      | zero => exact False.elim h
      | succ d1 =>
          cases d1 with
          | zero => exact False.elim h
          | succ d2 =>
              cases d2 with
              | zero => exact False.elim h
              | succ _ => rfl
  | pick d =>
      cases d with
      | zero => exact False.elim h
      | succ d1 =>
          cases d1 with
          | zero => exact False.elim h
          | succ _ => rfl
  | pickStruct d => rfl
  | opcode code => rfl
  | placeholder i n => rfl
  | pushCodesepIndex => rfl
  | rawBytes b => rfl
  | ifOp thn els => rfl

theorem applyRollPickFold_eq_self_of_flatNoop :
    ∀ (ops : List StackOp), rollPickFoldFlatNoop ops →
        applyRollPickFold ops = ops := by
  intro ops
  induction ops with
  | nil =>
      intro _
      rfl
  | cons op rest ih =>
      intro hNoop
      have hOp : rollPickRewriteOne op = [op] :=
        rollPickRewriteOne_eq_singleton_of_opNoop op
          (hNoop op (by simp))
      have hRest : rollPickFoldFlatNoop rest := by
        intro op' hMem
        exact hNoop op' (by simp [hMem])
      unfold applyRollPickFold
      rw [hOp, ih hRest]
      simp

theorem applyRollPickFold_preserves_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops → noIfOp (applyRollPickFold ops) := by
  intro ops
  induction ops with
  | nil =>
      intro _
      exact True.intro
  | cons op rest ih =>
      intro hNoIf
      have hRest : noIfOp rest := by
        cases op with
        | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
        | _ => simpa [noIfOp] using hNoIf
      unfold applyRollPickFold
      cases op with
      | push v => simpa [rollPickRewriteOne, noIfOp] using ih hRest
      | dup => simpa [rollPickRewriteOne, noIfOp] using ih hRest
      | swap => simpa [rollPickRewriteOne, noIfOp] using ih hRest
      | drop => simpa [rollPickRewriteOne, noIfOp] using ih hRest
      | nip => simpa [rollPickRewriteOne, noIfOp] using ih hRest
      | over => simpa [rollPickRewriteOne, noIfOp] using ih hRest
      | rot => simpa [rollPickRewriteOne, noIfOp] using ih hRest
      | tuck => simpa [rollPickRewriteOne, noIfOp] using ih hRest
      | roll d =>
          cases d with
          | zero => simpa [rollPickRewriteOne, noIfOp] using ih hRest
          | succ d1 =>
              cases d1 with
              | zero => simpa [rollPickRewriteOne, noIfOp] using ih hRest
              | succ d2 =>
                  cases d2 with
                  | zero => simpa [rollPickRewriteOne, noIfOp] using ih hRest
                  | succ _ => simpa [rollPickRewriteOne, noIfOp] using ih hRest
      | pick d =>
          cases d with
          | zero => simpa [rollPickRewriteOne, noIfOp] using ih hRest
          | succ d1 =>
              cases d1 with
              | zero => simpa [rollPickRewriteOne, noIfOp] using ih hRest
              | succ _ => simpa [rollPickRewriteOne, noIfOp] using ih hRest
      | pickStruct d => simpa [rollPickRewriteOne, noIfOp] using ih hRest
      | opcode code => simpa [rollPickRewriteOne, noIfOp] using ih hRest
      | placeholder i n => simpa [rollPickRewriteOne, noIfOp] using ih hRest
      | pushCodesepIndex => simpa [rollPickRewriteOne, noIfOp] using ih hRest
      | rawBytes b => simpa [rollPickRewriteOne, noIfOp] using ih hRest
      | ifOp thn els => exact absurd hNoIf (by simp [noIfOp])

private theorem rollPickOp_id_of_not_ifOp (op : StackOp)
    (h : ∀ thn els, op ≠ .ifOp thn els) :
    rollPickOp op = op := by
  cases op with
  | ifOp thn els => exact absurd rfl (h thn els)
  | push v => rfl
  | dup => rfl
  | swap => rfl
  | drop => rfl
  | nip => rfl
  | over => rfl
  | rot => rfl
  | tuck => rfl
  | roll d => rfl
  | pick d => rfl
  | pickStruct d => rfl
  | opcode code => rfl
  | placeholder i n => rfl
  | pushCodesepIndex => rfl
  | rawBytes b => rfl

private theorem rollPickListTRgo_eq_of_noIfOp :
    ∀ (ops : List StackOp) (acc : List StackOp), noIfOp ops →
        rollPickListTRgo ops acc = acc.reverse ++ ops := by
  intro ops
  induction ops with
  | nil =>
      intro acc _
      show rollPickListTRgo [] acc = acc.reverse ++ []
      unfold rollPickListTRgo
      simp
  | cons op rest ih =>
      intro acc hNoIf
      have hRest : noIfOp rest := by
        cases op with
        | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
        | _ => simpa [noIfOp] using hNoIf
      have hOpId : rollPickOp op = op := by
        apply rollPickOp_id_of_not_ifOp
        intro thn els hEq
        rw [hEq] at hNoIf
        exact absurd hNoIf (by simp [noIfOp])
      show rollPickListTRgo (op :: rest) acc = acc.reverse ++ (op :: rest)
      unfold rollPickListTRgo
      rw [hOpId]
      have ihAcc := ih (op :: acc) hRest
      rw [ihAcc]
      simp

private theorem rollPickListTRgo_nil_acc_of_noIfOp
    (ops : List StackOp) (h : noIfOp ops) :
    rollPickListTRgo ops [] = ops := by
  rw [rollPickListTRgo_eq_of_noIfOp ops [] h]
  simp

theorem peepholeRollPickFold_eq_self_of_noIfOp_flatNoop
    (ops : List StackOp) (hNoIf : noIfOp ops)
    (hNoop : rollPickFoldFlatNoop ops) :
    peepholeRollPickFold ops = ops := by
  unfold peepholeRollPickFold
  rw [rollPickListTRgo_nil_acc_of_noIfOp ops hNoIf]
  show rollPickFixpointFlat 64 ops = ops
  unfold rollPickFixpointFlat
  rw [applyRollPickFold_eq_self_of_flatNoop ops hNoop]
  exact applyRot3Elim_eq_self_of_noRot ops (fun op hMem hRot => by
    have h := hNoop op hMem
    rw [hRot] at h
    exact h)

/-- N-376 companion of `peepholeRollPickFold_eq_self_of_noIfOp_flatNoop` for
lists that DO carry `.rot`s: if no op is a roll/pick fold head (rots
allowed) and no `[rot, rot, rot]` run is deleted, the pass is the identity. -/
theorem peepholeRollPickFold_eq_self_of_noIfOp_rotOK
    (ops : List StackOp) (hNoIf : noIfOp ops)
    (hNoop : ∀ op, op ∈ ops → rollPickFoldOpNoop op ∨ op = .rot)
    (hRot3 : applyRot3Elim ops = ops) :
    peepholeRollPickFold ops = ops := by
  unfold peepholeRollPickFold
  rw [rollPickListTRgo_nil_acc_of_noIfOp ops hNoIf]
  show rollPickFixpointFlat 64 ops = ops
  unfold rollPickFixpointFlat
  have hFold : applyRollPickFold ops = ops := by
    clear hNoIf hRot3
    induction ops with
    | nil => rfl
    | cons op rest ih =>
        have hOp : rollPickRewriteOne op = [op] := by
          rcases hNoop op (by simp) with h | h
          · exact rollPickRewriteOne_eq_singleton_of_opNoop op h
          · subst h; rfl
        unfold applyRollPickFold
        rw [hOp, ih (fun o ho => hNoop o (by simp [ho]))]
        simp
  rw [hFold, hRot3]

theorem peepholeRollPickFold_runOps_eq_of_noIfOp_flatNoop
    (ops : List StackOp) (s : StackState) (hNoIf : noIfOp ops)
    (hNoop : rollPickFoldFlatNoop ops) :
    runOps (peepholeRollPickFold ops) s = runOps ops s := by
  rw [peepholeRollPickFold_eq_self_of_noIfOp_flatNoop ops hNoIf hNoop]

theorem peepholeRollPickFold_preserves_noIfOp
    (ops : List StackOp) (hNoIf : noIfOp ops) :
    noIfOp (peepholeRollPickFold ops) := by
  unfold peepholeRollPickFold
  rw [rollPickListTRgo_nil_acc_of_noIfOp ops hNoIf]
  unfold rollPickFixpointFlat
  exact applyRot3Elim_preserves_noIfOp _ (applyRollPickFold_preserves_noIfOp ops hNoIf)

/-! ### Phase 7.9.d — GENERAL roll/pick fold operational soundness (M3)

The `_of_noIfOp_flatNoop` theorem above only covers inputs that have NO
foldable roll/pick head — i.e. the pass is the identity. M3 discharges
the fired-rewrite case generally.

The single-op rewrite soundness (`rollPickRewriteOne_runOps_eq`) needs a
genuine **depth precondition** at the firing position: a `.roll d` /
`.pick d` op only behaves like its specialised opcode when the stack is
at least `d + 1` deep — otherwise the bundled op errors while the
rewrite does not. `opPrecondition` maps both `.roll d` and `.pick d` to
`.none`, so `wellTypedRun` does NOT carry this fact; we thread it
through a dedicated `rollPickDepthOK` predicate, structurally analogous
to `wellTypedRun` but recording exactly the per-position depth bound.

This is a genuine structural precondition — it does NOT restate "the
fold preserves runOps"; it records the stack-depth invariant that the
roll/pick lowerer already establishes for every `.roll d` / `.pick d` it
emits (each is preceded in the lowering by enough material to populate
its `d + 1` operands). -/

/-- Per-position depth invariant for the roll/pick fold: at every
`.roll d` / `.pick d` op in the list, the stack at that op's execution
position is at least `d + 1` deep. Threaded through `stepNonIf` exactly
like `wellTypedRun`. Non-roll/pick ops impose no depth requirement (the
left conjunct is vacuous). `.ifOp` is not exercised by the roll/pick
fold's flat layer (`applyRollPickFold` operates on `noIfOp` lists), so
its second conjunct is vacuously `True` via `stepNonIf`'s `.ifOp` error
branch. -/
def rollPickDepthOK : List StackOp → StackState → Prop
  | [], _ => True
  | op :: rest, s =>
      (∀ d, (op = .roll d ∨ op = .pick d) → s.stack.length ≥ d + 1) ∧
      (op = .rot → s.stack.length ≥ 3) ∧
      (∀ s', stepNonIf op s = .ok s' → rollPickDepthOK rest s')

theorem rollPickDepthOK_nil (s : StackState) : rollPickDepthOK [] s := True.intro

theorem rollPickDepthOK_cons (op : StackOp) (rest : List StackOp) (s : StackState) :
    rollPickDepthOK (op :: rest) s ↔
      (∀ d, (op = .roll d ∨ op = .pick d) → s.stack.length ≥ d + 1) ∧
      (op = .rot → s.stack.length ≥ 3) ∧
      (∀ s', stepNonIf op s = .ok s' → rollPickDepthOK rest s') :=
  Iff.rfl

/-! ### F1 decidability for `rollPickDepthOK`

The Boolean check mirrors `wellTypedRun`'s recipe (collapse the
`∀ s', stepNonIf … → …` via a `match` on `stepNonIf`'s functional
result), plus a per-head case on whether the head op is a `.roll`/`.pick`.
Only the `.roll`/`.pick` arms impose a real depth check; every other op
is unconstrained at the head. -/

/-- True iff `op` is a `.roll d` or `.pick d` whose depth fits the
current stack. For every non-`.roll`/`.pick` head op the bound is
vacuously satisfied. -/
def rollPickHeadOK (op : StackOp) (s : StackState) : Bool :=
  match op with
  | .roll d => decide (s.stack.length ≥ d + 1)
  | .pick d => decide (s.stack.length ≥ d + 1)
  | .rot    => decide (s.stack.length ≥ 3)
  | _ => true

theorem rollPickHeadOK_iff (op : StackOp) (s : StackState) :
    rollPickHeadOK op s = true ↔
      ((∀ d, (op = .roll d ∨ op = .pick d) → s.stack.length ≥ d + 1) ∧
       (op = .rot → s.stack.length ≥ 3)) := by
  unfold rollPickHeadOK
  constructor
  · intro h
    refine ⟨?_, ?_⟩
    · intro d hOr
      cases hOr with
      | inl hEq =>
          subst hEq
          simp at h
          exact h
      | inr hEq =>
          subst hEq
          simp at h
          exact h
    · intro hEq
      subst hEq
      simp at h
      exact h
  · intro ⟨h, hR⟩
    cases op <;> simp
    case roll d => exact h d (Or.inl rfl)
    case pick d => exact h d (Or.inr rfl)
    case rot => exact hR rfl

def rollPickDepthOKBool : List StackOp → StackState → Bool
  | [], _ => true
  | op :: rest, s =>
      rollPickHeadOK op s &&
      (match stepNonIf op s with
       | .ok s' => rollPickDepthOKBool rest s'
       | .error _ => true)

theorem rollPickDepthOKBool_iff_rollPickDepthOK :
    ∀ (ops : List StackOp) (s : StackState),
      rollPickDepthOKBool ops s = true ↔ rollPickDepthOK ops s
  | [], _ => by simp [rollPickDepthOKBool, rollPickDepthOK]
  | op :: rest, s => by
    unfold rollPickDepthOKBool rollPickDepthOK
    constructor
    · intro h
      rw [Bool.and_eq_true] at h
      obtain ⟨hHead, hRest⟩ := h
      obtain ⟨hA, hR⟩ := (rollPickHeadOK_iff op s).mp hHead
      refine ⟨hA, hR, ?_⟩
      intro s' hStep
      have : rollPickDepthOKBool rest s' = true := by
        rw [hStep] at hRest; exact hRest
      exact (rollPickDepthOKBool_iff_rollPickDepthOK rest s').mp this
    · intro ⟨hHead, hHeadRot, hStep⟩
      rw [Bool.and_eq_true]
      refine ⟨(rollPickHeadOK_iff op s).mpr ⟨hHead, hHeadRot⟩, ?_⟩
      cases hRes : stepNonIf op s with
      | error _ => rfl
      | ok s' =>
          have := hStep s' hRes
          exact (rollPickDepthOKBool_iff_rollPickDepthOK rest s').mpr this

instance rollPickDepthOK_decidable (ops : List StackOp) (s : StackState) :
    Decidable (rollPickDepthOK ops s) :=
  decidable_of_iff (rollPickDepthOKBool ops s = true)
    (rollPickDepthOKBool_iff_rollPickDepthOK ops s)

/-- General `runOps` soundness of `applyRollPickFold` for `noIfOp`
inputs, under the `rollPickDepthOK` depth invariant. Both fired and
non-fired rewrites are covered: `rollPickRewriteOne_runOps_eq` discharges
the head op, and the per-constructor `runOps_cons_*_cong_typed` lemmas
thread the inductive hypothesis through the tail (the depth invariant on
the tail is exactly `rollPickDepthOK`'s second conjunct). -/
theorem applyRollPickFold_runOps_eq :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), rollPickDepthOK ops s →
        runOps (applyRollPickFold ops) s = runOps ops s := by
  intro ops
  induction ops with
  | nil => intro _ s _; rfl
  | cons op rest ih =>
    intro hNoIf s hDepth
    have hRestNoIf : noIfOp rest := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have hHeadDepth :
        ∀ d, (op = .roll d ∨ op = .pick d) → s.stack.length ≥ d + 1 :=
      (rollPickDepthOK_cons op rest s |>.mp hDepth).1
    have hTailDepth :
        ∀ s', stepNonIf op s = .ok s' → rollPickDepthOK rest s' :=
      (rollPickDepthOK_cons op rest s |>.mp hDepth).2.2
    -- Step 1: `applyRollPickFold (op :: rest) = rollPickRewriteOne op ++ applyRollPickFold rest`.
    show runOps (rollPickRewriteOne op ++ applyRollPickFold rest) s
       = runOps (op :: rest) s
    -- Step 2: the head rewrite preserves `runOps` (given the depth bound).
    rw [rollPickRewriteOne_runOps_eq op s (applyRollPickFold rest) hHeadDepth]
    -- Step 3: thread the IH through the tail with a per-constructor cong.
    -- The IH applies on the post-step state via `hTailDepth`.
    cases op with
    | push v =>
        exact runOps_cons_push_cong_typed v _ _ s
          (fun s' hStep => ih hRestNoIf s' (hTailDepth s' hStep))
    | dup =>
        exact runOps_cons_dup_cong_typed _ _ s
          (fun s' hStep => ih hRestNoIf s' (hTailDepth s' hStep))
    | swap =>
        exact runOps_cons_swap_cong_typed _ _ s
          (fun s' hStep => ih hRestNoIf s' (hTailDepth s' hStep))
    | drop =>
        exact runOps_cons_drop_cong_typed _ _ s
          (fun s' hStep => ih hRestNoIf s' (hTailDepth s' hStep))
    | nip =>
        exact runOps_cons_nip_cong_typed _ _ s
          (fun s' hStep => ih hRestNoIf s' (hTailDepth s' hStep))
    | over =>
        exact runOps_cons_over_cong_typed _ _ s
          (fun s' hStep => ih hRestNoIf s' (hTailDepth s' hStep))
    | rot =>
        exact runOps_cons_rot_cong_typed _ _ s
          (fun s' hStep => ih hRestNoIf s' (hTailDepth s' hStep))
    | tuck =>
        exact runOps_cons_tuck_cong_typed _ _ s
          (fun s' hStep => ih hRestNoIf s' (hTailDepth s' hStep))
    | roll d =>
        exact runOps_cons_roll_cong_typed d _ _ s
          (fun s' hStep => ih hRestNoIf s' (hTailDepth s' hStep))
    | pick d =>
        exact runOps_cons_pick_cong_typed d _ _ s
          (fun s' hStep => ih hRestNoIf s' (hTailDepth s' hStep))
    | pickStruct d =>
        exact runOps_cons_pickStruct_cong_typed d _ _ s
          (fun s' hStep => ih hRestNoIf s' (hTailDepth s' hStep))
    | opcode code =>
        exact runOps_cons_opcode_cong_typed code _ _ s
          (fun s' hStep => ih hRestNoIf s' (hTailDepth s' hStep))
    | placeholder i n =>
        exact runOps_cons_placeholder_cong_typed i n _ _ s
          (fun s' hStep => ih hRestNoIf s' (hTailDepth s' hStep))
    | pushCodesepIndex =>
        exact runOps_cons_pushCodesepIndex_cong_typed _ _ s
          (fun s' hStep => ih hRestNoIf s' (hTailDepth s' hStep))
    | rawBytes b =>
        exact runOps_cons_rawBytes_cong_typed b _ _ s
          (fun s' hStep => ih hRestNoIf s' (hTailDepth s' hStep))
    | ifOp thn els => exact absurd hNoIf (by simp [noIfOp])

/-- N-376: what one roll/pick rewrite does to the step, at a position where
the depth invariant holds. Either the op vanishes and its step is the
identity (`.roll 0`), or it becomes a single op whose step equals the
original's — and a `.rot` it becomes still has three items to work on. -/
private theorem rollPickRewriteOne_step (op : StackOp) (s : StackState)
    (hLen : ∀ d, (op = .roll d ∨ op = .pick d) → s.stack.length ≥ d + 1)
    (hRot : op = .rot → s.stack.length ≥ 3) :
    (rollPickRewriteOne op = [] ∧ stepNonIf op s = .ok s) ∨
    ∃ op', rollPickRewriteOne op = [op'] ∧ stepNonIf op' s = stepNonIf op s
      ∧ (op' = .rot → s.stack.length ≥ 3) := by
  cases op with
  | roll d =>
    match d, hLen with
    | 0, hLen =>
      have h1 : s.stack.length ≥ 1 := hLen 0 (Or.inl rfl)
      refine Or.inl ⟨rfl, ?_⟩
      show applyRoll s 0 = .ok s
      cases s with
      | mk stack altstack outputs props preimage =>
        cases stack with
        | nil => simp at h1
        | cons a tl => simp [applyRoll]
    | 1, hLen =>
      have h2 : s.stack.length ≥ 2 := hLen 1 (Or.inl rfl)
      refine Or.inr ⟨.swap, rfl, ?_, fun h => StackOp.noConfusion h⟩
      show applySwap s = applyRoll s 1
      cases s with
      | mk stack altstack outputs props preimage =>
        match stack with
        | [] => simp at h2
        | [_] => simp at h2
        | a :: b :: tl => simp [applySwap, applyRoll]
    | 2, hLen =>
      have h3 : s.stack.length ≥ 3 := hLen 2 (Or.inl rfl)
      refine Or.inr ⟨.rot, rfl, ?_, fun _ => h3⟩
      show applyRot s = applyRoll s 2
      cases s with
      | mk stack altstack outputs props preimage =>
        match stack with
        | [] => simp at h3
        | [_] => simp at h3
        | [_, _] => simp at h3
        | a :: b :: c :: tl => simp [applyRot, applyRoll]
    | (d + 3), _ =>
      exact Or.inr ⟨.roll (d + 3), rfl, rfl, fun h => StackOp.noConfusion h⟩
  | pick d =>
    match d, hLen with
    | 0, hLen =>
      have h1 : s.stack.length ≥ 1 := hLen 0 (Or.inr rfl)
      refine Or.inr ⟨.dup, rfl, ?_, fun h => StackOp.noConfusion h⟩
      show applyDup s = applyPick s 0
      cases s with
      | mk stack altstack outputs props preimage =>
        cases stack with
        | nil => simp at h1
        | cons a tl => simp [applyDup, applyPick, StackState.push]
    | 1, hLen =>
      have h2 : s.stack.length ≥ 2 := hLen 1 (Or.inr rfl)
      refine Or.inr ⟨.over, rfl, ?_, fun h => StackOp.noConfusion h⟩
      show applyOver s = applyPick s 1
      cases s with
      | mk stack altstack outputs props preimage =>
        match stack with
        | [] => simp at h2
        | [_] => simp at h2
        | a :: b :: tl => simp [applyOver, applyPick, StackState.push]
    | (d + 2), _ =>
      exact Or.inr ⟨.pick (d + 2), rfl, rfl, fun h => StackOp.noConfusion h⟩
  | push v => exact Or.inr ⟨_, rfl, rfl, hRot⟩
  | dup => exact Or.inr ⟨_, rfl, rfl, hRot⟩
  | swap => exact Or.inr ⟨_, rfl, rfl, hRot⟩
  | drop => exact Or.inr ⟨_, rfl, rfl, hRot⟩
  | nip => exact Or.inr ⟨_, rfl, rfl, hRot⟩
  | over => exact Or.inr ⟨_, rfl, rfl, hRot⟩
  | rot => exact Or.inr ⟨_, rfl, rfl, hRot⟩
  | tuck => exact Or.inr ⟨_, rfl, rfl, hRot⟩
  | pickStruct d => exact Or.inr ⟨_, rfl, rfl, hRot⟩
  | opcode code => exact Or.inr ⟨_, rfl, rfl, hRot⟩
  | placeholder i n => exact Or.inr ⟨_, rfl, rfl, hRot⟩
  | pushCodesepIndex => exact Or.inr ⟨_, rfl, rfl, hRot⟩
  | rawBytes b => exact Or.inr ⟨_, rfl, rfl, hRot⟩
  | ifOp thn els => exact Or.inr ⟨_, rfl, rfl, hRot⟩

/-- N-376: the roll/pick fold carries the depth invariant over to the rot
invariant `applyRot3Elim` needs. Every `.rot` in the folded list is either
an input `.rot` (three deep by `rollPickDepthOK`) or a folded `.roll 2`
(three deep by its own bound), and the fold leaves every intermediate
state unchanged. -/
theorem applyRollPickFold_rotDepthOK :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), rollPickDepthOK ops s →
        rotDepthOK (applyRollPickFold ops) s := by
  intro ops
  induction ops with
  | nil => intro _ s _; exact True.intro
  | cons op rest ih =>
    intro hNoIf s hDepth
    have hRestNoIf : noIfOp rest := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    obtain ⟨hLen, hRot, hTail⟩ := (rollPickDepthOK_cons op rest s).mp hDepth
    show rotDepthOK (rollPickRewriteOne op ++ applyRollPickFold rest) s
    rcases rollPickRewriteOne_step op s hLen hRot with ⟨hEq, hStep⟩ | ⟨op', hEq, hStep, hR'⟩
    · rw [hEq, List.nil_append]
      exact ih hRestNoIf s (hTail s hStep)
    · rw [hEq]
      exact ⟨hR', fun s' hs => ih hRestNoIf s' (hTail s' (hStep ▸ hs))⟩

/-- General `runOps` soundness of `peepholeRollPickFold` for `noIfOp`
inputs, under the `rollPickDepthOK` depth invariant. On `noIfOp` lists
`rollPickListTRgo` is the identity and `rollPickFixpointFlat` is
`applyRollPickFold`, so this reduces directly to
`applyRollPickFold_runOps_eq`.

This is strictly more general than
`peepholeRollPickFold_runOps_eq_of_noIfOp_flatNoop` for inputs that
DO contain foldable roll/pick heads — that theorem only covers the
identity case where no head fires. The two are kept side-by-side: the
`flatNoop` variant needs no depth precondition (the pass is literally
the identity), while this one carries the genuine `rollPickDepthOK`
structural invariant required when a head actually folds. -/
theorem peepholeRollPickFold_runOps_eq
    (ops : List StackOp) (s : StackState) (hNoIf : noIfOp ops)
    (hDepth : rollPickDepthOK ops s) :
    runOps (peepholeRollPickFold ops) s = runOps ops s := by
  unfold peepholeRollPickFold
  rw [rollPickListTRgo_nil_acc_of_noIfOp ops hNoIf]
  show runOps (rollPickFixpointFlat 64 ops) s = runOps ops s
  unfold rollPickFixpointFlat
  rw [rot3Elim_pass_sound _ (applyRollPickFold_preserves_noIfOp ops hNoIf) s
        (applyRollPickFold_rotDepthOK ops hNoIf s hDepth)]
  exact applyRollPickFold_runOps_eq ops hNoIf s hDepth


end Peephole
end RunarVerification.Stack
