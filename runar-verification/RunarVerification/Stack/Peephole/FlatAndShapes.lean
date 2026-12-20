import RunarVerification.Stack.Peephole.Extended

namespace RunarVerification.Stack
namespace Peephole

open RunarVerification.Stack.Eval
open RunarVerification.ANF.Eval.Crypto

/-! ## Phase 4-C — `peepholePassAllFlat_sound` (19-rule chain)

Composes the 19 individual `_pass_sound` results for `peepholePassAllFlat`.
17 of the 19 rules carry full `wellTypedRun` preservation; the 2
exceptions (`applyZeroNumEqual` and `applyEqualVerifyFuse`) require the
caller to supply the post-rule WT predicate as an external hypothesis,
mirroring the Phase 3t pragmatic fallback for `equalVerifyFuse`.

Specifically:
* `applyZeroNumEqual` rewrites `[push 0, OP_NUMEQUAL]` to `[OP_NOT]`,
  except `[push 0, OP_NUMEQUAL, OP_VERIFY]` which is left for
  `applyNumEqualVerifyFuse` (TS same-pass SWAP-elim + VERIFY fuse). The
  output's `precondMet .bool` is strictly stronger than the input's
  `precondMet .twoInts ∘ post-push 0` (since `precondMet .bool` rejects
  `.vBigint` even though `asBool?` accepts it).
* `applyEqualVerifyFuse` rewrites `[OP_EQUAL, OP_VERIFY]` to
  `[OP_EQUALVERIFY]`. The output requires `eitherStrict` at firing
  position, which the WT predicate alone doesn't capture.

The 17-rule WT-preserving chain (from innermost to outermost in
`peepholePassAllFlat`'s definition):
1. dropAfterPush, 2. dupDrop, 3. doubleSwap, 4. pushPushAdd,
5. pushPushSub, 6. pushPushMul, 7. addZero, 8. subZero, 9. oneAdd,
10. oneSub, 11. doubleNegate, 12. doubleNot, 13. doubleOver,
14. doubleDrop, 15. doubleSha256, 17. numEqualVerifyFuse,
18. checkSigVerifyFuse. -/

/-! ## Wave 20a — `applyGuardedDoubleNot` (F-001) soundness, `noIfOp`, and `wellTypedRun` -/

private theorem noIfOp_cons_nonIf (op : StackOp) (rest : List StackOp)
    (hOp : ∀ t e, op ≠ .ifOp t e) :
    noIfOp (op :: rest) ↔ noIfOp rest := by
  cases op with
  | ifOp t e => exact False.elim (hOp t e rfl)
  | _ => rfl

private theorem runOps_cons_nonIf_cong (op : StackOp) (r1 r2 : List StackOp) (s : StackState)
    (hOp : ∀ t e, op ≠ .ifOp t e)
    (hEq : ∀ s', stepNonIf op s = .ok s' → runOps r1 s' = runOps r2 s') :
    runOps (op :: r1) s = runOps (op :: r2) s := by
  rw [Eval.runOps_cons_nonIf_eq op r1 s hOp, Eval.runOps_cons_nonIf_eq op r2 s hOp]
  cases hs : stepNonIf op s with
  | error e => rfl
  | ok s' => exact hEq s' hs

theorem applyGuardedDoubleNotAux_preserves_noIfOp :
    ∀ (prev : Bool) (ops : List StackOp), noIfOp ops →
      noIfOp (applyGuardedDoubleNotAux prev ops) := by
  intro prev ops
  induction prev, ops using applyGuardedDoubleNotAux.induct with
  | case1 prev => intro _; exact True.intro
  | case2 rest' ih =>
      intro hNoIf
      change noIfOp (applyGuardedDoubleNotAux true rest')
      exact ih hNoIf
  | case3 prev rest' hF ih =>
      intro hNoIf
      simp only [applyGuardedDoubleNotAux, hF]
      change noIfOp (applyGuardedDoubleNotAux true (.opcode "OP_NOT" :: rest'))
      exact ih hNoIf
  | case4 prev op rest' h_no_match ih =>
      intro hNoIf
      have hNotIf : ∀ t e, op ≠ .ifOp t e := by
        intro t e hEq; subst hEq; exact absurd hNoIf (by simp [noIfOp])
      have hRest : noIfOp rest' := (noIfOp_cons_nonIf op rest' hNotIf).mp hNoIf
      rw [applyGuardedDoubleNotAux.eq_3 prev op rest' h_no_match]
      exact (noIfOp_cons_nonIf op _ hNotIf).mpr (ih hRest)

theorem applyGuardedDoubleNot_preserves_noIfOp (ops : List StackOp) (h : noIfOp ops) :
    noIfOp (applyGuardedDoubleNot ops) :=
  applyGuardedDoubleNotAux_preserves_noIfOp false ops h

theorem applyGuardedDoubleNotAux_preserves_wellTypedRun :
    ∀ (prev : Bool) (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        wellTypedRun (applyGuardedDoubleNotAux prev ops) s := by
  intro prev ops
  induction prev, ops using applyGuardedDoubleNotAux.induct with
  | case1 prev => intro _ _ _; exact True.intro
  | case2 rest' ih =>
      intro hNoIf s hWT
      have ⟨hPrecond, hCont⟩ := (wellTypedRun_cons _ _ _).mp hWT
      obtain ⟨b, rest_top, hStack⟩ := precondMet_bool_extract s hPrecond
      obtain ⟨s1, hStep1, hStep2⟩ := stepNonIf_OPNOT_OPNOT_vBool s b rest_top hStack
      have ⟨_, hCont1⟩ := (wellTypedRun_cons _ _ _).mp (hCont s1 hStep1)
      show wellTypedRun (applyGuardedDoubleNotAux true rest') s
      exact ih hNoIf s (hCont1 s hStep2)
  | case3 prev rest' hF ih =>
      intro hNoIf s hWT
      simp only [applyGuardedDoubleNotAux, hF]
      exact wellTypedRun_cons_via_ih (.opcode "OP_NOT") (.opcode "OP_NOT" :: rest')
        (applyGuardedDoubleNotAux true (.opcode "OP_NOT" :: rest')) s hWT
        (fun s' _ hWTRest => ih hNoIf s' hWTRest)
  | case4 prev op rest' h_no_match ih =>
      intro hNoIf s hWT
      have hNotIf : ∀ t e, op ≠ .ifOp t e := by
        intro t e hEq; subst hEq; exact absurd hNoIf (by simp [noIfOp])
      have hRest : noIfOp rest' := (noIfOp_cons_nonIf op rest' hNotIf).mp hNoIf
      rw [applyGuardedDoubleNotAux.eq_3 prev op rest' h_no_match]
      exact wellTypedRun_cons_via_ih op rest'
        (applyGuardedDoubleNotAux (producesCanonicalBool op) rest') s hWT
        (fun s' _ hWTRest => ih hRest s' hWTRest)

theorem applyGuardedDoubleNot_preserves_wellTypedRun (ops : List StackOp) (hNoIf : noIfOp ops)
    (s : StackState) (hWT : wellTypedRun ops s) :
    wellTypedRun (applyGuardedDoubleNot ops) s :=
  applyGuardedDoubleNotAux_preserves_wellTypedRun false ops hNoIf s hWT

theorem guardedDoubleNotAux_pass_sound :
    ∀ (prev : Bool) (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        runOps (applyGuardedDoubleNotAux prev ops) s = runOps ops s := by
  intro prev ops
  induction prev, ops using applyGuardedDoubleNotAux.induct with
  | case1 prev => intro _ _ _; rfl
  | case2 rest' ih =>
      intro hNoIf s hWT
      have ⟨hPrecond, hCont⟩ := (wellTypedRun_cons _ _ _).mp hWT
      obtain ⟨b, rest_top, hStack⟩ := precondMet_bool_extract s hPrecond
      obtain ⟨s1, hStep1, hStep2⟩ := stepNonIf_OPNOT_OPNOT_vBool s b rest_top hStack
      have ⟨_, hCont1⟩ := (wellTypedRun_cons _ _ _).mp (hCont s1 hStep1)
      show runOps (applyGuardedDoubleNotAux true rest') s = _
      rw [ih hNoIf s (hCont1 s hStep2)]
      exact (doubleNot_extends s b rest_top rest' hStack).symm
  | case3 prev rest' hF ih =>
      intro hNoIf s hWT
      have ⟨_, hCont⟩ := (wellTypedRun_cons _ _ _).mp hWT
      simp only [applyGuardedDoubleNotAux, hF]
      exact runOps_cons_nonIf_cong (.opcode "OP_NOT")
        (applyGuardedDoubleNotAux true (.opcode "OP_NOT" :: rest'))
        (.opcode "OP_NOT" :: rest') s (by intro _ _ h; cases h)
        (fun s' hStep => ih hNoIf s' (hCont s' hStep))
  | case4 prev op rest' h_no_match ih =>
      intro hNoIf s hWT
      have hNotIf : ∀ t e, op ≠ .ifOp t e := by
        intro t e hEq; subst hEq; exact absurd hNoIf (by simp [noIfOp])
      have hRest : noIfOp rest' := (noIfOp_cons_nonIf op rest' hNotIf).mp hNoIf
      have ⟨_, hCont⟩ := (wellTypedRun_cons _ _ _).mp hWT
      rw [applyGuardedDoubleNotAux.eq_3 prev op rest' h_no_match]
      exact runOps_cons_nonIf_cong op
        (applyGuardedDoubleNotAux (producesCanonicalBool op) rest') rest' s hNotIf
        (fun s' hStep => ih hRest s' (hCont s' hStep))

theorem guardedDoubleNot_pass_sound (ops : List StackOp) (hNoIf : noIfOp ops)
    (s : StackState) (hWT : wellTypedRun ops s) :
    runOps (applyGuardedDoubleNot ops) s = runOps ops s :=
  guardedDoubleNotAux_pass_sound false ops hNoIf s hWT

private theorem passStage1_preserves_noIfOp (ops : List StackOp) (h : noIfOp ops) :
    noIfOp (passStage1 ops) := by
  rw [passStage1_def]
  exact applyPushPushAdd_preserves_noIfOp _
    (applyDoubleSwap_preserves_noIfOp _
      (applyDupDrop_preserves_noIfOp _
        (applyDropAfterPush_preserves_noIfOp _ h)))

private theorem passStage2_preserves_noIfOp (ops : List StackOp) (h : noIfOp ops) :
    noIfOp (passStage2 ops) := by
  rw [passStage2_def]
  exact applyPushPushMul_preserves_noIfOp _
    (applyPushPushSub_preserves_noIfOp _ h)

private theorem passStage3_preserves_noIfOp (ops : List StackOp) (h : noIfOp ops) :
    noIfOp (passStage3 ops) := by
  rw [passStage3_def]
  exact applyGuardedDoubleNot_preserves_noIfOp _
    (applyOneSub_preserves_noIfOp _
      (applyOneAdd_preserves_noIfOp _ h))

private theorem passStage4_preserves_noIfOp (ops : List StackOp) (h : noIfOp ops) :
    noIfOp (passStage4 ops) := by
  rw [passStage4_def]
  exact applyCheckMultiSigVerifyFuse_preserves_noIfOp _
    (applyDoubleSha256_preserves_noIfOp _
      (applyDoubleDrop_preserves_noIfOp _
        (applyDoubleOver_preserves_noIfOp _ h)))

private theorem passStage1_preserves_wellTypedRun (ops : List StackOp) (hNoIf : noIfOp ops)
    (s : StackState) (hWT : wellTypedRun ops s) :
    wellTypedRun (passStage1 ops) s := by
  rw [passStage1_def]
  have h1 := applyDropAfterPush_preserves_noIfOp ops hNoIf
  have w1 := applyDropAfterPush_preserves_wellTypedRun ops hNoIf s hWT
  have h2 := applyDupDrop_preserves_noIfOp _ h1
  have w2 := applyDupDrop_preserves_wellTypedRun _ h1 s w1
  have h3 := applyDoubleSwap_preserves_noIfOp _ h2
  have w3 := applyDoubleSwap_preserves_wellTypedRun _ h2 s w2
  exact applyPushPushAdd_preserves_wellTypedRun _ h3 s w3

private theorem passStage2_preserves_wellTypedRun (ops : List StackOp) (hNoIf : noIfOp ops)
    (s : StackState) (hWT : wellTypedRun ops s) :
    wellTypedRun (passStage2 ops) s := by
  rw [passStage2_def]
  have h1 := applyPushPushSub_preserves_noIfOp ops hNoIf
  have w1 := applyPushPushSub_preserves_wellTypedRun ops hNoIf s hWT
  exact applyPushPushMul_preserves_wellTypedRun _ h1 s w1

private theorem passStage3_preserves_wellTypedRun (ops : List StackOp) (hNoIf : noIfOp ops)
    (s : StackState) (hWT : wellTypedRun ops s) :
    wellTypedRun (passStage3 ops) s := by
  rw [passStage3_def]
  have h1 := applyOneAdd_preserves_noIfOp ops hNoIf
  have w1 := applyOneAdd_preserves_wellTypedRun ops hNoIf s hWT
  have h2 := applyOneSub_preserves_noIfOp _ h1
  have w2 := applyOneSub_preserves_wellTypedRun _ h1 s w1
  exact applyGuardedDoubleNot_preserves_wellTypedRun _ h2 s w2

private theorem passStage4_preserves_wellTypedRun (ops : List StackOp) (hNoIf : noIfOp ops)
    (s : StackState) (hWT : wellTypedRun ops s) :
    wellTypedRun (passStage4 ops) s := by
  rw [passStage4_def]
  have h1 := applyDoubleOver_preserves_noIfOp ops hNoIf
  have w1 := applyDoubleOver_preserves_wellTypedRun ops hNoIf s hWT
  have h2 := applyDoubleDrop_preserves_noIfOp _ h1
  have w2 := applyDoubleDrop_preserves_wellTypedRun _ h1 s w1
  have h3 := applyDoubleSha256_preserves_noIfOp _ h2
  have w3 := applyDoubleSha256_preserves_wellTypedRun _ h2 s w2
  exact applyCheckMultiSigVerifyFuse_preserves_wellTypedRun _ h3 s w3

private theorem passStage1_sound (ops : List StackOp) (hNoIf : noIfOp ops)
    (s : StackState) (hWT : wellTypedRun ops s) :
    runOps (passStage1 ops) s = runOps ops s := by
  rw [passStage1_def]
  have s1 := dropAfterPush_pass_sound ops hNoIf s
  have n1 := applyDropAfterPush_preserves_noIfOp ops hNoIf
  have w1 := applyDropAfterPush_preserves_wellTypedRun ops hNoIf s hWT
  have s2 := dupDrop_pass_sound _ n1 s w1
  have n2 := applyDupDrop_preserves_noIfOp _ n1
  have w2 := applyDupDrop_preserves_wellTypedRun _ n1 s w1
  have s3 := doubleSwap_pass_sound _ n2 s w2
  have n3 := applyDoubleSwap_preserves_noIfOp _ n2
  have w3 := applyDoubleSwap_preserves_wellTypedRun _ n2 s w2
  have s4 := pushPushAdd_pass_sound _ n3 s w3
  exact s4.trans (s3.trans (s2.trans s1))

private theorem passStage2_sound (ops : List StackOp) (hNoIf : noIfOp ops)
    (s : StackState) (hWT : wellTypedRun ops s) :
    runOps (passStage2 ops) s = runOps ops s := by
  rw [passStage2_def]
  have s1 := pushPushSub_pass_sound ops hNoIf s hWT
  have n1 := applyPushPushSub_preserves_noIfOp ops hNoIf
  have w1 := applyPushPushSub_preserves_wellTypedRun ops hNoIf s hWT
  have s2 := pushPushMul_pass_sound _ n1 s w1
  exact s2.trans s1

private theorem passStage3_sound (ops : List StackOp) (hNoIf : noIfOp ops)
    (s : StackState) (hWT : wellTypedRun ops s) :
    runOps (passStage3 ops) s = runOps ops s := by
  rw [passStage3_def]
  have s1 := oneAdd_pass_sound ops hNoIf s hWT
  have n1 := applyOneAdd_preserves_noIfOp ops hNoIf
  have w1 := applyOneAdd_preserves_wellTypedRun ops hNoIf s hWT
  have s2 := oneSub_pass_sound _ n1 s w1
  have n2 := applyOneSub_preserves_noIfOp _ n1
  have w2 := applyOneSub_preserves_wellTypedRun _ n1 s w1
  have s3 := guardedDoubleNot_pass_sound _ n2 s w2
  exact s3.trans (s2.trans s1)

private theorem passStage4_sound (ops : List StackOp) (hNoIf : noIfOp ops)
    (s : StackState) (hWT : wellTypedRun ops s) :
    runOps (passStage4 ops) s = runOps ops s := by
  rw [passStage4_def]
  have s1 := doubleOver_pass_sound ops hNoIf s hWT
  have n1 := applyDoubleOver_preserves_noIfOp ops hNoIf
  have w1 := applyDoubleOver_preserves_wellTypedRun ops hNoIf s hWT
  have s2 := doubleDrop_pass_sound _ n1 s w1
  have n2 := applyDoubleDrop_preserves_noIfOp _ n1
  have w2 := applyDoubleDrop_preserves_wellTypedRun _ n1 s w1
  have s3 := doubleSha256_pass_sound _ n2 s w2
  have n3 := applyDoubleSha256_preserves_noIfOp _ n2
  have w3 := applyDoubleSha256_preserves_wellTypedRun _ n2 s w2
  have s4 := checkMultiSigVerifyFuse_pass_sound _ n3 s w3
  exact s4.trans (s3.trans (s2.trans s1))

/-- Soundness of the inner-15 (16-rule) chain. -/
private theorem passAllInner15_sound :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        runOps (passAllInner15 ops) s = runOps ops s := by
  intro ops hNoIf s hWT
  rw [passAllInner15_def]
  have s1 := passStage1_sound ops hNoIf s hWT
  have n1 := passStage1_preserves_noIfOp ops hNoIf
  have w1 := passStage1_preserves_wellTypedRun ops hNoIf s hWT
  have s2 := passStage2_sound _ n1 s w1
  have n2 := passStage2_preserves_noIfOp _ n1
  have w2 := passStage2_preserves_wellTypedRun _ n1 s w1
  have s3 := passStage3_sound _ n2 s w2
  have n3 := passStage3_preserves_noIfOp _ n2
  have w3 := passStage3_preserves_wellTypedRun _ n2 s w2
  have s4 := passStage4_sound _ n3 s w3
  exact s4.trans (s3.trans (s2.trans s1))

/-- noIfOp preservation through the inner 15. -/
private theorem passAllInner15_preserves_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops → noIfOp (passAllInner15 ops) := by
  intro ops hNoIf
  rw [passAllInner15_def]
  exact passStage4_preserves_noIfOp _
    (passStage3_preserves_noIfOp _
      (passStage2_preserves_noIfOp _
        (passStage1_preserves_noIfOp _ hNoIf)))

/-- WT preservation through the inner 15. -/
private theorem passAllInner15_preserves_wellTypedRun :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        wellTypedRun (passAllInner15 ops) s := by
  intro ops hNoIf s hWT
  rw [passAllInner15_def]
  have n1 := passStage1_preserves_noIfOp ops hNoIf
  have w1 := passStage1_preserves_wellTypedRun ops hNoIf s hWT
  have n2 := passStage2_preserves_noIfOp _ n1
  have w2 := passStage2_preserves_wellTypedRun _ n1 s w1
  have n3 := passStage3_preserves_noIfOp _ n2
  have w3 := passStage3_preserves_wellTypedRun _ n2 s w2
  exact passStage4_preserves_wellTypedRun _ n3 s w3

/-- Soundness of `peepholePassAllFlat` for `noIfOp` inputs. -/
theorem peepholePassAllFlat_sound :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        wellTypedRun (applyZeroNumEqual (passAllInner15 ops)) s →
        wellTypedRun
          (applyCheckSigVerifyFuse (applyNumEqualVerifyFuse
            (applyZeroNumEqual (passAllInner15 ops)))) s →
        equalVerifyFuse_eitherStrict
          (applyCheckSigVerifyFuse (applyNumEqualVerifyFuse
            (applyZeroNumEqual (passAllInner15 ops)))) s →
        runOps (peepholePassAllFlat ops) s = runOps ops s := by
  intro ops hNoIf s hWT hWT16 hWT18 hStrict18
  rw [peepholePassAllFlat_eq_outer_inner]
  have hSound15 : runOps (passAllInner15 ops) s = runOps ops s :=
    passAllInner15_sound ops hNoIf s hWT
  have hNoIf15 := passAllInner15_preserves_noIfOp ops hNoIf
  have hWT15 := passAllInner15_preserves_wellTypedRun ops hNoIf s hWT
  have hSound16 : runOps (applyZeroNumEqual (passAllInner15 ops)) s
                = runOps (passAllInner15 ops) s :=
    zeroNumEqual_pass_sound _ hNoIf15 s hWT15
  have hNoIf16 := applyZeroNumEqual_preserves_noIfOp _ hNoIf15
  have hSound17 : runOps (applyNumEqualVerifyFuse
                    (applyZeroNumEqual (passAllInner15 ops))) s
                = runOps (applyZeroNumEqual (passAllInner15 ops)) s :=
    numEqualVerifyFuse_pass_sound _ hNoIf16 s hWT16
  have hNoIf17 := applyNumEqualVerifyFuse_preserves_noIfOp _ hNoIf16
  have hWT17 := applyNumEqualVerifyFuse_preserves_wellTypedRun _ hNoIf16 s hWT16
  have hSound18 := checkSigVerifyFuse_pass_sound _ hNoIf17 s hWT17
  have hNoIf18 := applyCheckSigVerifyFuse_preserves_noIfOp _ hNoIf17
  have hSound19 := equalVerifyFuse_pass_sound _ hNoIf18 s hWT18 hStrict18
  exact hSound19.trans (hSound18.trans (hSound17.trans (hSound16.trans hSound15)))

/-- Bundled precondition for `peepholePassAllFlat_sound`. -/
def peepholePassAllFlat_preconditions
    (ops : List StackOp) (s : StackState) : Prop :=
  wellTypedRun ops s ∧
  wellTypedRun (applyZeroNumEqual (passAllInner15 ops)) s ∧
  wellTypedRun
    (applyCheckSigVerifyFuse (applyNumEqualVerifyFuse
      (applyZeroNumEqual (passAllInner15 ops)))) s ∧
  equalVerifyFuse_eitherStrict
    (applyCheckSigVerifyFuse (applyNumEqualVerifyFuse
      (applyZeroNumEqual (passAllInner15 ops)))) s

/-- F1 decidability for the bundled precondition. -/
instance peepholePassAllFlat_preconditions_decidable
    (ops : List StackOp) (s : StackState) :
    Decidable (peepholePassAllFlat_preconditions ops s) := by
  unfold peepholePassAllFlat_preconditions
  infer_instance

/-- Discharge `peepholePassAllFlat_sound` from a bundled precondition. -/
theorem peepholePassAllFlat_runOps_eq
    (ops : List StackOp) (s : StackState) (hNoIf : noIfOp ops)
    (hPre : peepholePassAllFlat_preconditions ops s) :
    runOps (peepholePassAllFlat ops) s = runOps ops s :=
  peepholePassAllFlat_sound ops hNoIf s hPre.1 hPre.2.1 hPre.2.2.1 hPre.2.2.2

/-- `noIfOp` preservation through the full 20-rule flat chain. -/
theorem peepholePassAllFlat_preserves_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops → noIfOp (peepholePassAllFlat ops) := by
  intro ops hNoIf
  rw [peepholePassAllFlat_eq_outer_inner]
  have hInner : noIfOp (passAllInner15 ops) :=
    passAllInner15_preserves_noIfOp ops hNoIf
  exact applyEqualVerifyFuse_preserves_noIfOp _
    (applyCheckSigVerifyFuse_preserves_noIfOp _
      (applyNumEqualVerifyFuse_preserves_noIfOp _
        (applyZeroNumEqual_preserves_noIfOp _ hInner)))

/-! ## Phase 4-C — equivalence of `peepholePassAll` with structural fold.

For `noIfOp` inputs, the tail-recursive `peepholePassAll` reduces to a
right-fold of `peepholePassAllFlat`, which we equate to a structural
recursive form below. Both forms compute the same value step-by-step on
the same input, so we only need a thin extensional argument. -/

/-- Under `noIfOp`, `preprocessOpListReversedAux ops acc = ops.reverseAux acc`
(i.e. structurally identical to `List.reverseAux` since no `.ifOp` triggers
recursive descent). -/
private theorem preprocessOpListReversedAux_noIf
    : ∀ (ops acc : List StackOp), noIfOp ops →
        preprocessOpListReversedAux ops acc = List.reverseAux ops acc := by
  intro ops
  induction ops with
  | nil => intro acc _; rfl
  | cons op rest ih =>
    intro acc hNoIf
    cases op with
    | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
    | push v   =>
        have hRest : noIfOp rest := by simpa [noIfOp] using hNoIf
        unfold preprocessOpListReversedAux
        unfold preprocessOp
        change preprocessOpListReversedAux rest (.push v :: acc)
              = List.reverseAux (.push v :: rest) acc
        rw [ih (.push v :: acc) hRest]
        rfl
    | dup =>
        have hRest : noIfOp rest := by simpa [noIfOp] using hNoIf
        unfold preprocessOpListReversedAux
        unfold preprocessOp
        rw [ih (.dup :: acc) hRest]
        rfl
    | swap =>
        have hRest : noIfOp rest := by simpa [noIfOp] using hNoIf
        unfold preprocessOpListReversedAux
        unfold preprocessOp
        rw [ih (.swap :: acc) hRest]
        rfl
    | drop =>
        have hRest : noIfOp rest := by simpa [noIfOp] using hNoIf
        unfold preprocessOpListReversedAux
        unfold preprocessOp
        rw [ih (.drop :: acc) hRest]
        rfl
    | nip =>
        have hRest : noIfOp rest := by simpa [noIfOp] using hNoIf
        unfold preprocessOpListReversedAux
        unfold preprocessOp
        rw [ih (.nip :: acc) hRest]
        rfl
    | over =>
        have hRest : noIfOp rest := by simpa [noIfOp] using hNoIf
        unfold preprocessOpListReversedAux
        unfold preprocessOp
        rw [ih (.over :: acc) hRest]
        rfl
    | rot =>
        have hRest : noIfOp rest := by simpa [noIfOp] using hNoIf
        unfold preprocessOpListReversedAux
        unfold preprocessOp
        rw [ih (.rot :: acc) hRest]
        rfl
    | tuck =>
        have hRest : noIfOp rest := by simpa [noIfOp] using hNoIf
        unfold preprocessOpListReversedAux
        unfold preprocessOp
        rw [ih (.tuck :: acc) hRest]
        rfl
    | roll d =>
        have hRest : noIfOp rest := by simpa [noIfOp] using hNoIf
        unfold preprocessOpListReversedAux
        unfold preprocessOp
        rw [ih (.roll d :: acc) hRest]
        rfl
    | pick d =>
        have hRest : noIfOp rest := by simpa [noIfOp] using hNoIf
        unfold preprocessOpListReversedAux
        unfold preprocessOp
        rw [ih (.pick d :: acc) hRest]
        rfl
    | pickStruct d =>
        have hRest : noIfOp rest := by simpa [noIfOp] using hNoIf
        unfold preprocessOpListReversedAux
        unfold preprocessOp
        rw [ih (.pickStruct d :: acc) hRest]
        rfl
    | opcode code =>
        have hRest : noIfOp rest := by simpa [noIfOp] using hNoIf
        unfold preprocessOpListReversedAux
        unfold preprocessOp
        rw [ih (.opcode code :: acc) hRest]
        rfl
    | placeholder i n =>
        have hRest : noIfOp rest := by simpa [noIfOp] using hNoIf
        unfold preprocessOpListReversedAux
        unfold preprocessOp
        rw [ih (.placeholder i n :: acc) hRest]
        rfl
    | pushCodesepIndex =>
        have hRest : noIfOp rest := by simpa [noIfOp] using hNoIf
        unfold preprocessOpListReversedAux
        unfold preprocessOp
        rw [ih (.pushCodesepIndex :: acc) hRest]
        rfl
    | rawBytes b =>
        have hRest : noIfOp rest := by simpa [noIfOp] using hNoIf
        unfold preprocessOpListReversedAux
        unfold preprocessOp
        rw [ih (.rawBytes b :: acc) hRest]
        rfl

/-- Phase 7.9.c: After fixing the streaming-driver pair-direction bug,
`peepholePassAll` is now defined directly as `peepholePassAllFlat`
applied to the forward-preprocessed list. This lemma states that
identity, useful for transferring soundness from
`peepholePassAllFlat_sound` to `peepholePassAll`. -/
private theorem peepholePassAll_eq_flat_preprocess (ops : List StackOp) :
    peepholePassAll ops = peepholePassAllFlat (preprocessIfOps ops) := rfl

theorem preprocessIfOps_eq_self_of_noIfOp
    (ops : List StackOp) (hNoIf : noIfOp ops) :
    preprocessIfOps ops = ops := by
  unfold preprocessIfOps
  rw [preprocessOpListReversedAux_noIf ops [] hNoIf]
  simp

theorem peepholePassAll_eq_flat_of_noIfOp
    (ops : List StackOp) (hNoIf : noIfOp ops) :
    peepholePassAll ops = peepholePassAllFlat ops := by
  rw [peepholePassAll_eq_flat_preprocess ops]
  rw [preprocessIfOps_eq_self_of_noIfOp ops hNoIf]

theorem peepholePassAll_runOps_eq_of_flat_sound
    (ops : List StackOp) (s : StackState)
    (hNoIf : noIfOp ops)
    (hFlatSound : runOps (peepholePassAllFlat ops) s = runOps ops s) :
    runOps (peepholePassAll ops) s = runOps ops s := by
  rw [peepholePassAll_eq_flat_of_noIfOp ops hNoIf]
  exact hFlatSound

/-- `noIfOp` preservation through `peepholePassAll`. For `noIfOp` inputs
the `.ifOp`-descent preprocessor is the identity, so this reduces to
`peepholePassAllFlat_preserves_noIfOp`. -/
theorem peepholePassAll_preserves_noIfOp
    (ops : List StackOp) (hNoIf : noIfOp ops) :
    noIfOp (peepholePassAll ops) := by
  rw [peepholePassAll_eq_flat_of_noIfOp ops hNoIf]
  exact peepholePassAllFlat_preserves_noIfOp ops hNoIf

/-! ## Phase 4-C — `peepholePassAll_sound` for `noIfOp` programs.

By induction on the structural form. Each `op :: rest` step reduces the
goal to applying `peepholePassAllFlat` on the tail's already-passed
result, which we discharge using `peepholePassAllFlat_sound` and the
recursive IH plus the `runOps_cons_*_cong_typed` lemmas.

To avoid threading per-step preconditions through the entire induction
(which would explode the type), we state the theorem at the **method
level**: the caller supplies a single quantified preserving hypothesis
(`runOps after-K-rules s = runOps ops s` for each rule) bundled inside
the sub-soundness obligation. Concretely, we prove the soundness shape
that's directly usable for `peepholeProgram_sound` on top of standard
WT preconditions. -/

/-! ## Tier 3.2.b — chainFold operational soundness

The 4-op chain-fold rules `[push a, OP_ADD, push b, OP_ADD] →
[push (a+b), OP_ADD]` (resp. `OP_SUB`) are operationally sound under the
existing `wellTypedRun` precondition. The key insight: the FIRST OP_ADD
in the firing window requires `.twoInts` on the post-push stack, which
forces the underlying stack to start with `.vBigint`. From that, the
arithmetic identity `(x + a) + b = x + (a + b)` (resp. `(x - a) - b
= x - (a + b)`) closes the operational equality.

This section ports Tier 3.2.b from the chainFold post-pass spec:

* atom-level `pushAddPushAdd_extends_int` / `pushAddPushSub_extends_int`
* list-level `applyPushAddPushAdd_runOps_eq` / `applyPushAddPushSub_runOps_eq`
* preservation `applyPushAddPushAdd_preserves_wellTypedRun` /
  `applyPushAddPushSub_preserves_wellTypedRun`
* preservation `applyPushAddPushAdd_preserves_noIfOp` /
  `applyPushAddPushSub_preserves_noIfOp`

The fixpoint (`chainFoldFixpointFlat`) and top-level
(`peepholeChainFold`) compositions are documented at the end of this
section.
-/

/-- Atom-level extension under int-stack precondition: `[push a, OP_ADD,
push b, OP_ADD] :: rest` reduces to `[push (a+b), OP_ADD] :: rest`.
Arithmetic: `(x + a) + b = x + (a + b)`. -/
private theorem pushAddPushAdd_extends_int
    (s : StackState) (a b x : Int) (rest_stack : List ANF.Eval.Value)
    (rest : List StackOp)
    (hs : s.stack = .vBigint x :: rest_stack) :
    runOps (.push (.bigint a) :: .opcode "OP_ADD" ::
            .push (.bigint b) :: .opcode "OP_ADD" :: rest) s
    = runOps (.push (.bigint (a + b)) :: .opcode "OP_ADD" :: rest) s := by
  rw [runOps_cons_push_eq, stepNonIf_push_bigint]
  show runOps (.opcode "OP_ADD" :: .push (.bigint b) :: .opcode "OP_ADD" :: rest)
                (s.push (.vBigint a))
       = runOps (.push (.bigint (a + b)) :: .opcode "OP_ADD" :: rest) s
  rw [runOps_cons_opcode_eq, stepNonIf_opcode]
  have hStack1 : (s.push (.vBigint a)).stack = .vBigint a :: .vBigint x :: rest_stack := by
    unfold StackState.push; simp [hs]
  rw [runOpcode_add_int_concrete (s.push (.vBigint a)) x a rest_stack hStack1]
  show runOps (.push (.bigint b) :: .opcode "OP_ADD" :: rest)
                (({ s.push (.vBigint a) with stack := rest_stack } :
                  StackState).push (.vBigint (x + a)))
       = runOps (.push (.bigint (a + b)) :: .opcode "OP_ADD" :: rest) s
  rw [runOps_cons_push_eq, stepNonIf_push_bigint]
  show runOps (.opcode "OP_ADD" :: rest)
         ((({ s.push (.vBigint a) with stack := rest_stack } :
            StackState).push (.vBigint (x + a))).push (.vBigint b))
       = runOps (.push (.bigint (a + b)) :: .opcode "OP_ADD" :: rest) s
  rw [runOps_cons_opcode_eq, stepNonIf_opcode]
  let s1 : StackState := { s.push (.vBigint a) with stack := rest_stack }
  let s2 : StackState := s1.push (.vBigint (x + a))
  let s3 : StackState := s2.push (.vBigint b)
  have hs3stack : s3.stack = .vBigint b :: .vBigint (x + a) :: rest_stack := by
    show (s2.push (.vBigint b)).stack = _
    unfold StackState.push
    show .vBigint b :: s2.stack = _
    show .vBigint b :: (s1.push (.vBigint (x + a))).stack = _
    unfold StackState.push
    show .vBigint b :: .vBigint (x + a) :: s1.stack = _
    rfl
  rw [runOpcode_add_int_concrete s3 (x + a) b rest_stack hs3stack]
  rw [runOps_cons_push_eq, stepNonIf_push_bigint]
  show runOps rest (({ s3 with stack := rest_stack } : StackState).push (.vBigint ((x + a) + b)))
       = runOps (.opcode "OP_ADD" :: rest) (s.push (.vBigint (a + b)))
  rw [runOps_cons_opcode_eq, stepNonIf_opcode]
  have hStack2 : (s.push (.vBigint (a + b))).stack
               = .vBigint (a + b) :: .vBigint x :: rest_stack := by
    unfold StackState.push; simp [hs]
  rw [runOpcode_add_int_concrete (s.push (.vBigint (a + b))) x (a + b) rest_stack hStack2]
  show runOps rest (({ s3 with stack := rest_stack } : StackState).push (.vBigint ((x + a) + b)))
       = runOps rest (({ s.push (.vBigint (a + b)) with stack := rest_stack } :
                       StackState).push (.vBigint (x + (a + b))))
  congr 1
  cases s with
  | mk stack altstack outputs props preimage =>
      simp_all [s3, s2, s1, StackState.push]
      omega

/-- Atom-level extension for SUB chain: `[push a, OP_SUB, push b, OP_SUB] :: rest`
reduces to `[push (a+b), OP_SUB] :: rest`. Arithmetic: `(x - a) - b = x - (a + b)`. -/
private theorem pushAddPushSub_extends_int
    (s : StackState) (a b x : Int) (rest_stack : List ANF.Eval.Value)
    (rest : List StackOp)
    (hs : s.stack = .vBigint x :: rest_stack) :
    runOps (.push (.bigint a) :: .opcode "OP_SUB" ::
            .push (.bigint b) :: .opcode "OP_SUB" :: rest) s
    = runOps (.push (.bigint (a + b)) :: .opcode "OP_SUB" :: rest) s := by
  rw [runOps_cons_push_eq, stepNonIf_push_bigint]
  show runOps (.opcode "OP_SUB" :: .push (.bigint b) :: .opcode "OP_SUB" :: rest)
                (s.push (.vBigint a))
       = runOps (.push (.bigint (a + b)) :: .opcode "OP_SUB" :: rest) s
  rw [runOps_cons_opcode_eq, stepNonIf_opcode]
  have hStack1 : (s.push (.vBigint a)).stack = .vBigint a :: .vBigint x :: rest_stack := by
    unfold StackState.push; simp [hs]
  rw [runOpcode_sub_int_concrete (s.push (.vBigint a)) x a rest_stack hStack1]
  show runOps (.push (.bigint b) :: .opcode "OP_SUB" :: rest)
                (({ s.push (.vBigint a) with stack := rest_stack } :
                  StackState).push (.vBigint (x - a)))
       = runOps (.push (.bigint (a + b)) :: .opcode "OP_SUB" :: rest) s
  rw [runOps_cons_push_eq, stepNonIf_push_bigint]
  show runOps (.opcode "OP_SUB" :: rest)
         ((({ s.push (.vBigint a) with stack := rest_stack } :
            StackState).push (.vBigint (x - a))).push (.vBigint b))
       = runOps (.push (.bigint (a + b)) :: .opcode "OP_SUB" :: rest) s
  rw [runOps_cons_opcode_eq, stepNonIf_opcode]
  let s1 : StackState := { s.push (.vBigint a) with stack := rest_stack }
  let s2 : StackState := s1.push (.vBigint (x - a))
  let s3 : StackState := s2.push (.vBigint b)
  have hs3stack : s3.stack = .vBigint b :: .vBigint (x - a) :: rest_stack := by
    show (s2.push (.vBigint b)).stack = _
    unfold StackState.push
    show .vBigint b :: s2.stack = _
    show .vBigint b :: (s1.push (.vBigint (x - a))).stack = _
    unfold StackState.push
    show .vBigint b :: .vBigint (x - a) :: s1.stack = _
    rfl
  rw [runOpcode_sub_int_concrete s3 (x - a) b rest_stack hs3stack]
  rw [runOps_cons_push_eq, stepNonIf_push_bigint]
  show runOps rest (({ s3 with stack := rest_stack } : StackState).push (.vBigint ((x - a) - b)))
       = runOps (.opcode "OP_SUB" :: rest) (s.push (.vBigint (a + b)))
  rw [runOps_cons_opcode_eq, stepNonIf_opcode]
  have hStack2 : (s.push (.vBigint (a + b))).stack
               = .vBigint (a + b) :: .vBigint x :: rest_stack := by
    unfold StackState.push; simp [hs]
  rw [runOpcode_sub_int_concrete (s.push (.vBigint (a + b))) x (a + b) rest_stack hStack2]
  show runOps rest (({ s3 with stack := rest_stack } : StackState).push (.vBigint ((x - a) - b)))
       = runOps rest (({ s.push (.vBigint (a + b)) with stack := rest_stack } :
                       StackState).push (.vBigint (x - (a + b))))
  congr 1
  cases s with
  | mk stack altstack outputs props preimage =>
      simp_all [s3, s2, s1, StackState.push]
      omega

/-! ### Stack-shape extraction from `wellTypedRun`

In the firing branch, `wellTypedRun (.push (.bigint a) :: .opcode "OP_X" :: ...) s`
forces `s.stack = .vBigint x :: rest_stack` because the post-push opcode
requires `.twoInts`. The helper below extracts that shape. -/

/-- Auxiliary: from a proof that `(.vBigint a :: L)` matches `.twoInts` shape, conclude
`L` starts with `.vBigint`. -/
private theorem twoInts_match_cons_int
    (a : Int) (L : List ANF.Eval.Value)
    (h : (match (.vBigint a :: L : List ANF.Eval.Value) with
          | .vBigint _ :: .vBigint _ :: _ => True
          | _ => False)) :
    ∃ x rest_stack, L = .vBigint x :: rest_stack := by
  cases L with
  | nil => exact absurd h (by simp)
  | cons v rest_stack =>
    cases v with
    | vBigint x => exact ⟨x, rest_stack, rfl⟩
    | vBool _    => exact absurd h (by simp)
    | vBytes _   => exact absurd h (by simp)
    | vOpaque _  => exact absurd h (by simp)
    | vThis      => exact absurd h (by simp)

private theorem twoInts_after_push_bigint
    (s : StackState) (a : Int)
    (hPrecond : precondMet .twoInts (s.push (.vBigint a))) :
    ∃ x rest_stack, s.stack = .vBigint x :: rest_stack := by
  have hPushedStack : (s.push (.vBigint a)).stack = .vBigint a :: s.stack := by
    unfold StackState.push; rfl
  have hUnfold : precondMet .twoInts (s.push (.vBigint a))
              = (match (s.push (.vBigint a)).stack with
                 | .vBigint _ :: .vBigint _ :: _ => True
                 | _ => False) := rfl
  rw [hUnfold, hPushedStack] at hPrecond
  exact twoInts_match_cons_int a s.stack hPrecond

private theorem chainFold_extract_int_top
    (s : StackState) (a : Int) (rest : List StackOp)
    (hWT : wellTypedRun (.push (.bigint a) :: .opcode "OP_ADD" :: rest) s) :
    ∃ x rest_stack, s.stack = .vBigint x :: rest_stack := by
  have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
  have hStepPush : stepNonIf (.push (.bigint a)) s = .ok (s.push (.vBigint a)) :=
    stepNonIf_push_bigint s a
  have hWell1 : wellTypedRun (.opcode "OP_ADD" :: rest) (s.push (.vBigint a)) :=
    hCont _ hStepPush
  have ⟨hPrecond1, _⟩ := wellTypedRun_cons _ _ _ |>.mp hWell1
  exact precondMet_boolOrIntAndInt_pushBigint s a hPrecond1

private theorem chainFold_extract_int_top_sub
    (s : StackState) (a : Int) (rest : List StackOp)
    (hWT : wellTypedRun (.push (.bigint a) :: .opcode "OP_SUB" :: rest) s) :
    ∃ x rest_stack, s.stack = .vBigint x :: rest_stack := by
  have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
  have hStepPush : stepNonIf (.push (.bigint a)) s = .ok (s.push (.vBigint a)) :=
    stepNonIf_push_bigint s a
  have hWell1 : wellTypedRun (.opcode "OP_SUB" :: rest) (s.push (.vBigint a)) :=
    hCont _ hStepPush
  have ⟨hPrecond1, _⟩ := wellTypedRun_cons _ _ _ |>.mp hWell1
  exact precondMet_boolOrIntAndInt_pushBigint s a hPrecond1

/-! ### `applyPushAddPush*_cons_no_match` helpers (Lean-level rewrite glue) -/

private theorem applyPushAddPushAdd_cons_no_match
    (op : StackOp) (rest : List StackOp)
    (h : ∀ a b rt, op = .push (.bigint a) →
         rest = .opcode "OP_ADD" :: .push (.bigint b) :: .opcode "OP_ADD" :: rt → False) :
    applyPushAddPushAdd (op :: rest) = op :: applyPushAddPushAdd rest :=
  applyPushAddPushAdd.eq_3 op rest h

private theorem applyPushAddPushSub_cons_no_match
    (op : StackOp) (rest : List StackOp)
    (h : ∀ a b rt, op = .push (.bigint a) →
         rest = .opcode "OP_SUB" :: .push (.bigint b) :: .opcode "OP_SUB" :: rt → False) :
    applyPushAddPushSub (op :: rest) = op :: applyPushAddPushSub rest :=
  applyPushAddPushSub.eq_3 op rest h

/-! ### List-level operational soundness for the chain-fold rules

Under `noIfOp` + `wellTypedRun`, `applyPushAddPushAdd ops` (resp. `_Sub`)
preserves `runOps` semantics. Induct on `applyPushAddPushAdd.induct`. -/

theorem applyPushAddPushAdd_runOps_eq :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        runOps (applyPushAddPushAdd ops) s = runOps ops s := by
  intro ops
  induction ops using applyPushAddPushAdd.induct with
  | case1 => intros _ _ _; rfl
  | case2 a b rest' ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .opcode "OP_ADD" ::
                     .push (.bigint b) :: .opcode "OP_ADD" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    obtain ⟨x, rest_stack, hStack⟩ := chainFold_extract_int_top s a _ hWT
    rw [show applyPushAddPushAdd
              (.push (.bigint a) :: .opcode "OP_ADD" ::
               .push (.bigint b) :: .opcode "OP_ADD" :: rest')
            = .push (.bigint (a + b)) :: .opcode "OP_ADD" :: applyPushAddPushAdd rest' from rfl]
    rw [pushAddPushAdd_extends_int s a b x rest_stack rest' hStack]
    apply runOps_cons_push_cong_typed
    intro s1 hStep1
    have hStepPushDef : stepNonIf (.push (.bigint (a + b))) s = .ok (s.push (.vBigint (a + b))) :=
      stepNonIf_push_bigint s (a + b)
    have hS1Eq : s1 = s.push (.vBigint (a + b)) := by
      rw [hStepPushDef] at hStep1
      exact ((Except.ok.injEq _ _).mp hStep1).symm
    rw [hS1Eq]
    apply runOps_cons_opcode_cong_typed
    intro s2 hStep2
    have hStackPushed : (s.push (.vBigint (a + b))).stack
                      = .vBigint (a + b) :: .vBigint x :: rest_stack := by
      unfold StackState.push; simp [hStack]
    have hStepAddDef : stepNonIf (.opcode "OP_ADD") (s.push (.vBigint (a + b)))
                = .ok (({ s with stack := rest_stack } : StackState).push (.vBigint (x + (a + b)))) := by
      rw [stepNonIf_opcode]
      rw [runOpcode_add_int_concrete _ x (a + b) rest_stack hStackPushed]
      cases s
      simp [StackState.push]
    have hS2Eq : s2 = ({ s with stack := rest_stack } : StackState).push (.vBigint (x + (a + b))) := by
      rw [hStepAddDef] at hStep2
      exact ((Except.ok.injEq _ _).mp hStep2).symm
    rw [hS2Eq]
    -- We need wellTypedRun rest' s2.
    have hWTafter : wellTypedRun rest'
        (({ s with stack := rest_stack } : StackState).push (.vBigint (x + (a + b)))) := by
      have ⟨_, hC0⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
      have hStepPushA : stepNonIf (.push (.bigint a)) s = .ok (s.push (.vBigint a)) :=
        stepNonIf_push_bigint s a
      have hW1 : wellTypedRun (.opcode "OP_ADD" :: .push (.bigint b) :: .opcode "OP_ADD" :: rest')
                  (s.push (.vBigint a)) := hC0 _ hStepPushA
      have ⟨_, hC1⟩ := wellTypedRun_cons _ _ _ |>.mp hW1
      have hPushedA : (s.push (.vBigint a)).stack = .vBigint a :: .vBigint x :: rest_stack := by
        unfold StackState.push; simp [hStack]
      have hStepAddA : stepNonIf (.opcode "OP_ADD") (s.push (.vBigint a))
                  = .ok (({ s with stack := rest_stack } : StackState).push (.vBigint (x + a))) := by
        rw [stepNonIf_opcode]
        rw [runOpcode_add_int_concrete _ x a rest_stack hPushedA]
        cases s; simp [StackState.push]
      have hW2 : wellTypedRun (.push (.bigint b) :: .opcode "OP_ADD" :: rest')
                  (({ s with stack := rest_stack } : StackState).push (.vBigint (x + a))) :=
        hC1 _ hStepAddA
      have ⟨_, hC2⟩ := wellTypedRun_cons _ _ _ |>.mp hW2
      have hStepPushB : stepNonIf (.push (.bigint b))
                          (({ s with stack := rest_stack } : StackState).push (.vBigint (x + a)))
                = .ok ((({ s with stack := rest_stack } : StackState).push (.vBigint (x + a))).push
                        (.vBigint b)) :=
        stepNonIf_push_bigint _ b
      have hW3 : wellTypedRun (.opcode "OP_ADD" :: rest')
                  ((({ s with stack := rest_stack } : StackState).push (.vBigint (x + a))).push
                    (.vBigint b)) := hC2 _ hStepPushB
      have ⟨_, hC3⟩ := wellTypedRun_cons _ _ _ |>.mp hW3
      have hPushedB : ((({ s with stack := rest_stack } : StackState).push (.vBigint (x + a))).push
                        (.vBigint b)).stack
                    = .vBigint b :: .vBigint (x + a) :: rest_stack := by
        unfold StackState.push; simp
      have hStepAddB : stepNonIf (.opcode "OP_ADD")
                  ((({ s with stack := rest_stack } : StackState).push (.vBigint (x + a))).push
                    (.vBigint b))
                  = .ok (({ s with stack := rest_stack } : StackState).push
                          (.vBigint ((x + a) + b))) := by
        rw [stepNonIf_opcode]
        rw [runOpcode_add_int_concrete _ (x + a) b rest_stack hPushedB]
        cases s; simp [StackState.push]
      have hW4 := hC3 _ hStepAddB
      -- hW4 : wellTypedRun rest' (({ s with stack := rest_stack }).push (.vBigint ((x + a) + b)))
      -- Goal:  wellTypedRun rest' (({ s with stack := rest_stack }).push (.vBigint (x + (a + b))))
      have hAssoc : (x + a) + b = x + (a + b) := by omega
      rw [hAssoc] at hW4
      exact hW4
    exact ih hRestNoIf _ hWTafter
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have ihTyped : ∀ s', stepNonIf op s = .ok s' →
        runOps (applyPushAddPushAdd rest') s' = runOps rest' s' := by
      intro s' hStep
      exact ih hRestNoIf s' (hCont s' hStep)
    match op with
    | .ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
    | .push v   =>
        rw [applyPushAddPushAdd_cons_no_match (.push v) rest'
              (fun a b rt hOp hRest => h_no_match a b rt hOp hRest)]
        exact runOps_cons_push_cong_typed v _ _ s ihTyped
    | .dup      => exact runOps_cons_dup_cong_typed _ _ s ihTyped
    | .swap     => exact runOps_cons_swap_cong_typed _ _ s ihTyped
    | .drop     => exact runOps_cons_drop_cong_typed _ _ s ihTyped
    | .nip      => exact runOps_cons_nip_cong_typed _ _ s ihTyped
    | .over     => exact runOps_cons_over_cong_typed _ _ s ihTyped
    | .rot      => exact runOps_cons_rot_cong_typed _ _ s ihTyped
    | .tuck     => exact runOps_cons_tuck_cong_typed _ _ s ihTyped
    | .roll d   => exact runOps_cons_roll_cong_typed d _ _ s ihTyped
    | .pick d   => exact runOps_cons_pick_cong_typed d _ _ s ihTyped
    | .pickStruct d => exact runOps_cons_pickStruct_cong_typed d _ _ s ihTyped
    | .opcode code  => exact runOps_cons_opcode_cong_typed code _ _ s ihTyped
    | .placeholder i n => exact runOps_cons_placeholder_cong_typed i n _ _ s ihTyped
    | .pushCodesepIndex => exact runOps_cons_pushCodesepIndex_cong_typed _ _ s ihTyped
    | .rawBytes b => exact runOps_cons_rawBytes_cong_typed b _ _ s ihTyped

theorem applyPushAddPushSub_runOps_eq :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        runOps (applyPushAddPushSub ops) s = runOps ops s := by
  intro ops
  induction ops using applyPushAddPushSub.induct with
  | case1 => intros _ _ _; rfl
  | case2 a b rest' ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .opcode "OP_SUB" ::
                     .push (.bigint b) :: .opcode "OP_SUB" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    obtain ⟨x, rest_stack, hStack⟩ := chainFold_extract_int_top_sub s a _ hWT
    rw [show applyPushAddPushSub
              (.push (.bigint a) :: .opcode "OP_SUB" ::
               .push (.bigint b) :: .opcode "OP_SUB" :: rest')
            = .push (.bigint (a + b)) :: .opcode "OP_SUB" :: applyPushAddPushSub rest' from rfl]
    rw [pushAddPushSub_extends_int s a b x rest_stack rest' hStack]
    apply runOps_cons_push_cong_typed
    intro s1 hStep1
    have hStepPushDef : stepNonIf (.push (.bigint (a + b))) s = .ok (s.push (.vBigint (a + b))) :=
      stepNonIf_push_bigint s (a + b)
    have hS1Eq : s1 = s.push (.vBigint (a + b)) := by
      rw [hStepPushDef] at hStep1
      exact ((Except.ok.injEq _ _).mp hStep1).symm
    rw [hS1Eq]
    apply runOps_cons_opcode_cong_typed
    intro s2 hStep2
    have hStackPushed : (s.push (.vBigint (a + b))).stack
                      = .vBigint (a + b) :: .vBigint x :: rest_stack := by
      unfold StackState.push; simp [hStack]
    have hStepSubDef : stepNonIf (.opcode "OP_SUB") (s.push (.vBigint (a + b)))
                = .ok (({ s with stack := rest_stack } : StackState).push (.vBigint (x - (a + b)))) := by
      rw [stepNonIf_opcode]
      rw [runOpcode_sub_int_concrete _ x (a + b) rest_stack hStackPushed]
      cases s
      simp [StackState.push]
    have hS2Eq : s2 = ({ s with stack := rest_stack } : StackState).push (.vBigint (x - (a + b))) := by
      rw [hStepSubDef] at hStep2
      exact ((Except.ok.injEq _ _).mp hStep2).symm
    rw [hS2Eq]
    have hWTafter : wellTypedRun rest'
        (({ s with stack := rest_stack } : StackState).push (.vBigint (x - (a + b)))) := by
      have ⟨_, hC0⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
      have hStepPushA : stepNonIf (.push (.bigint a)) s = .ok (s.push (.vBigint a)) :=
        stepNonIf_push_bigint s a
      have hW1 : wellTypedRun (.opcode "OP_SUB" :: .push (.bigint b) :: .opcode "OP_SUB" :: rest')
                  (s.push (.vBigint a)) := hC0 _ hStepPushA
      have ⟨_, hC1⟩ := wellTypedRun_cons _ _ _ |>.mp hW1
      have hPushedA : (s.push (.vBigint a)).stack = .vBigint a :: .vBigint x :: rest_stack := by
        unfold StackState.push; simp [hStack]
      have hStepSubA : stepNonIf (.opcode "OP_SUB") (s.push (.vBigint a))
                  = .ok (({ s with stack := rest_stack } : StackState).push (.vBigint (x - a))) := by
        rw [stepNonIf_opcode]
        rw [runOpcode_sub_int_concrete _ x a rest_stack hPushedA]
        cases s; simp [StackState.push]
      have hW2 : wellTypedRun (.push (.bigint b) :: .opcode "OP_SUB" :: rest')
                  (({ s with stack := rest_stack } : StackState).push (.vBigint (x - a))) :=
        hC1 _ hStepSubA
      have ⟨_, hC2⟩ := wellTypedRun_cons _ _ _ |>.mp hW2
      have hStepPushB : stepNonIf (.push (.bigint b))
                          (({ s with stack := rest_stack } : StackState).push (.vBigint (x - a)))
                = .ok ((({ s with stack := rest_stack } : StackState).push (.vBigint (x - a))).push
                        (.vBigint b)) :=
        stepNonIf_push_bigint _ b
      have hW3 : wellTypedRun (.opcode "OP_SUB" :: rest')
                  ((({ s with stack := rest_stack } : StackState).push (.vBigint (x - a))).push
                    (.vBigint b)) := hC2 _ hStepPushB
      have ⟨_, hC3⟩ := wellTypedRun_cons _ _ _ |>.mp hW3
      have hPushedB : ((({ s with stack := rest_stack } : StackState).push (.vBigint (x - a))).push
                        (.vBigint b)).stack
                    = .vBigint b :: .vBigint (x - a) :: rest_stack := by
        unfold StackState.push; simp
      have hStepSubB : stepNonIf (.opcode "OP_SUB")
                  ((({ s with stack := rest_stack } : StackState).push (.vBigint (x - a))).push
                    (.vBigint b))
                  = .ok (({ s with stack := rest_stack } : StackState).push
                          (.vBigint ((x - a) - b))) := by
        rw [stepNonIf_opcode]
        rw [runOpcode_sub_int_concrete _ (x - a) b rest_stack hPushedB]
        cases s; simp [StackState.push]
      have hW4 := hC3 _ hStepSubB
      have hSubAssoc : (x - a) - b = x - (a + b) := by omega
      rw [hSubAssoc] at hW4
      exact hW4
    exact ih hRestNoIf _ hWTafter
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have ⟨_, hCont⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
    have ihTyped : ∀ s', stepNonIf op s = .ok s' →
        runOps (applyPushAddPushSub rest') s' = runOps rest' s' := by
      intro s' hStep
      exact ih hRestNoIf s' (hCont s' hStep)
    match op with
    | .ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
    | .push v   =>
        rw [applyPushAddPushSub_cons_no_match (.push v) rest'
              (fun a b rt hOp hRest => h_no_match a b rt hOp hRest)]
        exact runOps_cons_push_cong_typed v _ _ s ihTyped
    | .dup      => exact runOps_cons_dup_cong_typed _ _ s ihTyped
    | .swap     => exact runOps_cons_swap_cong_typed _ _ s ihTyped
    | .drop     => exact runOps_cons_drop_cong_typed _ _ s ihTyped
    | .nip      => exact runOps_cons_nip_cong_typed _ _ s ihTyped
    | .over     => exact runOps_cons_over_cong_typed _ _ s ihTyped
    | .rot      => exact runOps_cons_rot_cong_typed _ _ s ihTyped
    | .tuck     => exact runOps_cons_tuck_cong_typed _ _ s ihTyped
    | .roll d   => exact runOps_cons_roll_cong_typed d _ _ s ihTyped
    | .pick d   => exact runOps_cons_pick_cong_typed d _ _ s ihTyped
    | .pickStruct d => exact runOps_cons_pickStruct_cong_typed d _ _ s ihTyped
    | .opcode code  => exact runOps_cons_opcode_cong_typed code _ _ s ihTyped
    | .placeholder i n => exact runOps_cons_placeholder_cong_typed i n _ _ s ihTyped
    | .pushCodesepIndex => exact runOps_cons_pushCodesepIndex_cong_typed _ _ s ihTyped
    | .rawBytes b => exact runOps_cons_rawBytes_cong_typed b _ _ s ihTyped

/-! ### `noIfOp` preservation under chain-fold rules. -/

theorem applyPushAddPushAdd_preserves_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops → noIfOp (applyPushAddPushAdd ops) := by
  intro ops
  induction ops using applyPushAddPushAdd.induct with
  | case1 => intro _; exact True.intro
  | case2 a b rest' ih =>
    intro h
    have hRest' : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .opcode "OP_ADD" ::
                     .push (.bigint b) :: .opcode "OP_ADD" :: rest') at h
      change noIfOp rest'
      exact h
    have ihRes : noIfOp (applyPushAddPushAdd rest') := ih hRest'
    show noIfOp (.push (.bigint (a + b)) :: .opcode "OP_ADD" :: applyPushAddPushAdd rest')
    simpa [noIfOp] using ihRes
  | case3 op rest' h_no_match ih =>
    intro h
    have hRest' : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd h (by simp [noIfOp])
      | _ => simpa [noIfOp] using h
    have ihRes : noIfOp (applyPushAddPushAdd rest') := ih hRest'
    have hRewrite :
        applyPushAddPushAdd (op :: rest')
        = op :: applyPushAddPushAdd rest' :=
      applyPushAddPushAdd.eq_3 op rest' h_no_match
    rw [hRewrite]
    cases op with
    | ifOp _ _ => exact absurd h (by simp [noIfOp])
    | _ => simpa [noIfOp] using ihRes

theorem applyPushAddPushSub_preserves_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops → noIfOp (applyPushAddPushSub ops) := by
  intro ops
  induction ops using applyPushAddPushSub.induct with
  | case1 => intro _; exact True.intro
  | case2 a b rest' ih =>
    intro h
    have hRest' : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .opcode "OP_SUB" ::
                     .push (.bigint b) :: .opcode "OP_SUB" :: rest') at h
      change noIfOp rest'
      exact h
    have ihRes : noIfOp (applyPushAddPushSub rest') := ih hRest'
    show noIfOp (.push (.bigint (a + b)) :: .opcode "OP_SUB" :: applyPushAddPushSub rest')
    simpa [noIfOp] using ihRes
  | case3 op rest' h_no_match ih =>
    intro h
    have hRest' : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd h (by simp [noIfOp])
      | _ => simpa [noIfOp] using h
    have ihRes : noIfOp (applyPushAddPushSub rest') := ih hRest'
    have hRewrite :
        applyPushAddPushSub (op :: rest')
        = op :: applyPushAddPushSub rest' :=
      applyPushAddPushSub.eq_3 op rest' h_no_match
    rw [hRewrite]
    cases op with
    | ifOp _ _ => exact absurd h (by simp [noIfOp])
    | _ => simpa [noIfOp] using ihRes

/-! ### `wellTypedRun` preservation under chain-fold rules.

The rule rewrites `[push a, OP_ADD, push b, OP_ADD]` to `[push (a+b),
OP_ADD]`. Both windows produce the same post-state (`{s with stack :=
rest_stack}.push (.vBigint (x+a+b))`) when `s.stack = .vBigint x ::
rest_stack`. So `wellTypedRun rest`-at-post-state lifts trivially. -/

theorem applyPushAddPushAdd_preserves_wellTypedRun :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        wellTypedRun (applyPushAddPushAdd ops) s := by
  intro ops
  induction ops using applyPushAddPushAdd.induct with
  | case1 => intro _ s _; exact True.intro
  | case2 a b rest' ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .opcode "OP_ADD" ::
                     .push (.bigint b) :: .opcode "OP_ADD" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    obtain ⟨x, rest_stack, hStack⟩ := chainFold_extract_int_top s a _ hWT
    -- Compute wellTypedRun rest' at the post-4-op state: ({s with stack := rest_stack}).push (x+(a+b)).
    have hWTafter : wellTypedRun rest'
        (({ s with stack := rest_stack } : StackState).push (.vBigint (x + (a + b)))) := by
      have ⟨_, hC0⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
      have hStepPushA : stepNonIf (.push (.bigint a)) s = .ok (s.push (.vBigint a)) :=
        stepNonIf_push_bigint s a
      have hW1 : wellTypedRun (.opcode "OP_ADD" :: .push (.bigint b) :: .opcode "OP_ADD" :: rest')
                  (s.push (.vBigint a)) := hC0 _ hStepPushA
      have ⟨_, hC1⟩ := wellTypedRun_cons _ _ _ |>.mp hW1
      have hPushedA : (s.push (.vBigint a)).stack = .vBigint a :: .vBigint x :: rest_stack := by
        unfold StackState.push; simp [hStack]
      have hStepAddA : stepNonIf (.opcode "OP_ADD") (s.push (.vBigint a))
                  = .ok (({ s with stack := rest_stack } : StackState).push (.vBigint (x + a))) := by
        rw [stepNonIf_opcode]
        rw [runOpcode_add_int_concrete _ x a rest_stack hPushedA]
        cases s; simp [StackState.push]
      have hW2 : wellTypedRun (.push (.bigint b) :: .opcode "OP_ADD" :: rest')
                  (({ s with stack := rest_stack } : StackState).push (.vBigint (x + a))) :=
        hC1 _ hStepAddA
      have ⟨_, hC2⟩ := wellTypedRun_cons _ _ _ |>.mp hW2
      have hStepPushB : stepNonIf (.push (.bigint b))
                          (({ s with stack := rest_stack } : StackState).push (.vBigint (x + a)))
                = .ok ((({ s with stack := rest_stack } : StackState).push (.vBigint (x + a))).push
                        (.vBigint b)) :=
        stepNonIf_push_bigint _ b
      have hW3 : wellTypedRun (.opcode "OP_ADD" :: rest')
                  ((({ s with stack := rest_stack } : StackState).push (.vBigint (x + a))).push
                    (.vBigint b)) := hC2 _ hStepPushB
      have ⟨_, hC3⟩ := wellTypedRun_cons _ _ _ |>.mp hW3
      have hPushedB : ((({ s with stack := rest_stack } : StackState).push (.vBigint (x + a))).push
                        (.vBigint b)).stack
                    = .vBigint b :: .vBigint (x + a) :: rest_stack := by
        unfold StackState.push; simp
      have hStepAddB : stepNonIf (.opcode "OP_ADD")
                  ((({ s with stack := rest_stack } : StackState).push (.vBigint (x + a))).push
                    (.vBigint b))
                  = .ok (({ s with stack := rest_stack } : StackState).push
                          (.vBigint ((x + a) + b))) := by
        rw [stepNonIf_opcode]
        rw [runOpcode_add_int_concrete _ (x + a) b rest_stack hPushedB]
        cases s; simp [StackState.push]
      have hW4 := hC3 _ hStepAddB
      have hAssoc : (x + a) + b = x + (a + b) := by omega
      rw [hAssoc] at hW4
      exact hW4
    -- Recursively apply IH to get wellTypedRun (applyPushAddPushAdd rest') at the same state.
    have ihRes : wellTypedRun (applyPushAddPushAdd rest')
                  (({ s with stack := rest_stack } : StackState).push (.vBigint (x + (a + b)))) :=
      ih hRestNoIf _ hWTafter
    -- Show the goal: wellTypedRun (.push (a+b) :: .opcode "OP_ADD" :: applyPushAddPushAdd rest') s.
    show wellTypedRun (.push (.bigint (a + b)) :: .opcode "OP_ADD" :: applyPushAddPushAdd rest') s
    refine (wellTypedRun_cons _ _ _).mpr ⟨?_, ?_⟩
    · exact True.intro  -- precondMet .none
    intro s' hStepPush
    have hStepDef : stepNonIf (.push (.bigint (a + b))) s = .ok (s.push (.vBigint (a + b))) :=
      stepNonIf_push_bigint s (a + b)
    have hSEq : s' = s.push (.vBigint (a + b)) := by
      rw [hStepDef] at hStepPush
      exact ((Except.ok.injEq _ _).mp hStepPush).symm
    rw [hSEq]
    refine (wellTypedRun_cons _ _ _).mpr ⟨?_, ?_⟩
    · -- precondMet (.twoInts) (s.push (.vBigint (a+b))). The post-push stack is
      -- .vBigint (a+b) :: s.stack = .vBigint (a+b) :: .vBigint x :: rest_stack.
      have hPushed : (s.push (.vBigint (a + b))).stack
                   = .vBigint (a + b) :: .vBigint x :: rest_stack := by
        unfold StackState.push; simp [hStack]
      show precondMet (opPrecondition (.opcode "OP_ADD")) (s.push (.vBigint (a + b)))
      unfold opPrecondition
      show precondMet .boolOrIntAndInt (s.push (.vBigint (a + b)))
      simp [precondMet, hPushed]
    · intro s'' hStepAdd
      have hPushed : (s.push (.vBigint (a + b))).stack
                   = .vBigint (a + b) :: .vBigint x :: rest_stack := by
        unfold StackState.push; simp [hStack]
      have hStepAddDef : stepNonIf (.opcode "OP_ADD") (s.push (.vBigint (a + b)))
                = .ok (({ s with stack := rest_stack } : StackState).push (.vBigint (x + (a + b)))) := by
        rw [stepNonIf_opcode]
        rw [runOpcode_add_int_concrete _ x (a + b) rest_stack hPushed]
        cases s; simp [StackState.push]
      have hSEq2 : s'' = ({ s with stack := rest_stack } : StackState).push (.vBigint (x + (a + b))) := by
        rw [hStepAddDef] at hStepAdd
        exact ((Except.ok.injEq _ _).mp hStepAdd).symm
      rw [hSEq2]
      exact ihRes
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have hRewrite :
        applyPushAddPushAdd (op :: rest')
        = op :: applyPushAddPushAdd rest' :=
      applyPushAddPushAdd.eq_3 op rest' h_no_match
    rw [hRewrite]
    exact wellTypedRun_cons_via_ih op rest' (applyPushAddPushAdd rest') s hWT
      (fun s' _ hWTRest => ih hRestNoIf s' hWTRest)

theorem applyPushAddPushSub_preserves_wellTypedRun :
    ∀ (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        wellTypedRun (applyPushAddPushSub ops) s := by
  intro ops
  induction ops using applyPushAddPushSub.induct with
  | case1 => intro _ s _; exact True.intro
  | case2 a b rest' ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      change noIfOp (.push (.bigint a) :: .opcode "OP_SUB" ::
                     .push (.bigint b) :: .opcode "OP_SUB" :: rest') at hNoIf
      change noIfOp rest'
      exact hNoIf
    obtain ⟨x, rest_stack, hStack⟩ := chainFold_extract_int_top_sub s a _ hWT
    have hWTafter : wellTypedRun rest'
        (({ s with stack := rest_stack } : StackState).push (.vBigint (x - (a + b)))) := by
      have ⟨_, hC0⟩ := wellTypedRun_cons _ _ _ |>.mp hWT
      have hStepPushA : stepNonIf (.push (.bigint a)) s = .ok (s.push (.vBigint a)) :=
        stepNonIf_push_bigint s a
      have hW1 : wellTypedRun (.opcode "OP_SUB" :: .push (.bigint b) :: .opcode "OP_SUB" :: rest')
                  (s.push (.vBigint a)) := hC0 _ hStepPushA
      have ⟨_, hC1⟩ := wellTypedRun_cons _ _ _ |>.mp hW1
      have hPushedA : (s.push (.vBigint a)).stack = .vBigint a :: .vBigint x :: rest_stack := by
        unfold StackState.push; simp [hStack]
      have hStepSubA : stepNonIf (.opcode "OP_SUB") (s.push (.vBigint a))
                  = .ok (({ s with stack := rest_stack } : StackState).push (.vBigint (x - a))) := by
        rw [stepNonIf_opcode]
        rw [runOpcode_sub_int_concrete _ x a rest_stack hPushedA]
        cases s; simp [StackState.push]
      have hW2 : wellTypedRun (.push (.bigint b) :: .opcode "OP_SUB" :: rest')
                  (({ s with stack := rest_stack } : StackState).push (.vBigint (x - a))) :=
        hC1 _ hStepSubA
      have ⟨_, hC2⟩ := wellTypedRun_cons _ _ _ |>.mp hW2
      have hStepPushB : stepNonIf (.push (.bigint b))
                          (({ s with stack := rest_stack } : StackState).push (.vBigint (x - a)))
                = .ok ((({ s with stack := rest_stack } : StackState).push (.vBigint (x - a))).push
                        (.vBigint b)) :=
        stepNonIf_push_bigint _ b
      have hW3 : wellTypedRun (.opcode "OP_SUB" :: rest')
                  ((({ s with stack := rest_stack } : StackState).push (.vBigint (x - a))).push
                    (.vBigint b)) := hC2 _ hStepPushB
      have ⟨_, hC3⟩ := wellTypedRun_cons _ _ _ |>.mp hW3
      have hPushedB : ((({ s with stack := rest_stack } : StackState).push (.vBigint (x - a))).push
                        (.vBigint b)).stack
                    = .vBigint b :: .vBigint (x - a) :: rest_stack := by
        unfold StackState.push; simp
      have hStepSubB : stepNonIf (.opcode "OP_SUB")
                  ((({ s with stack := rest_stack } : StackState).push (.vBigint (x - a))).push
                    (.vBigint b))
                  = .ok (({ s with stack := rest_stack } : StackState).push
                          (.vBigint ((x - a) - b))) := by
        rw [stepNonIf_opcode]
        rw [runOpcode_sub_int_concrete _ (x - a) b rest_stack hPushedB]
        cases s; simp [StackState.push]
      have hW4 := hC3 _ hStepSubB
      have hSubAssoc : (x - a) - b = x - (a + b) := by omega
      rw [hSubAssoc] at hW4
      exact hW4
    have ihRes : wellTypedRun (applyPushAddPushSub rest')
                  (({ s with stack := rest_stack } : StackState).push (.vBigint (x - (a + b)))) :=
      ih hRestNoIf _ hWTafter
    show wellTypedRun (.push (.bigint (a + b)) :: .opcode "OP_SUB" :: applyPushAddPushSub rest') s
    refine (wellTypedRun_cons _ _ _).mpr ⟨?_, ?_⟩
    · exact True.intro
    intro s' hStepPush
    have hStepDef : stepNonIf (.push (.bigint (a + b))) s = .ok (s.push (.vBigint (a + b))) :=
      stepNonIf_push_bigint s (a + b)
    have hSEq : s' = s.push (.vBigint (a + b)) := by
      rw [hStepDef] at hStepPush
      exact ((Except.ok.injEq _ _).mp hStepPush).symm
    rw [hSEq]
    refine (wellTypedRun_cons _ _ _).mpr ⟨?_, ?_⟩
    · have hPushed : (s.push (.vBigint (a + b))).stack
                   = .vBigint (a + b) :: .vBigint x :: rest_stack := by
        unfold StackState.push; simp [hStack]
      show precondMet (opPrecondition (.opcode "OP_SUB")) (s.push (.vBigint (a + b)))
      unfold opPrecondition
      show precondMet .boolOrIntAndInt (s.push (.vBigint (a + b)))
      simp [precondMet, hPushed]
    · intro s'' hStepSub
      have hPushed : (s.push (.vBigint (a + b))).stack
                   = .vBigint (a + b) :: .vBigint x :: rest_stack := by
        unfold StackState.push; simp [hStack]
      have hStepSubDef : stepNonIf (.opcode "OP_SUB") (s.push (.vBigint (a + b)))
                = .ok (({ s with stack := rest_stack } : StackState).push (.vBigint (x - (a + b)))) := by
        rw [stepNonIf_opcode]
        rw [runOpcode_sub_int_concrete _ x (a + b) rest_stack hPushed]
        cases s; simp [StackState.push]
      have hSEq2 : s'' = ({ s with stack := rest_stack } : StackState).push (.vBigint (x - (a + b))) := by
        rw [hStepSubDef] at hStepSub
        exact ((Except.ok.injEq _ _).mp hStepSub).symm
      rw [hSEq2]
      exact ihRes
  | case3 op rest' h_no_match ih =>
    intro hNoIf s hWT
    have hRestNoIf : noIfOp rest' := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have hRewrite :
        applyPushAddPushSub (op :: rest')
        = op :: applyPushAddPushSub rest' :=
      applyPushAddPushSub.eq_3 op rest' h_no_match
    rw [hRewrite]
    exact wellTypedRun_cons_via_ih op rest' (applyPushAddPushSub rest') s hWT
      (fun s' _ hWTRest => ih hRestNoIf s' hWTRest)

/-! ### Fixpoint operational soundness — `chainFoldFixpointFlat`. -/

/-- Induct on fuel. Each iteration applies `applyPushAddPushAdd` then
`applyPushAddPushSub`, both `_runOps_eq` under `noIfOp + wellTypedRun`.
Both sub-rules also preserve `noIfOp` and `wellTypedRun`, so the IH at
the next fuel step applies. -/
theorem chainFoldFixpointFlat_runOps_eq :
    ∀ (fuel : Nat) (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        runOps (chainFoldFixpointFlat fuel ops) s = runOps ops s := by
  intro fuel
  induction fuel with
  | zero =>
    intro ops _ s _
    show runOps (chainFoldFixpointFlat 0 ops) s = runOps ops s
    simp [chainFoldFixpointFlat]
  | succ k ih =>
    intro ops hNoIf s hWT
    show runOps (chainFoldFixpointFlat (k + 1) ops) s = runOps ops s
    unfold chainFoldFixpointFlat
    -- Goal: runOps (let next := ...; if next.length = ops.length then ops else chainFoldFixpointFlat k next) s = runOps ops s
    by_cases hLen : (applyPushAddPushSub (applyPushAddPushAdd ops)).length = ops.length
    · simp [hLen]
    · simp [hLen]
      -- Goal: runOps (chainFoldFixpointFlat k next) s = runOps ops s where next = applyPushAddPushSub (applyPushAddPushAdd ops)
      -- Strategy: chain rewrites using IH, _Sub_runOps_eq, _Add_runOps_eq.
      -- First show wellTypedRun and noIfOp for `applyPushAddPushAdd ops` and the next.
      have hNoIfAdd : noIfOp (applyPushAddPushAdd ops) :=
        applyPushAddPushAdd_preserves_noIfOp ops hNoIf
      have hWTAdd : wellTypedRun (applyPushAddPushAdd ops) s :=
        applyPushAddPushAdd_preserves_wellTypedRun ops hNoIf s hWT
      have hNoIfSub : noIfOp (applyPushAddPushSub (applyPushAddPushAdd ops)) :=
        applyPushAddPushSub_preserves_noIfOp _ hNoIfAdd
      have hWTSub : wellTypedRun (applyPushAddPushSub (applyPushAddPushAdd ops)) s :=
        applyPushAddPushSub_preserves_wellTypedRun _ hNoIfAdd s hWTAdd
      -- Apply IH at fuel k on the next list.
      have hIH := ih (applyPushAddPushSub (applyPushAddPushAdd ops)) hNoIfSub s hWTSub
      -- Chain: chainFoldFixpointFlat k next preserves runOps from next, which equals
      -- ops by _Sub then _Add.
      rw [hIH]
      rw [applyPushAddPushSub_runOps_eq _ hNoIfAdd s hWTAdd]
      rw [applyPushAddPushAdd_runOps_eq ops hNoIf s hWT]

theorem chainFoldFixpointFlat_preserves_noIfOp :
    ∀ (fuel : Nat) (ops : List StackOp), noIfOp ops →
        noIfOp (chainFoldFixpointFlat fuel ops) := by
  intro fuel
  induction fuel with
  | zero => intro ops h; simpa [chainFoldFixpointFlat] using h
  | succ k ih =>
    intro ops h
    unfold chainFoldFixpointFlat
    by_cases hLen : (applyPushAddPushSub (applyPushAddPushAdd ops)).length = ops.length
    · simp [hLen]; exact h
    · simp [hLen]
      have hNoIfAdd : noIfOp (applyPushAddPushAdd ops) :=
        applyPushAddPushAdd_preserves_noIfOp ops h
      have hNoIfSub : noIfOp (applyPushAddPushSub (applyPushAddPushAdd ops)) :=
        applyPushAddPushSub_preserves_noIfOp _ hNoIfAdd
      exact ih _ hNoIfSub

theorem chainFoldFixpointFlat_preserves_wellTypedRun :
    ∀ (fuel : Nat) (ops : List StackOp), noIfOp ops →
      ∀ (s : StackState), wellTypedRun ops s →
        wellTypedRun (chainFoldFixpointFlat fuel ops) s := by
  intro fuel
  induction fuel with
  | zero => intro ops _ s hWT; simpa [chainFoldFixpointFlat] using hWT
  | succ k ih =>
    intro ops hNoIf s hWT
    unfold chainFoldFixpointFlat
    by_cases hLen : (applyPushAddPushSub (applyPushAddPushAdd ops)).length = ops.length
    · simp [hLen]; exact hWT
    · simp [hLen]
      have hNoIfAdd : noIfOp (applyPushAddPushAdd ops) :=
        applyPushAddPushAdd_preserves_noIfOp ops hNoIf
      have hWTAdd : wellTypedRun (applyPushAddPushAdd ops) s :=
        applyPushAddPushAdd_preserves_wellTypedRun ops hNoIf s hWT
      have hNoIfSub : noIfOp (applyPushAddPushSub (applyPushAddPushAdd ops)) :=
        applyPushAddPushSub_preserves_noIfOp _ hNoIfAdd
      have hWTSub : wellTypedRun (applyPushAddPushSub (applyPushAddPushAdd ops)) s :=
        applyPushAddPushSub_preserves_wellTypedRun _ hNoIfAdd s hWTAdd
      exact ih _ hNoIfSub s hWTSub

/-! ### Top-level operational soundness — `peepholeChainFold`.

Under `noIfOp + wellTypedRun`, `chainFoldListTRgo` is the identity:
since `chainFoldOp` only fires on `.ifOp` constructors and the input
has none, the tail-recursive walker simply re-orders the accumulator
into the original list. Then `peepholeChainFold ops = chainFoldFixpointFlat
64 ops`, and the fixpoint theorem closes the equality. -/

/-- For non-`.ifOp` ops, `chainFoldOp` is the identity. -/
private theorem chainFoldOp_id_of_not_ifOp (op : StackOp)
    (h : ∀ thn els, op ≠ .ifOp thn els) :
    chainFoldOp op = op := by
  cases op with
  | ifOp thn els => exact absurd rfl (h thn els)
  | push v          => unfold chainFoldOp; rfl
  | dup             => unfold chainFoldOp; rfl
  | swap            => unfold chainFoldOp; rfl
  | drop            => unfold chainFoldOp; rfl
  | nip             => unfold chainFoldOp; rfl
  | over            => unfold chainFoldOp; rfl
  | rot             => unfold chainFoldOp; rfl
  | tuck            => unfold chainFoldOp; rfl
  | roll d          => unfold chainFoldOp; rfl
  | pick d          => unfold chainFoldOp; rfl
  | pickStruct d    => unfold chainFoldOp; rfl
  | opcode code     => unfold chainFoldOp; rfl
  | placeholder i n => unfold chainFoldOp; rfl
  | pushCodesepIndex => unfold chainFoldOp; rfl
  | rawBytes b      => unfold chainFoldOp; rfl

/-- `chainFoldListTRgo` is left-fold-then-reverse: under `noIfOp ops`,
each `chainFoldOp op = op`, so the walker simply prepends ops to acc and
reverses, yielding `acc.reverse ++ ops`. -/
private theorem chainFoldListTRgo_eq_of_noIfOp :
    ∀ (ops : List StackOp) (acc : List StackOp), noIfOp ops →
        chainFoldListTRgo ops acc = acc.reverse ++ ops := by
  intro ops
  induction ops with
  | nil =>
    intro acc _
    show chainFoldListTRgo [] acc = acc.reverse ++ []
    unfold chainFoldListTRgo
    simp
  | cons op rest ih =>
    intro acc hNoIf
    have hRest : noIfOp rest := by
      cases op with
      | ifOp _ _ => exact absurd hNoIf (by simp [noIfOp])
      | _ => simpa [noIfOp] using hNoIf
    have hOpId : chainFoldOp op = op := by
      apply chainFoldOp_id_of_not_ifOp
      intro thn els hEq
      rw [hEq] at hNoIf
      exact absurd hNoIf (by simp [noIfOp])
    show chainFoldListTRgo (op :: rest) acc = acc.reverse ++ (op :: rest)
    unfold chainFoldListTRgo
    rw [hOpId]
    have ihAcc := ih (op :: acc) hRest
    rw [ihAcc]
    simp

/-- Specialization: `chainFoldListTRgo ops [] = ops` for `noIfOp ops`. -/
private theorem chainFoldListTRgo_nil_acc_of_noIfOp
    (ops : List StackOp) (h : noIfOp ops) :
    chainFoldListTRgo ops [] = ops := by
  rw [chainFoldListTRgo_eq_of_noIfOp ops [] h]
  simp

theorem peepholeChainFold_preserves_noIfOp
    (ops : List StackOp) (hNoIf : noIfOp ops) :
    noIfOp (peepholeChainFold ops) := by
  unfold peepholeChainFold
  rw [chainFoldListTRgo_nil_acc_of_noIfOp ops hNoIf]
  exact chainFoldFixpointFlat_preserves_noIfOp 64 ops hNoIf

theorem peepholeChainFold_runOps_eq (ops : List StackOp) (s : StackState)
    (hNoIf : noIfOp ops) (hWT : wellTypedRun ops s) :
    runOps (peepholeChainFold ops) s = runOps ops s := by
  unfold peepholeChainFold
  rw [chainFoldListTRgo_nil_acc_of_noIfOp ops hNoIf]
  exact chainFoldFixpointFlat_runOps_eq 64 ops hNoIf s hWT

/-! ### Pure syntactic chain-fold identity on push-free lists (M3 substrate)

The two 4-op chain-fold rules (`applyPushAddPushAdd` /
`applyPushAddPushSub`) only fire on windows beginning with
`.push (.bigint _)`. On a `pushFree` list neither window ever matches, so
each pass is the identity, the fixpoint length-check stabilises after one
iteration, and `peepholeChainFold` reduces to its input. This is the
file-local twin of `peepholeRollPickFold_eq_self_of_noIfOp_flatNoop`. -/

/-- On a `pushFree` list, `applyPushAddPushAdd` is the identity: every
4-op window's lead op is non-`.push`, so the rewrite arm never fires. -/
private theorem applyPushAddPushAdd_eq_self_of_pushFree :
    ∀ (ops : List StackOp), pushFree ops → applyPushAddPushAdd ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro hPF
      have hRest : pushFree rest := by
        cases op with
        | push _ => exact absurd hPF (by simp [pushFree])
        | _ => simpa [pushFree] using hPF
      cases op with
      | push _ => exact absurd hPF (by simp [pushFree])
      | _ => simp [applyPushAddPushAdd, ih hRest]

/-- On a `pushFree` list, `applyPushAddPushSub` is the identity. -/
private theorem applyPushAddPushSub_eq_self_of_pushFree :
    ∀ (ops : List StackOp), pushFree ops → applyPushAddPushSub ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro hPF
      have hRest : pushFree rest := by
        cases op with
        | push _ => exact absurd hPF (by simp [pushFree])
        | _ => simpa [pushFree] using hPF
      cases op with
      | push _ => exact absurd hPF (by simp [pushFree])
      | _ => simp [applyPushAddPushSub, ih hRest]

/-- The composed chain-fold step is the identity on a `pushFree` list. -/
private theorem chainFoldStep_eq_self_of_pushFree
    (ops : List StackOp) (hPF : pushFree ops) :
    applyPushAddPushSub (applyPushAddPushAdd ops) = ops := by
  rw [applyPushAddPushAdd_eq_self_of_pushFree ops hPF]
  exact applyPushAddPushSub_eq_self_of_pushFree ops hPF

/-- `chainFoldFixpointFlat` is the identity on a `pushFree` list at any
fuel: the composed step returns the input, so the length check stabilises
on the first iteration. -/
private theorem chainFoldFixpointFlat_eq_self_of_pushFree :
    ∀ (fuel : Nat) (ops : List StackOp), pushFree ops →
        chainFoldFixpointFlat fuel ops = ops := by
  intro fuel
  cases fuel with
  | zero => intro ops _; simp [chainFoldFixpointFlat]
  | succ k =>
      intro ops hPF
      unfold chainFoldFixpointFlat
      simp [chainFoldStep_eq_self_of_pushFree ops hPF]

/-- Pure syntactic identity: `peepholeChainFold` is the identity on op
lists that are both if-free and push-free. The arith consume fragment
lowers to `[.swap, .opcode …]` (no `.push`, no `.ifOp`), so both
hypotheses hold at that call site. This retires the M3 substrate gap
without the `wellTypedRun` precondition of
`peepholeChainFold_runOps_eq`. -/
theorem peepholeChainFold_eq_self_of_noIfOp_pushFree
    (ops : List StackOp) (hNoIf : noIfOp ops) (hPushFree : pushFree ops) :
    peepholeChainFold ops = ops := by
  unfold peepholeChainFold
  rw [chainFoldListTRgo_nil_acc_of_noIfOp ops hNoIf]
  exact chainFoldFixpointFlat_eq_self_of_pushFree 64 ops hPushFree

/-- `chainFoldFixpointFlat` is the identity on any op list on which the
composed chain-fold step (`applyPushAddPushSub ∘ applyPushAddPushAdd`)
is already the identity: the length check stabilises on the first
iteration. Strictly more general than the `pushFree` variant — a list
with a single `[push, OP_ADD]` (no foldable 4-op window) satisfies the
step-identity hypothesis but is NOT push-free. -/
theorem chainFoldFixpointFlat_eq_self_of_stepId :
    ∀ (fuel : Nat) (ops : List StackOp),
        applyPushAddPushSub (applyPushAddPushAdd ops) = ops →
        chainFoldFixpointFlat fuel ops = ops := by
  intro fuel
  cases fuel with
  | zero => intro ops _; simp [chainFoldFixpointFlat]
  | succ k =>
      intro ops hStep
      unfold chainFoldFixpointFlat
      simp [hStep]

/-- Pure syntactic identity: `peepholeChainFold` is the identity on op
lists that are if-free and on which the chain-fold step is already the
identity (no foldable `[push a, OP_ADD, push b, OP_ADD]` /
`[push a, OP_SUB, push b, OP_SUB]` 4-op window). The update_prop consume
post-peephole image `[.dup, .push c, OP_ADD/OP_SUB, .nip]` carries one
`[push, op]` pair (no foldable window), so this fires where the
`pushFree` variant cannot. -/
theorem peepholeChainFold_eq_self_of_noIfOp_stepId
    (ops : List StackOp) (hNoIf : noIfOp ops)
    (hStep : applyPushAddPushSub (applyPushAddPushAdd ops) = ops) :
    peepholeChainFold ops = ops := by
  unfold peepholeChainFold
  rw [chainFoldListTRgo_nil_acc_of_noIfOp ops hNoIf]
  exact chainFoldFixpointFlat_eq_self_of_stepId 64 ops hStep

/-! ### Smoke test — `peepholeChainFold_eq_self_of_noIfOp_pushFree`.

Instantiate the lemma on the lowered wave-19 `add3sub` method body
(`[.swap, OP_ADD, .swap, OP_SUB, OP_NEGATE]`): push-free, if-free arith
ops. The fold must return the list unchanged. -/

private def chainFoldSmokeOps : List StackOp :=
  [.swap, .opcode "OP_ADD", .swap, .opcode "OP_SUB", .opcode "OP_NEGATE"]

private theorem chainFoldSmoke_noIfOp : noIfOp chainFoldSmokeOps := by
  unfold chainFoldSmokeOps; decide

private theorem chainFoldSmoke_pushFree : pushFree chainFoldSmokeOps := by
  unfold chainFoldSmokeOps; decide

example : peepholeChainFold chainFoldSmokeOps = chainFoldSmokeOps :=
  peepholeChainFold_eq_self_of_noIfOp_pushFree chainFoldSmokeOps
    chainFoldSmoke_noIfOp chainFoldSmoke_pushFree

/-- `chainFoldFixpointFlat` is the identity on the empty op list at any
fuel: each iteration's length check immediately stabilises. -/
private theorem chainFoldFixpointFlat_nil :
    ∀ (fuel : Nat), chainFoldFixpointFlat fuel ([] : List StackOp) = [] := by
  intro fuel
  cases fuel with
  | zero => unfold chainFoldFixpointFlat; rfl
  | succ k =>
    unfold chainFoldFixpointFlat
    have hNext : applyPushAddPushSub (applyPushAddPushAdd ([] : List StackOp)) = [] := rfl
    simp [hNext]

/-- `peepholeChainFold` is the identity on the empty op list. Used by the
absent-method case of `Pipeline.peepholeProgram_bodyOf`. -/
theorem peepholeChainFold_nil : peepholeChainFold ([] : List StackOp) = [] := by
  unfold peepholeChainFold
  rw [chainFoldListTRgo_nil_acc_of_noIfOp [] (by simp [noIfOp])]
  exact chainFoldFixpointFlat_nil 64

/-- `peepholeRollPickFold` is the identity on the empty op list. Used by
the absent-method case of `Pipeline.peepholeProgram_bodyOf`. -/
theorem peepholeRollPickFold_nil :
    peepholeRollPickFold ([] : List StackOp) = [] :=
  peepholeRollPickFold_eq_self_of_noIfOp_flatNoop [] (by simp [noIfOp])
    (by intro op hOp; exact absurd hOp (by simp))

/-! ### Wave 38 — `peepholePassAllFlat` / `peepholePostFold` identity on the
refined (no-double-negate) emittable-arith op shape (M3 substrate)

The (refined) emittable-arith fragment lowers each binding to either
`[.swap, .opcode binop]` (binOp d0d1, `binop ∈ {OP_ADD,OP_SUB,OP_MUL}`)
or `[.opcode "OP_NEGATE"]` (unaryOp d0). The whole lowered list is thus a
list of `.swap` / `.opcode {OP_ADD,OP_SUB,OP_MUL,OP_NEGATE}` ops in which
(after excluding two consecutive unary-negate bindings) no `[swap,swap]`
window and no `[OP_NEGATE,OP_NEGATE]` window ever appears.

`arithEmitNoFuse` is the structural Bool predicate that captures exactly
that shape. On such a list every one of the 18 `peepholePassAllFlat`
sub-rules is the identity: 11 fire only on a leading `.push` (absent
here), 5 fire on opcode/constructor pairs absent from the arith op set
(`OP_EQUAL/OP_VERIFY`, `OP_CHECKSIG/OP_VERIFY`, `OP_NUMEQUAL/OP_VERIFY`,
`OP_SHA256/OP_SHA256`, `OP_NOT/OP_NOT`, `dup/drop`, `over/over`,
`drop/drop`), and the remaining 2 (`applyDoubleSwap`, `applyDoubleNegate`)
fire only on the two windows the predicate rules out. `peepholePostFold`
likewise: `postFoldList` is the identity on `noIfOp` lists and the two
flat post-fold rules (`applyPushOneAdd`/`applyPushOneSub`) fire only on a
leading `.push`. -/

/-- A single emittable-arith op: `.swap` or one of the four arith opcodes
the refined fragment lowers to. -/
def isArithEmitOp : StackOp → Bool
  | .swap => true
  | .opcode c => c == "OP_ADD" || c == "OP_SUB" || c == "OP_MUL" || c == "OP_NEGATE"
  | _ => false

/-- Structural shape of a lowered refined-emittable-arith op list: a list
of `isArithEmitOp` ops with no fusable adjacency (`[swap,swap]` and
`[OP_NEGATE,OP_NEGATE]` excluded). The two forbidden windows are pinned
first; every other cons peels one op (re-checking adjacency at the next
position) and recurses. -/
def arithEmitNoFuse : List StackOp → Bool
  | [] => true
  | .swap :: .swap :: _ => false
  | .opcode "OP_NEGATE" :: .opcode "OP_NEGATE" :: _ => false
  | op :: rest => isArithEmitOp op && arithEmitNoFuse rest

/-- From `arithEmitNoFuse (op :: rest)` (and `op` not opening a forbidden
window with `rest`) recover `isArithEmitOp op` and `arithEmitNoFuse rest`.
The two forbidden-window head shapes are handled by the caller's `cases`. -/
private theorem arithEmitNoFuse_cons_tail
    (op : StackOp) (rest : List StackOp)
    (h : arithEmitNoFuse (op :: rest) = true) :
    isArithEmitOp op = true ∧ arithEmitNoFuse rest = true := by
  cases op with
  | swap =>
      cases rest with
      | nil => exact ⟨rfl, rfl⟩
      | cons op2 rest2 =>
          cases op2 with
          | swap => rw [show arithEmitNoFuse (StackOp.swap :: StackOp.swap :: rest2) = false from rfl] at h; exact absurd h (by decide)
          | _ => exact Bool.and_eq_true_iff.mp h
  | opcode c =>
      cases rest with
      | nil =>
          refine ⟨?_, rfl⟩
          simpa [arithEmitNoFuse] using h
      | cons op2 rest2 =>
          by_cases hc : c = "OP_NEGATE"
          · subst hc
            cases op2 with
            | opcode c2 =>
                by_cases hc2 : c2 = "OP_NEGATE"
                · subst hc2
                  rw [show arithEmitNoFuse (StackOp.opcode "OP_NEGATE" :: StackOp.opcode "OP_NEGATE" :: rest2) = false from rfl] at h
                  exact absurd h (by decide)
                · refine Bool.and_eq_true_iff.mp ?_
                  simpa [arithEmitNoFuse, hc2] using h
            | _ => exact Bool.and_eq_true_iff.mp (by simpa [arithEmitNoFuse] using h)
          · exact Bool.and_eq_true_iff.mp (by simpa [arithEmitNoFuse, hc] using h)
  | push _ => simp only [arithEmitNoFuse, isArithEmitOp, Bool.false_and, reduceCtorEq] at h
  | dup => simp only [arithEmitNoFuse, isArithEmitOp, Bool.false_and, reduceCtorEq] at h
  | roll _ => simp only [arithEmitNoFuse, isArithEmitOp, Bool.false_and, reduceCtorEq] at h
  | pick _ => simp only [arithEmitNoFuse, isArithEmitOp, Bool.false_and, reduceCtorEq] at h
  | pickStruct _ => simp only [arithEmitNoFuse, isArithEmitOp, Bool.false_and, reduceCtorEq] at h
  | drop => simp only [arithEmitNoFuse, isArithEmitOp, Bool.false_and, reduceCtorEq] at h
  | nip => simp only [arithEmitNoFuse, isArithEmitOp, Bool.false_and, reduceCtorEq] at h
  | over => simp only [arithEmitNoFuse, isArithEmitOp, Bool.false_and, reduceCtorEq] at h
  | rot => simp only [arithEmitNoFuse, isArithEmitOp, Bool.false_and, reduceCtorEq] at h
  | tuck => simp only [arithEmitNoFuse, isArithEmitOp, Bool.false_and, reduceCtorEq] at h
  | ifOp _ _ => simp only [arithEmitNoFuse, isArithEmitOp, Bool.false_and, reduceCtorEq] at h
  | placeholder _ _ => simp only [arithEmitNoFuse, isArithEmitOp, Bool.false_and, reduceCtorEq] at h
  | pushCodesepIndex => simp only [arithEmitNoFuse, isArithEmitOp, Bool.false_and, reduceCtorEq] at h
  | rawBytes _ => simp only [arithEmitNoFuse, isArithEmitOp, Bool.false_and, reduceCtorEq] at h

/-- Reduction (constructor side): an `.opcode c` head with `c ≠ "OP_NEGATE"`
never opens the `[OP_NEGATE,OP_NEGATE]` window, so `arithEmitNoFuse` peels
it to `isArithEmitOp (.opcode c) && arithEmitNoFuse rest`. -/
theorem arithEmitNoFuse_cons_opcode_nonNeg (c : String) (rest : List StackOp)
    (hc : c ≠ "OP_NEGATE") :
    arithEmitNoFuse (.opcode c :: rest) = (isArithEmitOp (.opcode c) && arithEmitNoFuse rest) := by
  rw [arithEmitNoFuse]
  · intro tail heq _; exact absurd heq (by simp)
  · intro tail heq _; injection heq with hcEq; exact hc hcEq

/-- Reduction (constructor side): a `.swap` head followed by a non-`.swap`
op never opens the `[swap,swap]` window. Stated for the binOp chunk's
`.swap :: .opcode binop :: tail` shape (second op is `.opcode`, never
`.swap`), where the reduction is definitional. -/
theorem arithEmitNoFuse_cons_swap_opcode (binop : String) (tail : List StackOp) :
    arithEmitNoFuse (.swap :: .opcode binop :: tail)
      = arithEmitNoFuse (.opcode binop :: tail) := rfl

/-- `isArithEmitOp (.opcode c) = true` pins `c` to one of the four arith
opcodes. -/
private theorem arithEmitOpcode_cases (c : String)
    (h : isArithEmitOp (.opcode c) = true) :
    c = "OP_ADD" ∨ c = "OP_SUB" ∨ c = "OP_MUL" ∨ c = "OP_NEGATE" := by
  simp only [isArithEmitOp, Bool.or_eq_true, beq_iff_eq] at h
  rcases h with ((h | h) | h) | h
  · exact Or.inl h
  · exact Or.inr (Or.inl h)
  · exact Or.inr (Or.inr (Or.inl h))
  · exact Or.inr (Or.inr (Or.inr h))

/-! ### Wave 38 — the per-rule identity lemmas on `arithEmitNoFuse` lists

Each of the 18 `peepholePassAllFlat` rules + the 2 `peepholePostFold`
flat rules is the identity on an `arithEmitNoFuse` list. The push-rooted
rules never fire (no `.push`); the opcode/constructor-pair rules whose
trigger ops are outside `{OP_ADD,OP_SUB,OP_MUL,OP_NEGATE,.swap}` never
fire; `applyDoubleSwap`/`applyDoubleNegate` fire only on the two windows
the predicate forbids. The proofs share one shape: induct on `ops`, peel
the head with `arithEmitNoFuse_cons_tail`, pin a `.opcode` head to one of
the four arith opcodes with `arithEmitOpcode_cases`, and (for the two
window rules) case on the second op to expose the forbidden adjacency. -/

private theorem applyDropAfterPush_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyDropAfterPush ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyDropAfterPush, ih hRest]
      | opcode c => simp only [applyDropAfterPush, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyDupDrop_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyDupDrop ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyDupDrop, ih hRest]
      | opcode c => simp only [applyDupDrop, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyDoubleSwap_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyDoubleSwap ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap =>
          cases rest with
          | nil => rfl
          | cons op2 rest2 =>
              obtain ⟨hOp2, _⟩ := arithEmitNoFuse_cons_tail op2 rest2 hRest
              cases op2 with
              | swap =>
                  rw [show arithEmitNoFuse (StackOp.swap :: StackOp.swap :: rest2) = false from rfl] at h
                  exact absurd h (by decide)
              | opcode c =>
                  rw [show applyDoubleSwap (StackOp.swap :: StackOp.opcode c :: rest2)
                        = StackOp.swap :: applyDoubleSwap (StackOp.opcode c :: rest2) from rfl, ih hRest]
              | _ => exact absurd hOp2 (by simp only [isArithEmitOp]; decide)
      | opcode c => simp only [applyDoubleSwap, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyEqualVerifyFuse_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyEqualVerifyFuse ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyEqualVerifyFuse, ih hRest]
      | opcode c =>
          rcases arithEmitOpcode_cases c hOp with hc | hc | hc | hc <;> subst hc <;>
            simp [applyEqualVerifyFuse, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyCheckSigVerifyFuse_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyCheckSigVerifyFuse ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyCheckSigVerifyFuse, ih hRest]
      | opcode c =>
          rcases arithEmitOpcode_cases c hOp with hc | hc | hc | hc <;> subst hc <;>
            simp [applyCheckSigVerifyFuse, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyCheckMultiSigVerifyFuse_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true →
      applyCheckMultiSigVerifyFuse ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyCheckMultiSigVerifyFuse, ih hRest]
      | opcode c =>
          rcases arithEmitOpcode_cases c hOp with hc | hc | hc | hc <;> subst hc <;>
            simp [applyCheckMultiSigVerifyFuse, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyNumEqualVerifyFuse_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyNumEqualVerifyFuse ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyNumEqualVerifyFuse, ih hRest]
      | opcode c =>
          rcases arithEmitOpcode_cases c hOp with hc | hc | hc | hc <;> subst hc <;>
            simp [applyNumEqualVerifyFuse, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyZeroNumEqual_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyZeroNumEqual ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyZeroNumEqual, ih hRest]
      | opcode c => simp only [applyZeroNumEqual, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyDoubleSha256_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyDoubleSha256 ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyDoubleSha256, ih hRest]
      | opcode c =>
          rcases arithEmitOpcode_cases c hOp with hc | hc | hc | hc <;> subst hc <;>
            simp [applyDoubleSha256, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyDoubleDrop_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyDoubleDrop ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyDoubleDrop, ih hRest]
      | opcode c => simp only [applyDoubleDrop, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyDoubleOver_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyDoubleOver ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyDoubleOver, ih hRest]
      | opcode c => simp only [applyDoubleOver, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyGuardedDoubleNot_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyGuardedDoubleNot ops = ops := by
  intro ops
  suffices ∀ (prev : Bool) (xs : List StackOp), arithEmitNoFuse xs = true →
      applyGuardedDoubleNotAux prev xs = xs from this false ops
  intro prev xs
  induction xs generalizing prev with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap =>
          rw [show applyGuardedDoubleNotAux prev (.swap :: rest) =
                .swap :: applyGuardedDoubleNotAux false rest from rfl, ih false hRest]
      | opcode c =>
          rcases arithEmitOpcode_cases c hOp with hc | hc | hc | hc <;> subst hc <;>
            (rw [show applyGuardedDoubleNotAux prev (.opcode _ :: rest) =
                  .opcode _ :: applyGuardedDoubleNotAux false rest from rfl, ih false hRest])
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyDoubleNegate_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyDoubleNegate ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyDoubleNegate, ih hRest]
      | opcode c =>
          rcases arithEmitOpcode_cases c hOp with hc | hc | hc | hc <;> subst hc
          · rw [show applyDoubleNegate (StackOp.opcode "OP_ADD" :: rest)
                  = StackOp.opcode "OP_ADD" :: applyDoubleNegate rest from rfl, ih hRest]
          · rw [show applyDoubleNegate (StackOp.opcode "OP_SUB" :: rest)
                  = StackOp.opcode "OP_SUB" :: applyDoubleNegate rest from rfl, ih hRest]
          · rw [show applyDoubleNegate (StackOp.opcode "OP_MUL" :: rest)
                  = StackOp.opcode "OP_MUL" :: applyDoubleNegate rest from rfl, ih hRest]
          · cases rest with
            | nil => rfl
            | cons op2 rest2 =>
                obtain ⟨hOp2, _⟩ := arithEmitNoFuse_cons_tail op2 rest2 hRest
                cases op2 with
                | swap =>
                    rw [show applyDoubleNegate (StackOp.opcode "OP_NEGATE" :: StackOp.swap :: rest2)
                          = StackOp.opcode "OP_NEGATE" :: applyDoubleNegate (StackOp.swap :: rest2) from rfl, ih hRest]
                | opcode c2 =>
                    by_cases hc2 : c2 = "OP_NEGATE"
                    · subst hc2
                      rw [show arithEmitNoFuse (StackOp.opcode "OP_NEGATE" :: StackOp.opcode "OP_NEGATE" :: rest2) = false from rfl] at h
                      exact absurd h (by decide)
                    · have hred : applyDoubleNegate (StackOp.opcode "OP_NEGATE" :: StackOp.opcode c2 :: rest2)
                            = StackOp.opcode "OP_NEGATE" :: applyDoubleNegate (StackOp.opcode c2 :: rest2) := by
                          rw [applyDoubleNegate]
                          intro rest _ heq
                          injection heq with hh _
                          injection hh with hc
                          exact hc2 hc
                      rw [hred, ih hRest]
                | _ => exact absurd hOp2 (by simp only [isArithEmitOp]; decide)
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyOneSub_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyOneSub ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyOneSub, ih hRest]
      | opcode c => simp only [applyOneSub, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyOneAdd_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyOneAdd ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyOneAdd, ih hRest]
      | opcode c => simp only [applyOneAdd, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applySubZero_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applySubZero ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applySubZero, ih hRest]
      | opcode c => simp only [applySubZero, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyAddZero_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyAddZero ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyAddZero, ih hRest]
      | opcode c => simp only [applyAddZero, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyPushPushMul_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyPushPushMul ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyPushPushMul, ih hRest]
      | opcode c => simp only [applyPushPushMul, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyPushPushSub_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyPushPushSub ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyPushPushSub, ih hRest]
      | opcode c => simp only [applyPushPushSub, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyPushPushAdd_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyPushPushAdd ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyPushPushAdd, ih hRest]
      | opcode c => simp only [applyPushPushAdd, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyPushOneAdd_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyPushOneAdd ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyPushOneAdd, ih hRest]
      | opcode c => simp only [applyPushOneAdd, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

private theorem applyPushOneSub_eq_self_of_arithEmit :
    ∀ (ops : List StackOp), arithEmitNoFuse ops = true → applyPushOneSub ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := arithEmitNoFuse_cons_tail op rest h
      cases op with
      | swap => simp only [applyPushOneSub, ih hRest]
      | opcode c => simp only [applyPushOneSub, ih hRest]
      | _ => exact absurd hOp (by simp only [isArithEmitOp]; decide)

/-- **Wave 38 — `peepholePassAllFlat` is the identity on the refined
emittable-arith op shape.** All 18 sub-rules are the identity (above), so
their composition is. -/
theorem peepholePassAllFlat_eq_self_of_arithEmit
    (ops : List StackOp) (h : arithEmitNoFuse ops = true) :
    peepholePassAllFlat ops = ops := by
  unfold peepholePassAllFlat passAllInner15 passStage4 passStage3 passStage2 passStage1
  rw [applyDropAfterPush_eq_self_of_arithEmit ops h,
      applyDupDrop_eq_self_of_arithEmit ops h,
      applyDoubleSwap_eq_self_of_arithEmit ops h,
      applyPushPushAdd_eq_self_of_arithEmit ops h,
      applyPushPushSub_eq_self_of_arithEmit ops h,
      applyPushPushMul_eq_self_of_arithEmit ops h,
      applyOneAdd_eq_self_of_arithEmit ops h,
      applyOneSub_eq_self_of_arithEmit ops h,
      applyGuardedDoubleNot_eq_self_of_arithEmit ops h,
      applyDoubleOver_eq_self_of_arithEmit ops h,
      applyDoubleDrop_eq_self_of_arithEmit ops h,
      applyDoubleSha256_eq_self_of_arithEmit ops h,
      applyCheckMultiSigVerifyFuse_eq_self_of_arithEmit ops h,
      applyZeroNumEqual_eq_self_of_arithEmit ops h,
      applyNumEqualVerifyFuse_eq_self_of_arithEmit ops h,
      applyCheckSigVerifyFuse_eq_self_of_arithEmit ops h,
      applyEqualVerifyFuse_eq_self_of_arithEmit ops h]

/-- `postFoldList` is the identity on `noIfOp` lists: it only rewrites
`.ifOp` branches, absent here. -/
private theorem postFoldList_eq_self_of_noIfOp :
    ∀ (ops : List StackOp), noIfOp ops → postFoldList ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
      intro hNo
      cases op with
      | ifOp _ _ => exact absurd hNo (by simp [noIfOp])
      | _ =>
          have hRest : noIfOp rest := by simpa only [noIfOp] using hNo
          simp only [postFoldList, postFoldOp, ih hRest]

/-- **Wave 38 — `peepholePostFold` is the identity on the refined
emittable-arith op shape.** `postFoldList` is the identity (no `.ifOp`),
and the two flat post-fold rules (`applyPushOneAdd`/`applyPushOneSub`)
fire only on a leading `.push`, absent here. -/
theorem peepholePostFold_eq_self_of_arithEmit
    (ops : List StackOp) (hNoIf : noIfOp ops) (h : arithEmitNoFuse ops = true) :
    peepholePostFold ops = ops := by
  unfold peepholePostFold
  rw [postFoldList_eq_self_of_noIfOp ops hNoIf,
      applyPushOneAdd_eq_self_of_arithEmit ops h,
      applyPushOneSub_eq_self_of_arithEmit ops h]

/-! ### Wave 42 — per-pass `.ifOp` identity on arith-fixed branches (M3 substrate)

The four production peephole passes (`peepholePassAll`, `peepholePostFold`,
`peepholeChainFold`, `peepholeRollPickFold`) each recurse into `.ifOp`
branches via a private mutual recursor (`preprocessOp` / `postFoldOp` /
`chainFoldOp` / `rollPickOp`).  For the `if_val` op-shape we need each pass
to be the literal identity on a singleton `[.ifOp thn (some els)]` whose
branches are themselves fixpoints of that pass.

The branch fixpoints are supplied as hypotheses (the caller derives them
from the wave-38 arith identities on the emittable-arith branch lowerings).
The `.ifOp`-arm of each recursor rebuilds the node from the per-branch pass
applied to each branch, so the singleton-`.ifOp` reduction + the branch
fixpoints close each identity. -/

/-- `peepholePassAllFlat` is the identity on a singleton `.ifOp`: the
`.ifOp` head matches none of the 19 flat rewrite rules (each rule's
catch-all arm peels the head and recurses on `[]`). -/
private theorem peepholePassAllFlat_singleton_ifOp
    (thn : List StackOp) (els : Option (List StackOp)) :
    peepholePassAllFlat [.ifOp thn els] = [.ifOp thn els] := by
  unfold peepholePassAllFlat passAllInner15 passStage4 passStage3 passStage2 passStage1
  rfl

/-- `preprocessOp` on an `.ifOp` rebuilds the node from `peepholePassAll`
applied to each branch (the `.ifOp` arm runs the same flat-pass-after-
forward-preprocess pipeline that `peepholePassAll` is). -/
private theorem preprocessOp_ifOp_eq
    (thn : List StackOp) (els : List StackOp) :
    preprocessOp (.ifOp thn (some els))
      = .ifOp (peepholePassAll thn) (some (peepholePassAll els)) := by
  unfold preprocessOp peepholePassAll preprocessIfOps
  rfl

/-- `peepholePassAll` is the identity on a singleton `[.ifOp thn (some els)]`
whose branches are each `peepholePassAll`-fixpoints. -/
theorem peepholePassAll_singleton_ifOp_id
    (thn els : List StackOp)
    (hThn : peepholePassAll thn = thn)
    (hEls : peepholePassAll els = els) :
    peepholePassAll [.ifOp thn (some els)] = [.ifOp thn (some els)] := by
  unfold peepholePassAll preprocessIfOps
  show peepholePassAllFlat ((preprocessOpListReversedAux [.ifOp thn (some els)] []).reverse)
    = [.ifOp thn (some els)]
  have hAux : (preprocessOpListReversedAux [.ifOp thn (some els)] []).reverse
      = [preprocessOp (.ifOp thn (some els))] := by
    unfold preprocessOpListReversedAux preprocessOpListReversedAux
    simp
  rw [hAux, preprocessOp_ifOp_eq thn els, hThn, hEls]
  exact peepholePassAllFlat_singleton_ifOp thn (some els)

/-- `postFoldOp` on an `.ifOp` rebuilds the node from `peepholePostFold`
applied to each branch. -/
private theorem postFoldOp_ifOp_eq
    (thn : List StackOp) (els : List StackOp) :
    postFoldOp (.ifOp thn (some els))
      = .ifOp (peepholePostFold thn) (some (peepholePostFold els)) := by
  unfold postFoldOp peepholePostFold
  rfl

/-- `peepholePostFold` is the identity on a singleton `[.ifOp thn (some els)]`
whose branches are each `peepholePostFold`-fixpoints. -/
theorem peepholePostFold_singleton_ifOp_id
    (thn els : List StackOp)
    (hThn : peepholePostFold thn = thn)
    (hEls : peepholePostFold els = els) :
    peepholePostFold [.ifOp thn (some els)] = [.ifOp thn (some els)] := by
  unfold peepholePostFold
  show applyPushOneSub (applyPushOneAdd (postFoldList [.ifOp thn (some els)]))
    = [.ifOp thn (some els)]
  have hList : postFoldList [.ifOp thn (some els)]
      = [.ifOp (peepholePostFold thn) (some (peepholePostFold els))] := by
    show postFoldOp (.ifOp thn (some els)) :: postFoldList [] = _
    rw [postFoldOp_ifOp_eq thn els]
    rfl
  rw [hList, hThn, hEls]
  simp only [applyPushOneAdd, applyPushOneSub]

/-- `chainFoldOp` on an `.ifOp` rebuilds the node from `peepholeChainFold`
applied to each branch. -/
private theorem chainFoldOp_ifOp_eq
    (thn : List StackOp) (els : List StackOp) :
    chainFoldOp (.ifOp thn (some els))
      = .ifOp (peepholeChainFold thn) (some (peepholeChainFold els)) := by
  unfold chainFoldOp peepholeChainFold
  rfl

/-- `chainFoldFixpointFlat` is the identity on a singleton `[.ifOp a b]`:
the two 4-op chain-fold rules only fire on `.push`-led windows, so the step
returns the input and the fixpoint stabilises immediately. -/
private theorem chainFoldFixpointFlat_singleton_ifOp
    (a : List StackOp) (b : Option (List StackOp)) :
    ∀ (fuel : Nat), chainFoldFixpointFlat fuel [.ifOp a b] = [.ifOp a b] := by
  intro fuel
  cases fuel with
  | zero => simp [chainFoldFixpointFlat]
  | succ k =>
      unfold chainFoldFixpointFlat
      have hStep : applyPushAddPushSub (applyPushAddPushAdd [.ifOp a b])
          = [.ifOp a b] := by
        simp only [applyPushAddPushAdd, applyPushAddPushSub]
      simp [hStep]

/-- `peepholeChainFold` is the identity on a singleton `[.ifOp thn (some els)]`
whose branches are each `peepholeChainFold`-fixpoints. -/
theorem peepholeChainFold_singleton_ifOp_id
    (thn els : List StackOp)
    (hThn : peepholeChainFold thn = thn)
    (hEls : peepholeChainFold els = els) :
    peepholeChainFold [.ifOp thn (some els)] = [.ifOp thn (some els)] := by
  unfold peepholeChainFold
  have hList : chainFoldListTRgo [.ifOp thn (some els)] []
      = [.ifOp (peepholeChainFold thn) (some (peepholeChainFold els))] := by
    rw [chainFoldListTRgo, chainFoldListTRgo]
    show ([chainFoldOp (.ifOp thn (some els))]).reverse = _
    rw [chainFoldOp_ifOp_eq thn els]
    rfl
  rw [hList, hThn, hEls]
  exact chainFoldFixpointFlat_singleton_ifOp thn (some els) 64

/-- `rollPickOp` on an `.ifOp` rebuilds the node from `peepholeRollPickFold`
applied to each branch. -/
private theorem rollPickOp_ifOp_eq
    (thn : List StackOp) (els : List StackOp) :
    rollPickOp (.ifOp thn (some els))
      = .ifOp (peepholeRollPickFold thn) (some (peepholeRollPickFold els)) := by
  unfold rollPickOp peepholeRollPickFold
  rfl

/-- `rollPickFixpointFlat` is the identity on a singleton `[.ifOp a b]`:
the five roll/pick rules only fire on `.roll`/`.pick` heads, so the step
returns the input. -/
private theorem rollPickFixpointFlat_singleton_ifOp
    (a : List StackOp) (b : Option (List StackOp)) :
    rollPickFixpointFlat 64 [.ifOp a b] = [.ifOp a b] := by
  unfold rollPickFixpointFlat
  rw [applyRollPickFold_eq_self_of_flatNoop]
  · rfl
  intro op hOp
  rw [List.mem_singleton] at hOp
  subst hOp
  exact True.intro

/-- `peepholeRollPickFold` is the identity on a singleton `[.ifOp thn (some els)]`
whose branches are each `peepholeRollPickFold`-fixpoints. -/
theorem peepholeRollPickFold_singleton_ifOp_id
    (thn els : List StackOp)
    (hThn : peepholeRollPickFold thn = thn)
    (hEls : peepholeRollPickFold els = els) :
    peepholeRollPickFold [.ifOp thn (some els)] = [.ifOp thn (some els)] := by
  unfold peepholeRollPickFold
  have hList : rollPickListTRgo [.ifOp thn (some els)] []
      = [.ifOp (peepholeRollPickFold thn) (some (peepholeRollPickFold els))] := by
    rw [rollPickListTRgo, rollPickListTRgo]
    show ([rollPickOp (.ifOp thn (some els))]).reverse = _
    rw [rollPickOp_ifOp_eq thn els]
    rfl
  rw [hList, hThn, hEls]
  exact rollPickFixpointFlat_singleton_ifOp thn (some els)

/-! ### Wave 42 — smoke tests for the four `.ifOp` per-pass identities

Each pass is the identity on `[.ifOp arithBranch1 (some arithBranch2)]`
where both branches are concrete emittable-arith op lists (no `.push`,
no `.ifOp`, no fusable adjacency), so each branch is a per-pass fixpoint
discharged by the wave-38 / earlier identities. -/

private def wave42IfOpBranchA : List StackOp :=
  [.swap, .opcode "OP_ADD"]

private def wave42IfOpBranchB : List StackOp :=
  [.opcode "OP_NEGATE"]

private theorem wave42_branchA_arithEmit : arithEmitNoFuse wave42IfOpBranchA = true := by
  unfold wave42IfOpBranchA; decide

private theorem wave42_branchB_arithEmit : arithEmitNoFuse wave42IfOpBranchB = true := by
  unfold wave42IfOpBranchB; decide

private theorem wave42_branchA_noIf : noIfOp wave42IfOpBranchA := by
  unfold wave42IfOpBranchA; decide

private theorem wave42_branchB_noIf : noIfOp wave42IfOpBranchB := by
  unfold wave42IfOpBranchB; decide

private theorem wave42_branchA_pushFree : pushFree wave42IfOpBranchA := by
  unfold wave42IfOpBranchA; decide

private theorem wave42_branchB_pushFree : pushFree wave42IfOpBranchB := by
  unfold wave42IfOpBranchB; decide

private theorem wave42_branchA_rpNoop : rollPickFoldFlatNoop wave42IfOpBranchA := by
  intro op hOp; unfold wave42IfOpBranchA at hOp
  rcases List.mem_cons.mp hOp with h | h
  · subst h; exact True.intro
  · rw [List.mem_singleton] at h; subst h; exact True.intro

private theorem wave42_branchB_rpNoop : rollPickFoldFlatNoop wave42IfOpBranchB := by
  intro op hOp; unfold wave42IfOpBranchB at hOp
  rw [List.mem_singleton] at hOp; subst hOp; exact True.intro

-- PassAll smoke.
example :
    peepholePassAll [.ifOp wave42IfOpBranchA (some wave42IfOpBranchB)]
      = [.ifOp wave42IfOpBranchA (some wave42IfOpBranchB)] :=
  peepholePassAll_singleton_ifOp_id wave42IfOpBranchA wave42IfOpBranchB
    (by rw [peepholePassAll_eq_flat_of_noIfOp _ wave42_branchA_noIf];
        exact peepholePassAllFlat_eq_self_of_arithEmit _ wave42_branchA_arithEmit)
    (by rw [peepholePassAll_eq_flat_of_noIfOp _ wave42_branchB_noIf];
        exact peepholePassAllFlat_eq_self_of_arithEmit _ wave42_branchB_arithEmit)

-- PostFold smoke.
example :
    peepholePostFold [.ifOp wave42IfOpBranchA (some wave42IfOpBranchB)]
      = [.ifOp wave42IfOpBranchA (some wave42IfOpBranchB)] :=
  peepholePostFold_singleton_ifOp_id wave42IfOpBranchA wave42IfOpBranchB
    (peepholePostFold_eq_self_of_arithEmit _ wave42_branchA_noIf wave42_branchA_arithEmit)
    (peepholePostFold_eq_self_of_arithEmit _ wave42_branchB_noIf wave42_branchB_arithEmit)

-- ChainFold smoke.
example :
    peepholeChainFold [.ifOp wave42IfOpBranchA (some wave42IfOpBranchB)]
      = [.ifOp wave42IfOpBranchA (some wave42IfOpBranchB)] :=
  peepholeChainFold_singleton_ifOp_id wave42IfOpBranchA wave42IfOpBranchB
    (peepholeChainFold_eq_self_of_noIfOp_pushFree _ wave42_branchA_noIf wave42_branchA_pushFree)
    (peepholeChainFold_eq_self_of_noIfOp_pushFree _ wave42_branchB_noIf wave42_branchB_pushFree)

-- RollPickFold smoke.
example :
    peepholeRollPickFold [.ifOp wave42IfOpBranchA (some wave42IfOpBranchB)]
      = [.ifOp wave42IfOpBranchA (some wave42IfOpBranchB)] :=
  peepholeRollPickFold_singleton_ifOp_id wave42IfOpBranchA wave42IfOpBranchB
    (peepholeRollPickFold_eq_self_of_noIfOp_flatNoop _ wave42_branchA_noIf wave42_branchA_rpNoop)
    (peepholeRollPickFold_eq_self_of_noIfOp_flatNoop _ wave42_branchB_noIf wave42_branchB_rpNoop)

/-! ### Wave 48 — `mathByteEmitNoFuse`: the peephole-identity substrate for the
single-arg math_byte fragment (M3 substrate)

The single-arg math_byte fragment (`abs`/`len`/`bin2num`/`toByteString` in the
depth-0 copy regime) lowers each binding to `loadRef ++ builtinOpcode`:
* `abs` → `[.dup, .opcode "OP_ABS"]`
* `len` → `[.dup, .opcode "OP_SIZE", .opcode "OP_NIP"]`
* `bin2num` → `[.dup, .opcode "OP_BIN2NUM"]`
* `toByteString` → `[.dup]`  (bare `loadRef`, no opcode)

So the whole lowered body is a list drawn from
`{.dup, OP_ABS, OP_SIZE, OP_NIP, OP_BIN2NUM}`.  Checking every flat
`peepholePassAllFlat` rule + the two `peepholePostFold` flat rules against
this op set:

* the 11 push-rooted rules (`applyDropAfterPush`, `applyAddZero`,
  `applySubZero`, `applyOneAdd`, `applyOneSub`, `applyPushOneAdd`,
  `applyPushOneSub`, `applyPushPushAdd/Sub/Mul`, `applyZeroNumEqual`) never
  fire — no `.push` op is present;
* the opcode/constructor-pair rules (`applyDupDrop` `[dup,drop]`,
  `applyDoubleSwap` `[swap,swap]`, `applyDoubleNot` `[OP_NOT,OP_NOT]`,
  `applyDoubleNegate` `[OP_NEGATE,OP_NEGATE]`, `applyDoubleSha256`
  `[OP_SHA256,OP_SHA256]`, `applyDoubleOver` `[over,over]`, `applyDoubleDrop`
  `[drop,drop]`, the three verify-fuses) never fire — their trigger ops
  (`.drop`, `.swap`, `.over`, `OP_NOT`, `OP_NEGATE`, `OP_SHA256`, `OP_EQUAL`,
  `OP_VERIFY`, `OP_CHECKSIG`, `OP_NUMEQUAL`) are all OUTSIDE the math_byte op
  set.  In particular the only fusable two-op window that COULD arise from a
  bare-`toByteString` chunk followed by another chunk is `[.dup, .dup]`, and
  NO rule has a `.dup :: .dup` head (`applyDupDrop` needs `.dup :: .drop`).

So — UNLIKE arith — `mathByteEmitNoFuse` needs no forbidden-window exclusion:
"every op is a math_byte emit op" suffices.  The four production passes are
each the literal identity. -/

/-- A single math_byte emit op: `.dup` (the depth-0 copy load) or one of the
four opcodes the single-arg math_byte fragment lowers to. -/
def isMathByteEmitOp : StackOp → Bool
  | .dup => true
  | .opcode c => c == "OP_ABS" || c == "OP_SIZE" || c == "OP_NIP" || c == "OP_BIN2NUM"
  | _ => false

/-- Structural shape of a lowered single-arg math_byte op list: every op is
`isMathByteEmitOp`.  No fusable-adjacency exclusion is needed (no peephole
rule fires on this op set). -/
def mathByteEmitNoFuse : List StackOp → Bool
  | [] => true
  | op :: rest => isMathByteEmitOp op && mathByteEmitNoFuse rest

/-- From `mathByteEmitNoFuse (op :: rest)` recover `isMathByteEmitOp op` and
`mathByteEmitNoFuse rest`. -/
private theorem mathByteEmitNoFuse_cons_tail
    (op : StackOp) (rest : List StackOp)
    (h : mathByteEmitNoFuse (op :: rest) = true) :
    isMathByteEmitOp op = true ∧ mathByteEmitNoFuse rest = true :=
  Bool.and_eq_true_iff.mp (by simpa only [mathByteEmitNoFuse] using h)

/-- A math_byte emit op is `.dup` or one of the four named opcodes. -/
private theorem isMathByteEmitOp_cases (op : StackOp) (h : isMathByteEmitOp op = true) :
    op = .dup ∨ op = .opcode "OP_ABS" ∨ op = .opcode "OP_SIZE"
      ∨ op = .opcode "OP_NIP" ∨ op = .opcode "OP_BIN2NUM" := by
  cases op with
  | dup => exact Or.inl rfl
  | opcode c =>
      simp only [isMathByteEmitOp, Bool.or_eq_true, beq_iff_eq] at h
      rcases h with ((h | h) | h) | h
      · exact Or.inr (Or.inl (by rw [h]))
      · exact Or.inr (Or.inr (Or.inl (by rw [h])))
      · exact Or.inr (Or.inr (Or.inr (Or.inl (by rw [h]))))
      · exact Or.inr (Or.inr (Or.inr (Or.inr (by rw [h]))))
  | _ => exact absurd h (by simp only [isMathByteEmitOp]; decide)

/-- Generic per-rule peeler.  A flat rewrite rule `r` that
* is the identity on `[]` (`hNil`), and
* peels a `.opcode c` head with `c ∈ {OP_ABS,OP_SIZE,OP_NIP,OP_BIN2NUM}`
  (`hOpcode`), and
* peels a `.dup` head whenever the next op (if any) is itself a math_byte emit
  op (`hDup` — the `.dup`-followed-by-math_byte case never opens a fusion
  window since no rule has a `.dup`-after-math_byte trigger),
is the identity on a `mathByteEmitNoFuse` list. -/
private theorem mathByteFlatRule_id
    (r : List StackOp → List StackOp)
    (hNil : r [] = [])
    (hOpcode : ∀ (c : String) (rest : List StackOp),
      (c = "OP_ABS" ∨ c = "OP_SIZE" ∨ c = "OP_NIP" ∨ c = "OP_BIN2NUM") →
      r (.opcode c :: rest) = .opcode c :: r rest)
    (hDup : ∀ (rest : List StackOp),
      mathByteEmitNoFuse rest = true → r (.dup :: rest) = .dup :: r rest) :
    ∀ (ops : List StackOp), mathByteEmitNoFuse ops = true → r ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; exact hNil
  | cons op rest ih =>
      intro h
      obtain ⟨hOp, hRest⟩ := mathByteEmitNoFuse_cons_tail op rest h
      rcases isMathByteEmitOp_cases op hOp with hE | hE | hE | hE | hE
      · subst hE; rw [hDup rest hRest, ih hRest]
      · subst hE; rw [hOpcode "OP_ABS" rest (Or.inl rfl), ih hRest]
      · subst hE; rw [hOpcode "OP_SIZE" rest (Or.inr (Or.inl rfl)), ih hRest]
      · subst hE; rw [hOpcode "OP_NIP" rest (Or.inr (Or.inr (Or.inl rfl))), ih hRest]
      · subst hE; rw [hOpcode "OP_BIN2NUM" rest (Or.inr (Or.inr (Or.inr rfl))), ih hRest]

/-- The `.dup` peeler for `applyDupDrop`: a `.dup` head followed by a
math_byte emit op never opens the `[dup,drop]` window (`.drop` is not
math_byte). -/
private theorem applyDupDrop_dup_peel
    (rest : List StackOp) (h : mathByteEmitNoFuse rest = true) :
    applyDupDrop (.dup :: rest) = .dup :: applyDupDrop rest := by
  cases rest with
  | nil => rfl
  | cons o2 r2 =>
      obtain ⟨hO2, _⟩ := mathByteEmitNoFuse_cons_tail o2 r2 h
      cases o2 with
      | drop => exact absurd hO2 (by simp only [isMathByteEmitOp]; decide)
      | _ => rfl

/-- **Wave 48 — `peepholePassAllFlat` is the identity on the math_byte emit op
shape.** All 18 sub-rules peel a math_byte head — every rule's `.opcode`-head
peel is definitional (no rule fuses `OP_ABS/OP_SIZE/OP_NIP/OP_BIN2NUM` heads),
and the `.dup` head only risks `applyDupDrop` (`[dup,drop]`), excluded by the
math_byte tail. -/
theorem peepholePassAllFlat_eq_self_of_mathByteEmit
    (ops : List StackOp) (h : mathByteEmitNoFuse ops = true) :
    peepholePassAllFlat ops = ops := by
  -- `.dup` peeler used by 17 rules (all but `applyDupDrop`): definitional.
  have dupId : ∀ (r : List StackOp → List StackOp),
      (∀ (rest : List StackOp), r (.dup :: rest) = .dup :: r rest) →
      ∀ (rest : List StackOp), mathByteEmitNoFuse rest = true →
        r (.dup :: rest) = .dup :: r rest := fun _ hr rest _ => hr rest
  unfold peepholePassAllFlat passAllInner15 passStage4 passStage3 passStage2 passStage1
  rw [mathByteFlatRule_id applyDropAfterPush rfl
        (by intro c rest _; rfl) (dupId applyDropAfterPush (by intro rest; rfl)) ops h,
      mathByteFlatRule_id applyDupDrop rfl
        (by intro c rest _; rfl) applyDupDrop_dup_peel ops h,
      mathByteFlatRule_id applyDoubleSwap rfl
        (by intro c rest _; rfl) (dupId applyDoubleSwap (by intro rest; rfl)) ops h,
      mathByteFlatRule_id applyPushPushAdd rfl
        (by intro c rest _; rfl) (dupId applyPushPushAdd (by intro rest; rfl)) ops h,
      mathByteFlatRule_id applyPushPushSub rfl
        (by intro c rest _; rfl) (dupId applyPushPushSub (by intro rest; rfl)) ops h,
      mathByteFlatRule_id applyPushPushMul rfl
        (by intro c rest _; rfl) (dupId applyPushPushMul (by intro rest; rfl)) ops h,
      mathByteFlatRule_id applyOneAdd rfl
        (by intro c rest _; rfl) (dupId applyOneAdd (by intro rest; rfl)) ops h,
      mathByteFlatRule_id applyOneSub rfl
        (by intro c rest _; rfl) (dupId applyOneSub (by intro rest; rfl)) ops h,
      mathByteFlatRule_id applyGuardedDoubleNot rfl
        (by intro c rest hc; rcases hc with h|h|h|h <;> subst h <;> rfl)
        (dupId applyGuardedDoubleNot (by intro rest; rfl)) ops h,
      mathByteFlatRule_id applyDoubleOver rfl
        (by intro c rest _; rfl) (dupId applyDoubleOver (by intro rest; rfl)) ops h,
      mathByteFlatRule_id applyDoubleDrop rfl
        (by intro c rest _; rfl) (dupId applyDoubleDrop (by intro rest; rfl)) ops h,
      mathByteFlatRule_id applyDoubleSha256 rfl
        (by intro c rest hc; rcases hc with h|h|h|h <;> subst h <;> rfl)
        (dupId applyDoubleSha256 (by intro rest; rfl)) ops h,
      mathByteFlatRule_id applyCheckMultiSigVerifyFuse rfl
        (by intro c rest hc; rcases hc with h|h|h|h <;> subst h <;> rfl)
        (dupId applyCheckMultiSigVerifyFuse (by intro rest; rfl)) ops h,
      mathByteFlatRule_id applyZeroNumEqual rfl
        (by intro c rest _; rfl) (dupId applyZeroNumEqual (by intro rest; rfl)) ops h,
      mathByteFlatRule_id applyNumEqualVerifyFuse rfl
        (by intro c rest hc; rcases hc with h|h|h|h <;> subst h <;> rfl)
        (dupId applyNumEqualVerifyFuse (by intro rest; rfl)) ops h,
      mathByteFlatRule_id applyCheckSigVerifyFuse rfl
        (by intro c rest hc; rcases hc with h|h|h|h <;> subst h <;> rfl)
        (dupId applyCheckSigVerifyFuse (by intro rest; rfl)) ops h,
      mathByteFlatRule_id applyEqualVerifyFuse rfl
        (by intro c rest hc; rcases hc with h|h|h|h <;> subst h <;> rfl)
        (dupId applyEqualVerifyFuse (by intro rest; rfl)) ops h]

/-- A `mathByteEmitNoFuse` list is `noIfOp`: no math_byte emit op is `.ifOp`. -/
theorem noIfOp_of_mathByteEmit (ops : List StackOp)
    (h : mathByteEmitNoFuse ops = true) : noIfOp ops := by
  induction ops with
  | nil => exact True.intro
  | cons op rest ih =>
      obtain ⟨hOp, hRest⟩ := mathByteEmitNoFuse_cons_tail op rest h
      cases op with
      | ifOp _ _ => exact absurd hOp (by simp only [isMathByteEmitOp]; decide)
      | _ => exact ih hRest

/-- A `mathByteEmitNoFuse` list is `pushFree`: no math_byte emit op is
`.push`. -/
theorem pushFree_of_mathByteEmit (ops : List StackOp)
    (h : mathByteEmitNoFuse ops = true) : pushFree ops := by
  induction ops with
  | nil => exact True.intro
  | cons op rest ih =>
      obtain ⟨hOp, hRest⟩ := mathByteEmitNoFuse_cons_tail op rest h
      cases op with
      | push _ => exact absurd hOp (by simp only [isMathByteEmitOp]; decide)
      | _ => exact ih hRest

/-- A `mathByteEmitNoFuse` list is `rollPickFoldFlatNoop`: no math_byte emit op
is a foldable roll/pick. -/
theorem rollPickFoldFlatNoop_of_mathByteEmit (ops : List StackOp)
    (h : mathByteEmitNoFuse ops = true) : rollPickFoldFlatNoop ops := by
  intro op hMem
  induction ops with
  | nil => exact absurd hMem (by simp)
  | cons hd tl ih =>
      obtain ⟨hHd, hRest⟩ := mathByteEmitNoFuse_cons_tail hd tl h
      rcases List.mem_cons.mp hMem with hEq | hTail
      · subst hEq
        cases op with
        | roll d => exact absurd hHd (by simp only [isMathByteEmitOp]; decide)
        | pick d => exact absurd hHd (by simp only [isMathByteEmitOp]; decide)
        | rot => exact absurd hHd (by simp only [isMathByteEmitOp]; decide)
        | _ => exact True.intro
      · exact ih hRest hTail

/-- `applyPushOneAdd` is the identity on a `pushFree` list: it fires only on a
leading `.push (.bigint _)`, absent here. -/
private theorem applyPushOneAdd_eq_self_of_pushFree
    (ops : List StackOp) (h : pushFree ops) : applyPushOneAdd ops = ops := by
  induction ops with
  | nil => rfl
  | cons op rest ih =>
      cases op with
      | push _ => exact (show False from h).elim
      | _ => simp only [applyPushOneAdd, ih (by simpa only [pushFree] using h)]

/-- `applyPushOneSub` is the identity on a `pushFree` list (symmetric). -/
private theorem applyPushOneSub_eq_self_of_pushFree
    (ops : List StackOp) (h : pushFree ops) : applyPushOneSub ops = ops := by
  induction ops with
  | nil => rfl
  | cons op rest ih =>
      cases op with
      | push _ => exact (show False from h).elim
      | _ => simp only [applyPushOneSub, ih (by simpa only [pushFree] using h)]

/-- **Wave 48 — `peepholePostFold` is the identity on the math_byte emit op
shape.** `postFoldList` is the identity (no `.ifOp`), and the two flat
post-fold rules (`applyPushOneAdd`/`applyPushOneSub`) fire only on a leading
`.push`, absent here. -/
theorem peepholePostFold_eq_self_of_mathByteEmit
    (ops : List StackOp) (h : mathByteEmitNoFuse ops = true) :
    peepholePostFold ops = ops := by
  have hNoIf := noIfOp_of_mathByteEmit ops h
  have hPushFree := pushFree_of_mathByteEmit ops h
  unfold peepholePostFold
  rw [postFoldList_eq_self_of_noIfOp ops hNoIf,
      applyPushOneAdd_eq_self_of_pushFree ops hPushFree,
      applyPushOneSub_eq_self_of_pushFree ops hPushFree]

/-- **Wave 48 — the math_byte peephole-identity (the M3 half of the
op-shape).** All four production passes are the literal identity on a
`mathByteEmitNoFuse` op list — discharged from `mathByteEmitNoFuse` via the
per-pass identities above (PassAllFlat directly; PostFold/ChainFold/RollPick
via the `noIfOp` / `pushFree` / `flatNoop` shape facts). -/
theorem mathByte_peephole_identity
    (ops : List StackOp) (h : mathByteEmitNoFuse ops = true) :
    peepholeRollPickFold
        (peepholeChainFold
          (peepholePostFold
            (peepholePassAll ops)))
      = ops := by
  have hNoIf := noIfOp_of_mathByteEmit ops h
  have hPushFree := pushFree_of_mathByteEmit ops h
  have hRpNoop := rollPickFoldFlatNoop_of_mathByteEmit ops h
  -- peepholePassAll = peepholePassAllFlat on noIfOp; identity on the shape.
  have hPassAll : peepholePassAll ops = ops := by
    rw [peepholePassAll_eq_flat_of_noIfOp ops hNoIf]
    exact peepholePassAllFlat_eq_self_of_mathByteEmit ops h
  rw [hPassAll, peepholePostFold_eq_self_of_mathByteEmit ops h,
      peepholeChainFold_eq_self_of_noIfOp_pushFree ops hNoIf hPushFree,
      peepholeRollPickFold_eq_self_of_noIfOp_flatNoop ops hNoIf hRpNoop]

/-! ### Wave 48 — MANDATORY smoke (Deliverable A peephole-identity)

A concrete math_byte lowered list: `[.dup, OP_SIZE, OP_NIP, .dup, OP_ABS]`
(a `len` chunk followed by an `abs` chunk).  The Bool predicate accepts it
and all four passes are the literal identity. -/

private def mathByteSmokeOps : List StackOp :=
  [.dup, .opcode "OP_SIZE", .opcode "OP_NIP", .dup, .opcode "OP_ABS"]

private theorem mathByteSmoke_noFuse : mathByteEmitNoFuse mathByteSmokeOps = true := by
  unfold mathByteSmokeOps; decide

/-- **Wave 48 Deliverable A smoke — the 4-pass peephole identity.** -/
theorem mathByte_peephole_identity_smoke :
    peepholeRollPickFold
        (peepholeChainFold
          (peepholePostFold
            (peepholePassAll mathByteSmokeOps)))
      = mathByteSmokeOps :=
  mathByte_peephole_identity mathByteSmokeOps mathByteSmoke_noFuse

/-- Anti-vacuity: a list with a `.push` (or any non-math_byte op) is REJECTED
by `mathByteEmitNoFuse`. -/
theorem mathByteSmoke_rejects_push :
    mathByteEmitNoFuse [.push (.bigint 0), .opcode "OP_ABS"] = false := by
  decide

/-! ### Wave 48 GAP — RESOLVED in wave 49 (for the round-tripping chunks)

The wave-48 `AreRunarEmittable` conjunct was BLOCKED by the closed
`Script.Parse.isAllowedOpcodeName` allowlist (14 names).  **Wave 49 extends that
allowlist** with `OP_ABS` (0x90), `OP_SIZE` (0x82), `OP_BIN2NUM` (0x81) — the
three single-arg math_byte opcodes whose emit bytes round-trip cleanly through
`parseStackOp1?` — and adds the matching `parseStackOpFuel_OP_*` round-trip
lemmas + `RunarEmittable_roundtrip` case-split arms in `Script/Parse.lean`.

With those landed, the `AreRunarEmittable` conjunct + the full op-shape are
discharged in `AgreesA4`'s `MathByteOpShape` section (which CAN import
`Script.Parse`, unlike this module):

* `AgreesA4.areRunarEmittable_of_mathByteEmitNoNip` — the `AreRunarEmittable`
  conjunct, and
* `AgreesA4.loweredMathByteSingleArg_opShape` — the full op-shape (this
  `mathByte_peephole_identity` ∧ that emittability), assembled exactly as
  `loweredEmittableArithNoDblNeg_opShape`.

ONE residual remains for the `len` chunk: `builtinOpcode "len" =
["OP_SIZE", "OP_NIP"]` lowers (via `Lower.builtinOpcode`'s `opc`) to the STRING
`.opcode "OP_NIP"`.  `OP_NIP`'s emit byte 0x77 is the short-form `.nip`
constructor byte, so `parseStackOp1? 0x77 = some .nip ≠ .opcode "OP_NIP"` — it
does NOT round-trip and CANNOT be allowlisted without breaking round-trip
soundness (`parseStackOpFuel (emitStackOpL (.opcode "OP_NIP")) = .ok (.nip, _)`,
not `.opcode "OP_NIP"`).  The `len` op-shape therefore needs a byte-identity
bridge `.opcode "OP_NIP" ≡ .nip`, deferred to the retirement wave; the wave-49
op-shape is scoped to the `mathByteEmitNoNip` shape (`abs` / `bin2num` /
`toByteString` chunks).  No `sorry`, no new axiom; axioms stay 85. -/
def mathByte_areRunarEmittable_GAP : True := trivial

/-! ## General `.ifOp`-fixed bridge lemmas for all four production peephole passes

These four theorems generalize the `noIfOp` bridge lemmas above to op lists that
contain `.ifOp` branches (such as RFC 8391 WOTS+ chain steps) whose inner branches
are already fixed points of the respective peephole pass. -/

private theorem preprocessOp_id_of_ifFixed (op : StackOp)
    (hIf : ∀ thn els, op = .ifOp thn els →
      peepholePassAll thn = thn ∧ (∀ e, els = some e → peepholePassAll e = e)) :
    preprocessOp op = op := by
  cases op with
  | ifOp thn els =>
    have ⟨hT, hE⟩ := hIf thn els rfl
    cases els with
    | none =>
      unfold preprocessOp
      show StackOp.ifOp (peepholePassAll thn) none = StackOp.ifOp thn none
      rw [hT]
    | some e =>
      unfold preprocessOp
      show StackOp.ifOp (peepholePassAll thn) (some (peepholePassAll e)) =
        StackOp.ifOp thn (some e)
      rw [hT, hE e rfl]
  | _ => rfl

private theorem preprocessOpListReversedAux_eq_of_ifFixed :
    ∀ (ops acc : List StackOp),
      (∀ thn els, .ifOp thn els ∈ ops →
        peepholePassAll thn = thn ∧ (∀ e, els = some e → peepholePassAll e = e)) →
      preprocessOpListReversedAux ops acc = ops.reverse ++ acc := by
  intro ops
  induction ops with
  | nil => intro acc _; unfold preprocessOpListReversedAux; simp
  | cons op rest ih =>
    intro acc hIf
    have hOp : preprocessOp op = op :=
      preprocessOp_id_of_ifFixed op (fun thn els he => by
        subst he; exact hIf thn els (List.Mem.head _))
    unfold preprocessOpListReversedAux
    rw [hOp, ih (op :: acc) (fun thn els hm => hIf thn els (List.Mem.tail _ hm))]
    simp

theorem peepholePassAll_eq_flat_of_ifFixed
    (ops : List StackOp)
    (hIf : ∀ thn els, .ifOp thn els ∈ ops →
      peepholePassAll thn = thn ∧ (∀ e, els = some e → peepholePassAll e = e)) :
    peepholePassAll ops = peepholePassAllFlat ops := by
  rw [peepholePassAll_eq_flat_preprocess ops]
  unfold preprocessIfOps
  rw [preprocessOpListReversedAux_eq_of_ifFixed ops [] hIf]
  simp

private theorem postFoldOp_id_of_ifFixed (op : StackOp)
    (hIf : ∀ thn els, op = .ifOp thn els →
      peepholePostFold thn = thn ∧ (∀ e, els = some e → peepholePostFold e = e)) :
    postFoldOp op = op := by
  cases op with
  | ifOp thn els =>
    have ⟨hT, hE⟩ := hIf thn els rfl
    cases els with
    | none =>
      unfold postFoldOp
      show StackOp.ifOp (peepholePostFold thn) none = StackOp.ifOp thn none
      rw [hT]
    | some e =>
      unfold postFoldOp
      show StackOp.ifOp (peepholePostFold thn) (some (peepholePostFold e)) =
        StackOp.ifOp thn (some e)
      rw [hT, hE e rfl]
  | _ => rfl

private theorem postFoldList_eq_of_ifFixed :
    ∀ (ops : List StackOp),
      (∀ thn els, .ifOp thn els ∈ ops →
        peepholePostFold thn = thn ∧ (∀ e, els = some e → peepholePostFold e = e)) →
      postFoldList ops = ops := by
  intro ops
  induction ops with
  | nil => intro _; rfl
  | cons op rest ih =>
    intro hIf
    have hOp : postFoldOp op = op :=
      postFoldOp_id_of_ifFixed op (fun thn els he => by
        subst he; exact hIf thn els (List.Mem.head _))
    unfold postFoldList
    rw [hOp, ih (fun thn els hm => hIf thn els (List.Mem.tail _ hm))]

theorem peepholePostFold_eq_flat_of_ifFixed
    (ops : List StackOp)
    (hIf : ∀ thn els, .ifOp thn els ∈ ops →
      peepholePostFold thn = thn ∧ (∀ e, els = some e → peepholePostFold e = e)) :
    peepholePostFold ops = applyPushOneSub (applyPushOneAdd ops) := by
  unfold peepholePostFold
  rw [postFoldList_eq_of_ifFixed ops hIf]

private theorem chainFoldOp_id_of_ifFixed (op : StackOp)
    (hIf : ∀ thn els, op = .ifOp thn els →
      peepholeChainFold thn = thn ∧ (∀ e, els = some e → peepholeChainFold e = e)) :
    chainFoldOp op = op := by
  cases op with
  | ifOp thn els =>
    have ⟨hT, hE⟩ := hIf thn els rfl
    cases els with
    | none =>
      unfold chainFoldOp
      show StackOp.ifOp (peepholeChainFold thn) none = StackOp.ifOp thn none
      rw [hT]
    | some e =>
      unfold chainFoldOp
      show StackOp.ifOp (peepholeChainFold thn) (some (peepholeChainFold e)) =
        StackOp.ifOp thn (some e)
      rw [hT, hE e rfl]
  | _ => unfold chainFoldOp; rfl

private theorem chainFoldListTRgo_eq_of_ifFixed :
    ∀ (ops acc : List StackOp),
      (∀ thn els, .ifOp thn els ∈ ops →
        peepholeChainFold thn = thn ∧ (∀ e, els = some e → peepholeChainFold e = e)) →
      chainFoldListTRgo ops acc = acc.reverse ++ ops := by
  intro ops
  induction ops with
  | nil => intro acc _; unfold chainFoldListTRgo; simp
  | cons op rest ih =>
    intro acc hIf
    have hOp : chainFoldOp op = op :=
      chainFoldOp_id_of_ifFixed op (fun thn els he => by
        subst he; exact hIf thn els (List.Mem.head _))
    unfold chainFoldListTRgo
    rw [hOp, ih (op :: acc) (fun thn els hm => hIf thn els (List.Mem.tail _ hm))]
    simp

theorem peepholeChainFold_eq_self_of_ifFixed_stepId
    (ops : List StackOp)
    (hIf : ∀ thn els, .ifOp thn els ∈ ops →
      peepholeChainFold thn = thn ∧ (∀ e, els = some e → peepholeChainFold e = e))
    (hStep : applyPushAddPushSub (applyPushAddPushAdd ops) = ops) :
    peepholeChainFold ops = ops := by
  unfold peepholeChainFold
  rw [chainFoldListTRgo_eq_of_ifFixed ops [] hIf]
  simp only [List.reverse_nil, List.nil_append]
  exact chainFoldFixpointFlat_eq_self_of_stepId 64 ops hStep

private theorem rollPickOp_id_of_ifFixed (op : StackOp)
    (hIf : ∀ thn els, op = .ifOp thn els →
      peepholeRollPickFold thn = thn ∧ (∀ e, els = some e → peepholeRollPickFold e = e)) :
    rollPickOp op = op := by
  cases op with
  | ifOp thn els =>
    have ⟨hT, hE⟩ := hIf thn els rfl
    cases els with
    | none =>
      unfold rollPickOp
      show StackOp.ifOp (peepholeRollPickFold thn) none = StackOp.ifOp thn none
      rw [hT]
    | some e =>
      unfold rollPickOp
      show StackOp.ifOp (peepholeRollPickFold thn) (some (peepholeRollPickFold e)) =
        StackOp.ifOp thn (some e)
      rw [hT, hE e rfl]
  | _ => rfl

private theorem rollPickListTRgo_eq_of_ifFixed :
    ∀ (ops acc : List StackOp),
      (∀ thn els, .ifOp thn els ∈ ops →
        peepholeRollPickFold thn = thn ∧ (∀ e, els = some e → peepholeRollPickFold e = e)) →
      rollPickListTRgo ops acc = acc.reverse ++ ops := by
  intro ops
  induction ops with
  | nil => intro acc _; unfold rollPickListTRgo; simp
  | cons op rest ih =>
    intro acc hIf
    have hOp : rollPickOp op = op :=
      rollPickOp_id_of_ifFixed op (fun thn els he => by
        subst he; exact hIf thn els (List.Mem.head _))
    unfold rollPickListTRgo
    rw [hOp, ih (op :: acc) (fun thn els hm => hIf thn els (List.Mem.tail _ hm))]
    simp

theorem peepholeRollPickFold_eq_rot3_of_ifFixed_noSmallRollPick
    (ops : List StackOp)
    (hIf : ∀ thn els, .ifOp thn els ∈ ops →
      peepholeRollPickFold thn = thn ∧ (∀ e, els = some e → peepholeRollPickFold e = e))
    (hNoSmallRP : ∀ op, op ∈ ops →
      op ≠ .roll 0 ∧ op ≠ .roll 1 ∧ op ≠ .roll 2 ∧ op ≠ .pick 0 ∧ op ≠ .pick 1) :
    peepholeRollPickFold ops = applyRot3Elim ops := by
  unfold peepholeRollPickFold
  rw [rollPickListTRgo_eq_of_ifFixed ops [] hIf]
  simp only [List.reverse_nil, List.nil_append]
  unfold rollPickFixpointFlat
  have hFold : applyRollPickFold ops = ops := by
    clear hIf
    induction ops with
    | nil => rfl
    | cons op rest ih =>
      have hOp : rollPickRewriteOne op = [op] := by
        have h := hNoSmallRP op (List.Mem.head _)
        cases op with
        | roll d =>
          match d with
          | 0 => exact absurd rfl h.1
          | 1 => exact absurd rfl h.2.1
          | 2 => exact absurd rfl h.2.2.1
          | _ + 3 => rfl
        | pick d =>
          match d with
          | 0 => exact absurd rfl h.2.2.2.1
          | 1 => exact absurd rfl h.2.2.2.2
          | _ + 2 => rfl
        | _ => rfl
      unfold applyRollPickFold
      rw [hOp, ih (fun o hm => hNoSmallRP o (List.Mem.tail _ hm))]
      rfl
  rw [hFold]

end Peephole
end RunarVerification.Stack
