import RunarVerification.Stack.CompSim.EmitParseExt
import RunarVerification.Stack.CompSim.PeepholeIf
import RunarVerification.ANF.Eval.Stateful

/-!
# Compositional Simulation — Stateful Emit / Parse / `OP_PUSH_TX` Bridge (`StatefulEmit`)

Provides three small, zero-axiom building blocks for Wave 3a stateful contracts:

1. `PushTxBindingSound blob decoded`: clean, axiom-free specification of the
   422-byte (or 376-byte) `OP_PUSH_TX` preimage-binding script blob, to be
   discharged directly in Wave 3b.
2. `structureFlatIfs`: pure syntactic pass turning flat `.opcode "OP_IF"` /
   `.opcode "OP_ELSE"` / `.opcode "OP_ENDIF"` spans (emitted by
   `varintEncodingOps`, `varintStripOps`, `pushDataEncodeOps`, `pushDataDecodeOps`)
   into structured `.ifOp` nodes with byte-exact emission identity
   `Emit.emitOps ops' = Emit.emitOps ops`.
3. `splitAtRawBytes` + `runParsedBytes_emitOpsFast_splitRawPushTx`: splits a
   stateful method around its top-level `.rawBytes blob` OP_PUSH_TX marker and
   connects `Script.Parse.parseScript (Emit.emitOpsFast finalOps)` directly to
   `runOps (preS ++ decoded ++ postS)` with zero new axioms, zero `sorry`, and
   zero `native_decide`.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script
open RunarVerification.Script.Parse

/-! ## Modular `OP_PUSH_TX` Binding Specification -/

/-- Modular zero-axiom specification of an `OP_PUSH_TX` preimage-binding blob
indexed by transaction context `txCtx` (so distinct transactions can bind to
distinct preimages simultaneously without global-backend conflict). -/
structure PushTxBindingSoundFor (txCtx : ByteArray) (blob : ByteArray) (decoded : List StackOp) : Prop where
  emittable : compEmittableOpsExt decoded = true
  emitEq    : Emit.emitOps decoded = blob
  canonFix  : canonOpsExt decoded = decoded
  runSpec   : ∀ (pre : ByteArray) (rest : List Value) (s : StackState),
      s.preimage = txCtx →
      s.stack = .vBytes pre :: rest →
      runOps decoded s =
        if ANF.Eval.Crypto.checkPreimageTx txCtx pre then .ok s
        else .error .assertFailed

/-- Legacy `ByteArray.empty`-context abbreviation for `PushTxBindingSoundFor`. -/
abbrev PushTxBindingSound (blob : ByteArray) (decoded : List StackOp) : Prop :=
  PushTxBindingSoundFor ByteArray.empty blob decoded

/-! ## `StackState.preimage` Preservation Across `runOps` (Wave 67) -/

private theorem pop?_preserves_preimage {s s' : StackState} {v : Value}
    (h : s.pop? = some (v, s')) : s'.preimage = s.preimage := by
  cases s with | mk stk alt out pr pre =>
  cases stk with | nil => cases h | cons _ _ => cases h; rfl

private theorem popN_preserves_preimage : ∀ (n : Nat) (s s' : StackState) (vs : List Value),
    popN s n = .ok (vs, s') → s'.preimage = s.preimage
  | 0, _, _, _, h => by cases h; rfl
  | n + 1, s, s', vs, h => by
      unfold popN at h
      cases hP : s.pop? with
      | none => simp [hP] at h
      | some p =>
          rcases p with ⟨v, s1⟩
          simp only [hP] at h
          cases hR : popN s1 n with
          | error _ => simp [hR] at h
          | ok p2 =>
              rcases p2 with ⟨vs2, s2⟩
              simp only [hR, Except.ok.injEq, Prod.mk.injEq] at h
              rcases h with ⟨_, rfl⟩
              exact (popN_preserves_preimage n s1 s2 vs2 hR).trans (pop?_preserves_preimage hP)

private theorem popBytesN_preserves_preimage (msg : String) : ∀ (n : Nat) (s s' : StackState) (bs : List ByteArray),
    popBytesN msg n s = .ok (bs, s') → s'.preimage = s.preimage
  | 0, _, _, _, h => by cases h; rfl
  | n + 1, s, s', bs, h => by
      unfold popBytesN at h
      cases hP : s.pop? with
      | none => simp [hP] at h
      | some p =>
          rcases p with ⟨v, s1⟩
          simp only [hP] at h
          cases hB : asBytes? v with
          | none => simp [hB] at h
          | some _ =>
              simp only [hB] at h
              cases hR : popBytesN msg n s1 with
              | error _ => simp [hR] at h
              | ok p2 =>
                  rcases p2 with ⟨bs2, s2⟩
                  simp only [hR, Except.ok.injEq, Prod.mk.injEq] at h
                  rcases h with ⟨_, rfl⟩
                  exact (popBytesN_preserves_preimage msg n s1 s2 bs2 hR).trans (pop?_preserves_preimage hP)

private theorem parseCheckMultiSigFrame_preserves_preimage {s s' : StackState} {sigs pks : List ByteArray}
    (h : parseCheckMultiSigFrame s = .ok (sigs, pks, s')) : s'.preimage = s.preimage := by
  unfold parseCheckMultiSigFrame at h
  cases h1 : s.pop? with | none => simp [h1] at h | some p1 =>
  rcases p1 with ⟨nVal, s1⟩; simp only [h1] at h
  cases h2 : asNonNegativeNatNum? nVal with | none => simp [h2] at h | some n =>
  simp only [h2] at h
  cases h3 : popBytesN "OP_CHECKMULTISIG pubkeys" n s1 with | error _ => simp [h3] at h | ok p2 =>
  rcases p2 with ⟨pksPop, s2⟩; simp only [h3] at h
  cases h4 : s2.pop? with | none => simp [h4] at h | some p3 =>
  rcases p3 with ⟨mVal, s3⟩; simp only [h4] at h
  cases h5 : asNonNegativeNatNum? mVal with | none => simp [h5] at h | some m =>
  simp only [h5] at h
  by_cases hGt : m > n
  · simp [hGt] at h
  · simp only [hGt, ↓reduceIte] at h
    cases h6 : popBytesN "OP_CHECKMULTISIG signatures" m s3 with | error _ => simp [h6] at h | ok p4 =>
    rcases p4 with ⟨sigsPop, s4⟩; simp only [h6] at h
    cases h7 : s4.pop? with | none => simp [h7] at h | some p5 =>
    rcases p5 with ⟨_d, s5⟩; simp only [h7, Except.ok.injEq, Prod.mk.injEq] at h
    rcases h with ⟨_, _, rfl⟩
    exact (pop?_preserves_preimage h7).trans <|
      (popBytesN_preserves_preimage _ m s3 s4 sigsPop h6).trans <|
      (pop?_preserves_preimage h4).trans <|
      (popBytesN_preserves_preimage _ n s1 s2 pksPop h3).trans (pop?_preserves_preimage h1)

private theorem liftIntUnary_preserves_preimage {s s' : StackState} {f : Int → Value}
    (h : liftIntUnary s f = .ok s') : s'.preimage = s.preimage := by
  unfold liftIntUnary at h
  cases hP : s.pop? with
  | none => simp [hP] at h
  | some p =>
      rcases p with ⟨v, s1⟩; simp only [hP] at h
      cases hN : asNum? v with
      | none => simp [hN] at h
      | some n => simp only [hN, Except.ok.injEq] at h; subst h; simpa [StackState.push] using pop?_preserves_preimage hP

private theorem liftIntBinNum_preserves_preimage {s s' : StackState} {f : Int → Int → Value}
    (h : liftIntBinNum s f = .ok s') : s'.preimage = s.preimage := by
  unfold liftIntBinNum at h
  cases hP : popN s 2 with
  | error _ => simp [hP] at h
  | ok p =>
      rcases p with ⟨vs, s1⟩; simp only [hP] at h
      cases vs with | nil => simp at h | cons b r1 =>
      cases r1 with | nil => simp at h | cons a r2 =>
      cases r2 with | cons _ _ => simp at h | nil =>
      cases h1 : asNum? a with | none => simp [h1] at h | some ai =>
      cases h2 : asNum? b with | none => simp [h1, h2] at h | some bi =>
      simp only [h1, h2, Except.ok.injEq] at h; subst h; exact popN_preserves_preimage 2 s s1 _ hP

private theorem liftBytesNumUnary_preserves_preimage {s s' : StackState} {f : ByteArray → Value}
    (h : liftBytesNumUnary s f = .ok s') : s'.preimage = s.preimage := by
  unfold liftBytesNumUnary at h
  cases hP : s.pop? with
  | none => simp [hP] at h
  | some p =>
      rcases p with ⟨v, s1⟩; simp only [hP] at h
      cases hB : asBytesNum? v with
      | none => simp [hB] at h
      | some b => simp only [hB, Except.ok.injEq] at h; subst h; simpa [StackState.push] using pop?_preserves_preimage hP

private theorem liftBytesBin_preserves_preimage {s s' : StackState} {f : ByteArray → ByteArray → Value}
    (h : liftBytesBin s f = .ok s') : s'.preimage = s.preimage := by
  unfold liftBytesBin at h
  cases hP : popN s 2 with
  | error _ => simp [hP] at h
  | ok p =>
      rcases p with ⟨vs, s1⟩; simp only [hP] at h
      cases vs with | nil => simp at h | cons b r1 =>
      cases r1 with | nil => simp at h | cons a r2 =>
      cases r2 with | cons _ _ => simp at h | nil =>
      cases h1 : asBytesNum? a with | none => simp [h1] at h | some ab =>
      cases h2 : asBytesNum? b with | none => simp [h1, h2] at h | some bb =>
      simp only [h1, h2, Except.ok.injEq] at h; subst h; exact popN_preserves_preimage 2 s s1 _ hP

private theorem liftBytesNumBinChecked_preserves_preimage {s s' : StackState}
    {f : ByteArray → ByteArray → EvalResult Value}
    (h : liftBytesNumBinChecked s f = .ok s') : s'.preimage = s.preimage := by
  unfold liftBytesNumBinChecked at h
  cases hP : popN s 2 with
  | error _ => simp [hP] at h
  | ok p =>
      rcases p with ⟨vs, s1⟩; simp only [hP] at h
      cases vs with | nil => simp at h | cons b r1 =>
      cases r1 with | nil => simp at h | cons a r2 =>
      cases r2 with | cons _ _ => simp at h | nil =>
      cases h1 : asBytesNum? a with | none => simp [h1] at h | some ab =>
      cases h2 : asBytesNum? b with | none => simp [h1, h2] at h | some bb =>
      simp only [h1, h2] at h
      cases hf : f ab bb with
      | error _ => simp [hf] at h
      | ok res => simp only [hf, Except.ok.injEq] at h; subst h; exact popN_preserves_preimage 2 s s1 _ hP

private theorem runCheckMultiSig_preserves_preimage (v : Bool) {s s' : StackState}
    (h : runCheckMultiSig v s = .ok s') : s'.preimage = s.preimage := by
  have hFull : runCheckMultiSigFull v s = .ok s' → s'.preimage = s.preimage := by
    intro hF; unfold runCheckMultiSigFull at hF
    cases hFrm : parseCheckMultiSigFrame s with | error _ => simp [hFrm] at hF | ok p =>
    rcases p with ⟨sigs, pks, sMid⟩; simp only [hFrm] at hF
    cases v with
    | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, Except.ok.injEq] at hF; subst hF
        simpa [StackState.push] using parseCheckMultiSigFrame_preserves_preimage hFrm
    | true =>
        simp only [↓reduceIte] at hF
        split at hF
        · simp only [Except.ok.injEq] at hF; subst hF; exact parseCheckMultiSigFrame_preserves_preimage hFrm
        · cases hF
  have hFB : runCheckMultiSigFallback v s = .ok s' → s'.preimage = s.preimage := by
    intro hF; unfold runCheckMultiSigFallback at hF
    cases hP : s.pop? with | none => simp [hP] at hF; cases v <;> simp at hF | some p =>
    rcases p with ⟨val, s1⟩; simp only [hP] at hF
    cases hB : asBytes? val with | none => simp [hB] at hF; cases v <;> simp at hF | some _ =>
    simp only [hB] at hF
    cases v with
    | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, Except.ok.injEq] at hF; subst hF
        simpa [StackState.push] using pop?_preserves_preimage hP
    | true =>
        simp only [↓reduceIte] at hF
        split at hF
        · simp only [Except.ok.injEq] at hF; subst hF; exact pop?_preserves_preimage hP
        · cases hF
  unfold runCheckMultiSig at h
  cases hS : s.stack with
  | nil => simp only [hS] at h; exact hFB h
  | cons top _ =>
      simp only [hS] at h
      cases hN : asNonNegativeNat? top with
      | none => simp only [hN] at h; exact hFB h
      | some _ => simp only [hN] at h; exact hFull h

private theorem applyDup_pre {s s' : StackState} (h : applyDup s = .ok s') : s'.preimage = s.preimage := by
  cases s with | mk stk _ _ _ _ => cases stk <;> simp [applyDup] at h; subst h; rfl
private theorem applySwap_pre {s s' : StackState} (h : applySwap s = .ok s') : s'.preimage = s.preimage := by
  cases s with | mk stk _ _ _ _ => cases stk with | nil => simp [applySwap] at h | cons _ r => cases r <;> simp [applySwap] at h; subst h; rfl
private theorem applyDrop_pre {s s' : StackState} (h : applyDrop s = .ok s') : s'.preimage = s.preimage := by
  cases s with | mk stk _ _ _ _ => cases stk <;> simp [applyDrop] at h; subst h; rfl
private theorem applyNip_pre {s s' : StackState} (h : applyNip s = .ok s') : s'.preimage = s.preimage := by
  cases s with | mk stk _ _ _ _ => cases stk with | nil => simp [applyNip] at h | cons _ r => cases r <;> simp [applyNip] at h; subst h; rfl
private theorem applyOver_pre {s s' : StackState} (h : applyOver s = .ok s') : s'.preimage = s.preimage := by
  cases s with | mk stk _ _ _ _ => cases stk with | nil => simp [applyOver] at h | cons _ r => cases r <;> simp [applyOver] at h; subst h; rfl
private theorem applyRot_pre {s s' : StackState} (h : applyRot s = .ok s') : s'.preimage = s.preimage := by
  cases s with | mk stk _ _ _ _ => cases stk with | nil => simp [applyRot] at h | cons _ r => cases r with | nil => simp [applyRot] at h | cons _ r2 => cases r2 <;> simp [applyRot] at h; subst h; rfl
private theorem applyTuck_pre {s s' : StackState} (h : applyTuck s = .ok s') : s'.preimage = s.preimage := by
  cases s with | mk stk _ _ _ _ => cases stk with | nil => simp [applyTuck] at h | cons _ r => cases r <;> simp [applyTuck] at h; subst h; rfl
private theorem apply2Swap_pre {s s' : StackState} (h : apply2Swap s = .ok s') : s'.preimage = s.preimage := by
  cases s with | mk stk _ _ _ _ => cases stk with | nil => simp [apply2Swap] at h | cons _ r1 => cases r1 with | nil => simp [apply2Swap] at h | cons _ r2 => cases r2 with | nil => simp [apply2Swap] at h | cons _ r3 => cases r3 <;> simp [apply2Swap] at h; subst h; rfl
private theorem applyRoll_pre {s s' : StackState} {d : Nat} (h : applyRoll s d = .ok s') : s'.preimage = s.preimage := by
  unfold applyRoll at h; split at h <;> cases h; rfl
private theorem applyPick_pre {s s' : StackState} {d : Nat} (h : applyPick s d = .ok s') : s'.preimage = s.preimage := by
  unfold applyPick at h; split at h <;> cases h; rfl
private theorem applyPickStruct_pre {s s' : StackState} {d : Nat} (h : applyPickStruct s d = .ok s') : s'.preimage = s.preimage := by
  unfold applyPickStruct at h; split at h <;> cases h; rfl

theorem runOpcode_preserves_preimage (code : String) (s s' : StackState)
    (h : runOpcode code s = .ok s') : s'.preimage = s.preimage := by
  unfold runOpcode at h
  split at h
  · exact applyDup_pre h
  · exact applySwap_pre h
  · exact applyDrop_pre h
  · exact applyNip_pre h
  · exact applyOver_pre h
  · exact applyRot_pre h
  · exact applyTuck_pre h
  · cases hP : s.pop? with | none => simp [hP] at h | some p =>
    rcases p with ⟨v, s1⟩; simp only [hP] at h
    cases hN : asNonNegativeNat? v with | none => simp [hN] at h | some d =>
    simp only [hN] at h; exact (applyRoll_pre h).trans (pop?_preserves_preimage hP)
  · cases hP : s.pop? with | none => simp [hP] at h | some p =>
    rcases p with ⟨v, s1⟩; simp only [hP] at h
    cases hN : asNonNegativeNat? v with | none => simp [hN] at h | some d =>
    simp only [hN] at h; exact (applyPick_pre h).trans (pop?_preserves_preimage hP)
  · cases h1 : applyOver s with | error _ => simp [h1] at h | ok s1 =>
    simp only [h1] at h; exact (applyOver_pre h).trans (applyOver_pre h1)
  · cases h1 : applyDrop s with | error _ => simp [h1] at h | ok s1 =>
    simp only [h1] at h; exact (applyDrop_pre h).trans (applyDrop_pre h1)
  · exact apply2Swap_pre h
  · cases hP : s.pop? with | none => simp [hP] at h | some p => rcases p with ⟨_, s1⟩; simp only [hP, Except.ok.injEq] at h; subst h; simpa using pop?_preserves_preimage hP
  · cases s with | mk _ alt _ _ _ => cases alt <;> simp at h; subst h; rfl
  · cases h; rfl
  · cases s with | mk stk _ _ _ _ =>
    cases stk with | nil => cases h | cons v _ =>
    cases hB : asBool? v with | none => simp [hB] at h | some b =>
    simp only [hB] at h; cases b <;> (simp only [Except.ok.injEq] at h; subst h; rfl)
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · cases h; rfl
  · exact liftIntBinNum_preserves_preimage h
  · exact liftIntBinNum_preserves_preimage h
  · exact liftIntBinNum_preserves_preimage h
  · cases hP : popN s 2 with | error _ => simp [hP] at h | ok p =>
    rcases p with ⟨vs, s1⟩; simp only [hP] at h
    cases vs with | nil => simp at h | cons b r1 => cases r1 with | nil => simp at h | cons a r2 => cases r2 with | cons _ _ => simp at h | nil =>
    cases h1 : asNum? a <;> cases h2 : asNum? b <;> simp [h1, h2] at h; split at h <;> cases h; exact popN_preserves_preimage 2 s s1 _ hP
  · cases hP : popN s 2 with | error _ => simp [hP] at h | ok p =>
    rcases p with ⟨vs, s1⟩; simp only [hP] at h
    cases vs with | nil => simp at h | cons b r1 => cases r1 with | nil => simp at h | cons a r2 => cases r2 with | cons _ _ => simp at h | nil =>
    cases h1 : asNum? a <;> cases h2 : asNum? b <;> simp [h1, h2] at h; split at h <;> cases h; exact popN_preserves_preimage 2 s s1 _ hP
  · exact liftIntUnary_preserves_preimage h
  · exact liftIntUnary_preserves_preimage h
  · exact liftIntUnary_preserves_preimage h
  · exact liftIntUnary_preserves_preimage h
  · exact liftIntUnary_preserves_preimage h
  · exact liftIntUnary_preserves_preimage h
  · cases hP : popN s 2 with | error _ => simp [hP] at h | ok p =>
    rcases p with ⟨vs, s1⟩; simp only [hP] at h
    cases vs with | nil => simp at h | cons b r1 => cases r1 with | nil => simp at h | cons a r2 => cases r2 with | cons _ _ => simp at h | nil =>
    cases h1 : asBytesNum? a <;> cases h2 : asNum? b <;> simp [h1, h2] at h; split at h <;> cases h; exact popN_preserves_preimage 2 s s1 _ hP
  · cases hP : popN s 2 with | error _ => simp [hP] at h | ok p =>
    rcases p with ⟨vs, s1⟩; simp only [hP] at h
    cases vs with | nil => simp at h | cons b r1 => cases r1 with | nil => simp at h | cons a r2 => cases r2 with | cons _ _ => simp at h | nil =>
    cases h1 : asBytesNum? a <;> cases h2 : asNum? b <;> simp [h1, h2] at h; split at h <;> cases h; exact popN_preserves_preimage 2 s s1 _ hP
  · cases hP : popN s 2 with | error _ => simp [hP] at h | ok p =>
    rcases p with ⟨vs, s1⟩; simp only [hP] at h
    cases vs with | nil => simp at h | cons b r1 => cases r1 with | nil => simp at h | cons a r2 => cases r2 with | cons _ _ => simp at h | nil =>
    cases h1 : asNum? a <;> cases h2 : asNum? b <;> simp [h1, h2] at h; split at h <;> cases h; exact popN_preserves_preimage 2 s s1 _ hP
  · cases hP : popN s 2 with | error _ => simp [hP] at h | ok p =>
    rcases p with ⟨vs, s1⟩; simp only [hP] at h
    cases vs with | nil => simp at h | cons b r1 => cases r1 with | nil => simp at h | cons a r2 => cases r2 with | cons _ _ => simp at h | nil =>
    cases h1 : asNum? a <;> cases h2 : asNum? b <;> simp [h1, h2] at h; split at h <;> cases h; exact popN_preserves_preimage 2 s s1 _ hP
  · exact liftIntBinNum_preserves_preimage h
  · exact liftIntBinNum_preserves_preimage h
  · exact liftIntBinNum_preserves_preimage h
  · exact liftIntBinNum_preserves_preimage h
  · exact liftIntBinNum_preserves_preimage h
  · exact liftIntBinNum_preserves_preimage h
  · exact liftIntBinNum_preserves_preimage h
  · exact liftIntBinNum_preserves_preimage h
  · exact liftIntBinNum_preserves_preimage h
  · exact liftIntBinNum_preserves_preimage h
  · cases hP : popN s 3 with | error _ => simp [hP] at h | ok p =>
    rcases p with ⟨vs, s1⟩; simp only [hP] at h
    cases vs with | nil => simp at h | cons hi r1 => cases r1 with | nil => simp at h | cons lo r2 => cases r2 with | nil => simp at h | cons x r3 => cases r3 with | cons _ _ => simp at h | nil =>
    cases h1 : asNum? x <;> cases h2 : asNum? lo <;> cases h3 : asNum? hi <;> simp [h1, h2, h3] at h; subst h; exact popN_preserves_preimage 3 s s1 _ hP
  · cases hP : s.pop? with | none => simp [hP] at h | some p =>
    rcases p with ⟨v, s1⟩; simp only [hP] at h
    cases hB : asBool? v <;> simp [hB] at h; subst h; simpa [StackState.push] using pop?_preserves_preimage hP
  · cases hP : s.pop? with | none => simp [hP] at h | some p =>
    rcases p with ⟨v, s1⟩; simp only [hP] at h
    cases hN : asNum? v <;> simp [hN] at h; subst h; simpa [StackState.push] using pop?_preserves_preimage hP
  · cases hP : popN s 2 with | error _ => simp [hP] at h | ok p =>
    rcases p with ⟨vs, s1⟩; simp only [hP] at h
    cases vs with | nil => simp at h | cons b r1 => cases r1 with | nil => simp at h | cons a r2 => cases r2 with | cons _ _ => simp at h | nil =>
    simp only [Except.ok.injEq] at h; subst h; exact popN_preserves_preimage 2 s s1 _ hP
  · exact liftBytesBin_preserves_preimage h
  · cases hP : popN s 2 with | error _ => simp [hP] at h | ok p =>
    rcases p with ⟨vs, s1⟩; simp only [hP] at h
    cases vs with | nil => simp at h | cons idx r1 => cases r1 with | nil => simp at h | cons v r2 => cases r2 with | cons _ _ => simp at h | nil =>
    cases h1 : asBytesNum? v <;> cases h2 : asNonNegativeNatNum? idx <;> simp [h1, h2] at h; split at h <;> cases h; exact popN_preserves_preimage 2 s s1 _ hP
  · cases s with | mk stk _ _ _ _ => cases stk with | nil => cases h | cons v _ => cases hB : asBytesNum? v <;> simp [hB] at h; subst h; rfl
  · cases hP : s.pop? with | none => simp [hP] at h | some p =>
    rcases p with ⟨v, s1⟩; simp only [hP] at h
    cases hB : asBytes? v with
    | some _ => simp only [hB, Except.ok.injEq] at h; subst h; simpa [StackState.push] using pop?_preserves_preimage hP
    | none => simp only [hB] at h; cases v <;> simp at h <;> (subst h; simpa [StackState.push] using pop?_preserves_preimage hP)
  · cases hP : popN s 2 with | error _ => simp [hP] at h | ok p =>
    rcases p with ⟨vs, s1⟩; simp only [hP] at h
    cases vs with | nil => simp at h | cons sz r1 => cases r1 with | nil => simp at h | cons v r2 => cases r2 with | cons _ _ => simp at h | nil =>
    cases h1 : asNum? v with | none => simp [h1] at h | some n =>
    cases h2 : asNum? sz with | none => simp [h1, h2] at h | some target =>
    simp only [h1, h2] at h
    split at h
    · cases h
    · cases hE : num2binEncode? n target.toNat with
      | none => simp [hE] at h
      | some _ => simp only [hE, Except.ok.injEq] at h; subst h; simpa [StackState.push] using popN_preserves_preimage 2 s s1 _ hP
  · exact liftBytesNumUnary_preserves_preimage h
  · exact liftBytesNumBinChecked_preserves_preimage h
  · exact liftBytesNumBinChecked_preserves_preimage h
  · exact liftBytesNumBinChecked_preserves_preimage h
  · exact liftBytesNumUnary_preserves_preimage h
  · exact liftBytesNumUnary_preserves_preimage h
  · exact liftBytesNumUnary_preserves_preimage h
  · exact liftBytesNumUnary_preserves_preimage h
  · cases hP : popN s 2 with | error _ => simp [hP] at h | ok p =>
    rcases p with ⟨vs, s1⟩; simp only [hP] at h
    cases vs with | nil => simp at h | cons pk r1 => cases r1 with | nil => simp at h | cons sig r2 => cases r2 with | cons _ _ => simp at h | nil =>
    cases h1 : asBytes? sig <;> cases h2 : asBytes? pk <;> simp [h1, h2] at h; subst h; simpa [StackState.push] using popN_preserves_preimage 2 s s1 _ hP
  · cases hP : s.pop? with | none => simp [hP] at h | some p =>
    rcases p with ⟨v, s1⟩; simp only [hP] at h
    cases hB : asBool? v with | none => simp [hB] at h | some b => simp only [hB] at h; cases b <;> cases h; exact pop?_preserves_preimage hP
  · cases hP : popN s 2 with | error _ => simp [hP] at h | ok p =>
    rcases p with ⟨vs, s1⟩; simp only [hP] at h
    cases vs with | nil => simp at h | cons pk r1 => cases r1 with | nil => simp at h | cons sig r2 => cases r2 with | cons _ _ => simp at h | nil =>
    cases h1 : asBytes? sig with | none => simp [h1] at h | some sigB =>
    cases h2 : asBytes? pk with | none => simp [h1, h2] at h | some pkB =>
    simp only [h1, h2] at h; split at h
    · simp only [Except.ok.injEq] at h; subst h; exact popN_preserves_preimage 2 s s1 _ hP
    · cases h
  · cases hP : popN s 2 with | error _ => simp [hP] at h | ok p =>
    rcases p with ⟨vs, s1⟩; simp only [hP] at h
    cases vs with | nil => simp at h | cons b r1 => cases r1 with | nil => simp at h | cons a r2 => cases r2 with | cons _ _ => simp at h | nil =>
    have hIte : ∀ c : Bool, (if c = true then Except.ok s1 else Except.error EvalError.assertFailed) = .ok s' → s1 = s' := by
      intro c hc; cases c <;> simp at hc; exact hc
    have hEq := hIte _ h; subst hEq; exact popN_preserves_preimage 2 s s1 _ hP
  · cases hP : popN s 2 with | error _ => simp [hP] at h | ok p =>
    rcases p with ⟨vs, s1⟩; simp only [hP] at h
    cases vs with | nil => simp at h | cons b r1 => cases r1 with | nil => simp at h | cons a r2 => cases r2 with | cons _ _ => simp at h | nil =>
    cases h1 : asNum? a with | none => simp [h1] at h | some ai =>
    cases h2 : asNum? b with | none => simp [h1, h2] at h | some bi =>
    simp only [h1, h2] at h; split at h
    · simp only [Except.ok.injEq] at h; subst h; exact popN_preserves_preimage 2 s s1 _ hP
    · cases h
  · exact runCheckMultiSig_preserves_preimage false h
  · exact runCheckMultiSig_preserves_preimage true h
  · cases h; rfl
  · cases h; rfl
  · cases h
  · cases h

theorem stepNonIf_preserves_preimage (op : StackOp) (s s' : StackState)
    (h : stepNonIf op s = .ok s') : s'.preimage = s.preimage := by
  cases op with
  | push pv => cases pv <;> cases h <;> rfl
  | dup => exact applyDup_pre h
  | swap => exact applySwap_pre h
  | roll _ => exact applyRoll_pre h
  | pick _ => exact applyPick_pre h
  | pickStruct _ => exact applyPickStruct_pre h
  | drop => exact applyDrop_pre h
  | nip => exact applyNip_pre h
  | over => exact applyOver_pre h
  | rot => exact applyRot_pre h
  | tuck => exact applyTuck_pre h
  | opcode code => exact runOpcode_preserves_preimage code s s' h
  | ifOp _ _ => cases h
  | placeholder _ _ => cases h; rfl
  | pushCodesepIndex => cases h; rfl
  | rawBytes _ => cases h; rfl

theorem runOps_preserves_preimage (ops : List StackOp) (s s' : StackState)
    (h : runOps ops s = .ok s') : s'.preimage = s.preimage := by
  suffices aux : ∀ (n : Nat) (ops : List StackOp) (s s' : StackState),
      sizeOf ops ≤ n → runOps ops s = .ok s' → s'.preimage = s.preimage by
    exact aux (sizeOf ops) ops s s' (Nat.le_refl _) h
  intro n
  refine Nat.strongRecOn n fun n ih => ?_
  intro ops s s' hSz hRun
  cases ops with
  | nil => simp [runOps] at hRun; subst hRun; rfl
  | cons op rest =>
      have hRestLt : sizeOf rest < n := by simp only [List.cons.sizeOf_spec] at hSz; omega
      by_cases hIf : ∃ thn els, op = .ifOp thn els
      · rcases hIf with ⟨thn, els, rfl⟩
        have hThnLt : sizeOf thn < n := by simp only [List.cons.sizeOf_spec, StackOp.ifOp.sizeOf_spec] at hSz; omega
        unfold runOps at hRun
        cases hP : s.pop? with | none => simp [hP] at hRun | some p =>
        rcases p with ⟨v, s1⟩; simp only [hP] at hRun
        cases hB : asBool? v with | none => simp [hB] at hRun | some b =>
        simp only [hB] at hRun
        cases b with
        | true =>
            cases hT : runOps thn s1 with | error _ => simp [hT] at hRun | ok sMid =>
            simp only [hT] at hRun
            exact (ih _ hRestLt rest sMid s' (Nat.le_refl _) hRun).trans <|
              (ih _ hThnLt thn s1 sMid (Nat.le_refl _) hT).trans (pop?_preserves_preimage hP)
        | false =>
            cases els with
            | none => exact (ih _ hRestLt rest s1 s' (Nat.le_refl _) hRun).trans (pop?_preserves_preimage hP)
            | some elsB =>
                have hElsLt : sizeOf elsB < n := by
                  simp only [List.cons.sizeOf_spec, StackOp.ifOp.sizeOf_spec, Option.some.sizeOf_spec] at hSz; omega
                cases hE : runOps elsB s1 with | error _ => simp [hE] at hRun | ok sMid =>
                simp only [hE] at hRun
                exact (ih _ hRestLt rest sMid s' (Nat.le_refl _) hRun).trans <|
                  (ih _ hElsLt elsB s1 sMid (Nat.le_refl _) hE).trans (pop?_preserves_preimage hP)
      · have hNotIf : ∀ t e, op ≠ .ifOp t e := fun t e hEq => hIf ⟨t, e, hEq⟩
        rw [Stack.Eval.runOps_cons_nonIf_eq op rest s hNotIf] at hRun
        cases hS : stepNonIf op s with | error _ => simp [hS] at hRun | ok s1 =>
        simp only [hS] at hRun
        exact (ih _ hRestLt rest s1 s' (Nat.le_refl _) hRun).trans (stepNonIf_preserves_preimage op s s1 hS)

/-! ## Flat `OP_IF`/`OP_ELSE`/`OP_ENDIF` Structuring (`structureFlatIfs`) -/

private theorem emitOps_append_se : ∀ (xs ys : List StackOp),
    Emit.emitOps (xs ++ ys) = Emit.emitOps xs ++ Emit.emitOps ys
  | [], ys => by simp [Emit.emitOps, ByteArray.empty_append]
  | x :: xs, ys => by
      simp only [List.cons_append, Emit.emitOps, emitOps_append_se xs ys, ByteArray.append_assoc]

private theorem emitOp_if_byte :
    Emit.emitStackOp (.opcode "OP_IF") = ByteArray.mk #[0x63] := by
  have h : opcodeByName? "OP_IF" = some 0x63 := by decide
  simp [Emit.emitStackOp, h]

private theorem emitOp_else_byte :
    Emit.emitStackOp (.opcode "OP_ELSE") = ByteArray.mk #[0x67] := by
  have h : opcodeByName? "OP_ELSE" = some 0x67 := by decide
  simp [Emit.emitStackOp, h]

private theorem emitOp_endif_byte :
    Emit.emitStackOp (.opcode "OP_ENDIF") = ByteArray.mk #[0x68] := by
  have h : opcodeByName? "OP_ENDIF" = some 0x68 := by decide
  simp [Emit.emitStackOp, h]

/-- Fuel-bounded recursive parser turning flat `.opcode "OP_IF"` / `"OP_ELSE"` /
`"OP_ENDIF"` spans into structured `.ifOp` nodes (and recursing into existing
`.ifOp` branches). When `stopAtElseEnd = true`, stops at the first unmatched
`"OP_ELSE"` or `"OP_ENDIF"` and returns `(parsed, remaining)`. -/
def structureFlatIfsAux : Nat → List StackOp → Bool → Option (List StackOp × List StackOp)
  | 0, _, _ => none
  | _ + 1, [], false => some ([], [])
  | _ + 1, [], true  => none
  | fuel + 1, .opcode code :: rest, stop =>
      if code == "OP_ELSE" then
        if stop then some ([], .opcode "OP_ELSE" :: rest) else none
      else if code == "OP_ENDIF" then
        if stop then some ([], .opcode "OP_ENDIF" :: rest) else none
      else if code == "OP_IF" then
        match structureFlatIfsAux fuel rest true with
        | some (thn, .opcode "OP_ENDIF" :: afterEnd) =>
            match structureFlatIfsAux fuel afterEnd stop with
            | some (more, rem) => some (.ifOp thn none :: more, rem)
            | none => none
        | some (thn, .opcode "OP_ELSE" :: afterElse) =>
            match structureFlatIfsAux fuel afterElse true with
            | some (els, .opcode "OP_ENDIF" :: afterEnd) =>
                if els.isEmpty then none
                else
                  match structureFlatIfsAux fuel afterEnd stop with
                  | some (more, rem) => some (.ifOp thn (some els) :: more, rem)
                  | none => none
            | _ => none
        | _ => none
      else
        match structureFlatIfsAux fuel rest stop with
        | some (more, rem) => some (.opcode code :: more, rem)
        | none => none
  | fuel + 1, .ifOp t none :: rest, stop =>
      match structureFlatIfsAux fuel t false, structureFlatIfsAux fuel rest stop with
      | some (t', []), some (more, rem) => some (.ifOp t' none :: more, rem)
      | _, _ => none
  | fuel + 1, .ifOp t (some e) :: rest, stop =>
      match structureFlatIfsAux fuel t false, structureFlatIfsAux fuel e false,
            structureFlatIfsAux fuel rest stop with
      | some (t', []), some (e', []), some (more, rem) =>
          if e.isEmpty != e'.isEmpty then none
          else some (.ifOp t' (some e') :: more, rem)
      | _, _, _ => none
  | fuel + 1, op :: rest, stop =>
      match structureFlatIfsAux fuel rest stop with
      | some (more, rem) => some (op :: more, rem)
      | none => none

/-- Compute a generous fuel bound covering nested `.ifOp` trees. -/
def stackOpsNodeCount : List StackOp → Nat
  | [] => 0
  | .ifOp t none :: rest => 1 + stackOpsNodeCount t + stackOpsNodeCount rest
  | .ifOp t (some e) :: rest => 1 + stackOpsNodeCount t + stackOpsNodeCount e + stackOpsNodeCount rest
  | _ :: rest => 1 + stackOpsNodeCount rest

/-- Convert flat `OP_IF`/`OP_ELSE`/`OP_ENDIF` spans in `ops` into structured `.ifOp`
nodes while preserving exact emitted bytes. -/
def structureFlatIfs (ops : List StackOp) : Option (List StackOp) :=
  match structureFlatIfsAux (stackOpsNodeCount ops + 1) ops false with
  | some (out, []) => some out
  | _ => none

private theorem emitOps_structureFlatIfsAux :
    ∀ (fuel : Nat) (ops : List StackOp) (stop : Bool) (out rem : List StackOp),
      structureFlatIfsAux fuel ops stop = some (out, rem) →
      Emit.emitOps out ++ Emit.emitOps rem = Emit.emitOps ops
  | 0, _, _, _, _, h => by simp [structureFlatIfsAux] at h
  | fuel + 1, [], false, out, rem, h => by
      simp only [structureFlatIfsAux, Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h; simp [Emit.emitOps]
  | fuel + 1, [], true, _, _, h => by simp [structureFlatIfsAux] at h
  | fuel + 1, op :: rest, stop, out, rem, h => by
      cases op with
      | opcode code =>
          by_cases hIf : code = "OP_IF"
          · subst hIf
            unfold structureFlatIfsAux at h
            simp only [show ("OP_IF" == "OP_ELSE") = false by decide,
              show ("OP_IF" == "OP_ENDIF") = false by decide,
              show ("OP_IF" == "OP_IF") = true by decide,
              Bool.false_eq_true, ↓reduceIte] at h
            cases hThn : structureFlatIfsAux fuel rest true with
            | none => simp [hThn] at h
            | some pThn =>
                rcases pThn with ⟨thn, afterThn⟩
                simp only [hThn] at h
                have ihThn := emitOps_structureFlatIfsAux fuel rest true thn afterThn hThn
                cases afterThn with
                | nil => cases h
                | cons sep afterSep =>
                    cases sep with
                    | opcode sepCode =>
                        by_cases hEnd : sepCode = "OP_ENDIF"
                        · subst hEnd
                          simp only at h
                          cases hMore : structureFlatIfsAux fuel afterSep stop with
                          | none => simp [hMore] at h
                          | some pMore =>
                              rcases pMore with ⟨more, rem'⟩
                              simp only [hMore, Option.some.injEq, Prod.mk.injEq] at h
                              obtain ⟨rfl, rfl⟩ := h
                              have ihMore := emitOps_structureFlatIfsAux fuel afterSep stop more rem' hMore
                              have hIfB : opcodeByName? "OP_IF" = some 0x63 := by decide
                              simp only [Emit.emitOps, Emit.emitStackOp, hIfB,
                                ByteArray.append_empty, ByteArray.append_assoc]
                              rw [← ihThn]
                              simp only [Emit.emitOps, emitOp_endif_byte]
                              rw [← ihMore]
                        · by_cases hElse : sepCode = "OP_ELSE"
                          · subst hElse
                            simp only at h
                            cases hEls : structureFlatIfsAux fuel afterSep true with
                            | none => simp [hEls] at h
                            | some pEls =>
                                rcases pEls with ⟨els, afterEls⟩
                                simp only [hEls] at h
                                have ihEls := emitOps_structureFlatIfsAux fuel afterSep true els afterEls hEls
                                cases afterEls with
                                | nil => cases h
                                | cons sep2 afterEnd =>
                                    cases sep2 with
                                    | opcode sep2Code =>
                                        by_cases hEnd2 : sep2Code = "OP_ENDIF"
                                        · subst hEnd2
                                          simp only at h
                                          cases hElsEmp : els.isEmpty with
                                          | true => simp [hElsEmp] at h
                                          | false =>
                                              simp only [hElsEmp, Bool.false_eq_true, ↓reduceIte] at h
                                              cases hMore : structureFlatIfsAux fuel afterEnd stop with
                                              | none => simp [hMore] at h
                                              | some pMore =>
                                                  rcases pMore with ⟨more, rem'⟩
                                                  simp only [hMore, Option.some.injEq, Prod.mk.injEq] at h
                                                  obtain ⟨rfl, rfl⟩ := h
                                                  have ihMore := emitOps_structureFlatIfsAux fuel afterEnd stop more rem' hMore
                                                  cases hElsList : els with
                                                  | nil => simp [hElsList] at hElsEmp
                                                  | cons e0 es =>
                                                      subst hElsList
                                                      have hIfB : opcodeByName? "OP_IF" = some 0x63 := by decide
                                                      simp only [Emit.emitOps, Emit.emitStackOp, hIfB,
                                                        ByteArray.append_assoc]
                                                      rw [← ihThn]
                                                      simp only [Emit.emitOps, emitOp_else_byte]
                                                      rw [← ihEls]
                                                      simp only [Emit.emitOps, emitOp_endif_byte, ByteArray.append_assoc]
                                                      rw [← ihMore]
                                        · have hNe : (sep2Code == "OP_ENDIF") = false := beq_false_of_ne hEnd2
                                          split at h <;> simp_all
                                    | _ => cases h
                          · split at h <;> simp_all
                    | _ => cases h
          · by_cases hElse : code = "OP_ELSE"
            · subst hElse
              cases stop with
              | false => simp [structureFlatIfsAux] at h
              | true =>
                  unfold structureFlatIfsAux at h
                  simp only [show ("OP_ELSE" == "OP_ELSE") = true by decide, ↓reduceIte,
                    Option.some.injEq, Prod.mk.injEq] at h
                  obtain ⟨rfl, rfl⟩ := h
                  simp [Emit.emitOps]
            · by_cases hEnd : code = "OP_ENDIF"
              · subst hEnd
                cases stop with
                | false => simp [structureFlatIfsAux] at h
                | true =>
                    unfold structureFlatIfsAux at h
                    simp only [show ("OP_ENDIF" == "OP_ELSE") = false by decide,
                      show ("OP_ENDIF" == "OP_ENDIF") = true by decide,
                      Bool.false_eq_true, ↓reduceIte,
                      Option.some.injEq, Prod.mk.injEq] at h
                    obtain ⟨rfl, rfl⟩ := h
                    simp [Emit.emitOps]
              · have hIfF : (code == "OP_IF") = false := beq_false_of_ne hIf
                have hElseF : (code == "OP_ELSE") = false := beq_false_of_ne hElse
                have hEndF : (code == "OP_ENDIF") = false := beq_false_of_ne hEnd
                unfold structureFlatIfsAux at h
                simp only [hIfF, hElseF, hEndF, Bool.false_eq_true, ↓reduceIte] at h
                cases hMore : structureFlatIfsAux fuel rest stop with
                | none => simp [hMore] at h
                | some pMore =>
                    rcases pMore with ⟨more, rem'⟩
                    simp only [hMore, Option.some.injEq, Prod.mk.injEq] at h
                    obtain ⟨rfl, rfl⟩ := h
                    have ihMore := emitOps_structureFlatIfsAux fuel rest stop more rem' hMore
                    simp only [Emit.emitOps, ByteArray.append_assoc, ihMore]
      | ifOp t e =>
          cases e with
          | none =>
              unfold structureFlatIfsAux at h
              cases hT : structureFlatIfsAux fuel t false with
              | none => simp [hT] at h
              | some pT =>
                  rcases pT with ⟨t', rT⟩
                  cases rT with
                  | cons _ _ => simp [hT] at h
                  | nil =>
                      cases hMore : structureFlatIfsAux fuel rest stop with
                      | none => simp [hT, hMore] at h
                      | some pMore =>
                          rcases pMore with ⟨more, rem'⟩
                          simp only [hT, hMore, Option.some.injEq, Prod.mk.injEq] at h
                          obtain ⟨rfl, rfl⟩ := h
                          have ihT := emitOps_structureFlatIfsAux fuel t false t' [] hT
                          have ihMore := emitOps_structureFlatIfsAux fuel rest stop more rem' hMore
                          simp only [Emit.emitOps, ByteArray.append_empty] at ihT
                          simp only [Emit.emitOps, Emit.emitStackOp, ihT, ByteArray.append_assoc, ihMore]
          | some eOps =>
              unfold structureFlatIfsAux at h
              cases hT : structureFlatIfsAux fuel t false with
              | none => simp [hT] at h
              | some pT =>
                  rcases pT with ⟨t', rT⟩
                  cases rT with
                  | cons _ _ => simp [hT] at h
                  | nil =>
                      cases hE : structureFlatIfsAux fuel eOps false with
                      | none => simp [hT, hE] at h
                      | some pE =>
                          rcases pE with ⟨e', rE⟩
                          cases rE with
                          | cons _ _ => simp [hT, hE] at h
                          | nil =>
                              cases hMore : structureFlatIfsAux fuel rest stop with
                              | none => simp [hT, hE, hMore] at h
                              | some pMore =>
                                  rcases pMore with ⟨more, rem'⟩
                                  simp only [hT, hE, hMore] at h
                                  cases hEmpNe : (eOps.isEmpty != e'.isEmpty) with
                                  | true => simp [hEmpNe] at h
                                  | false =>
                                      simp only [hEmpNe, Bool.false_eq_true, ↓reduceIte,
                                        Option.some.injEq, Prod.mk.injEq] at h
                                      obtain ⟨rfl, rfl⟩ := h
                                      have ihT := emitOps_structureFlatIfsAux fuel t false t' [] hT
                                      have ihE := emitOps_structureFlatIfsAux fuel eOps false e' [] hE
                                      have ihMore := emitOps_structureFlatIfsAux fuel rest stop more rem' hMore
                                      simp only [Emit.emitOps, ByteArray.append_empty] at ihT ihE
                                      have hEmpEq : eOps.isEmpty = e'.isEmpty := by
                                        simp only [bne_eq_false_iff_eq] at hEmpNe; exact hEmpNe
                                      cases eOps with
                                      | nil =>
                                          cases e' with
                                          | nil => simp only [Emit.emitOps, Emit.emitStackOp, ihT, ByteArray.append_assoc, ihMore]
                                          | cons _ _ => simp at hEmpEq
                                      | cons e0 es =>
                                          cases e' with
                                          | nil => simp at hEmpEq
                                          | cons e0' es' =>
                                              simp only [Emit.emitOps, Emit.emitStackOp, ihT, ByteArray.append_assoc]
                                              have hE' : Emit.emitStackOp e0' ++ Emit.emitOps es' =
                                                  Emit.emitStackOp e0 ++ Emit.emitOps es := ihE
                                              have hTail :
                                                  Emit.emitStackOp e0' ++ (Emit.emitOps es' ++ (ByteArray.mk #[0x68] ++ (Emit.emitOps more ++ Emit.emitOps rem'))) =
                                                  Emit.emitStackOp e0 ++ (Emit.emitOps es ++ (ByteArray.mk #[0x68] ++ Emit.emitOps rest)) := by
                                                rw [← ByteArray.append_assoc, hE', ByteArray.append_assoc, ihMore]
                                              rw [hTail]
      | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
      | placeholder _ _ | pushCodesepIndex | rawBytes _ =>
          unfold structureFlatIfsAux at h
          cases hMore : structureFlatIfsAux fuel rest stop with
          | none => simp [hMore] at h
          | some pMore =>
              rcases pMore with ⟨more, rem'⟩
              simp only [hMore, Option.some.injEq, Prod.mk.injEq] at h
              obtain ⟨rfl, rfl⟩ := h
              have ihMore := emitOps_structureFlatIfsAux fuel rest stop more rem' hMore
              simp only [Emit.emitOps, ByteArray.append_assoc, ihMore]

/-- Structuring flat `OP_IF`/`OP_ELSE`/`OP_ENDIF` spans preserves emitted bytes
identically. -/
theorem emitOps_structureFlatIfs {ops ops' : List StackOp}
    (h : structureFlatIfs ops = some ops') :
    Emit.emitOps ops' = Emit.emitOps ops := by
  unfold structureFlatIfs at h
  cases hAux : structureFlatIfsAux (stackOpsNodeCount ops + 1) ops false with
  | none => simp [hAux] at h
  | some p =>
      rcases p with ⟨out, rem⟩
      cases rem with
      | cons _ _ => simp [hAux] at h
      | nil =>
          simp only [hAux, Option.some.injEq] at h; subst h
          have hE := emitOps_structureFlatIfsAux (stackOpsNodeCount ops + 1) ops false out [] hAux
          simpa [Emit.emitOps, ByteArray.append_empty] using hE

theorem emitOpsFast_structureFlatIfs {ops ops' : List StackOp}
    (h : structureFlatIfs ops = some ops') :
    Emit.emitOpsFast ops' = Emit.emitOpsFast ops := by
  rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
  exact emitOps_structureFlatIfs h

/-- Check whether `ops` contains no flat `OP_IF`/`OP_ELSE`/`OP_ENDIF` tokens
(recursively inside `.ifOp` branches). Any such list is a fixed point of
`structureFlatIfs`. -/
def noFlatIfTokens : List StackOp → Bool
  | [] => true
  | .opcode "OP_IF" :: _ => false
  | .opcode "OP_ELSE" :: _ => false
  | .opcode "OP_ENDIF" :: _ => false
  | .ifOp t none :: rest => noFlatIfTokens t && noFlatIfTokens rest
  | .ifOp t (some e) :: rest => noFlatIfTokens t && noFlatIfTokens e && noFlatIfTokens rest
  | _ :: rest => noFlatIfTokens rest

/-- Structuring is monotone in fuel. -/
theorem structureFlatIfsAux_mono :
    ∀ (f1 f2 : Nat) (ops : List StackOp) (stop : Bool) (r : List StackOp × List StackOp),
      f1 ≤ f2 →
      structureFlatIfsAux f1 ops stop = some r →
      structureFlatIfsAux f2 ops stop = some r
  | 0, _, _, _, _, _, h => by simp [structureFlatIfsAux] at h
  | f1 + 1, 0, _, _, _, hLe, _ => by omega
  | f1 + 1, f2 + 1, [], false, r, _, h => h
  | f1 + 1, f2 + 1, [], true, _, _, h => by simp [structureFlatIfsAux] at h
  | f1 + 1, f2 + 1, op :: rest, stop, r, hLe, h => by
      have hLe' : f1 ≤ f2 := by omega
      cases op with
      | opcode code =>
          unfold structureFlatIfsAux at h ⊢
          by_cases hElse : (code == "OP_ELSE") = true
          · simp only [hElse, ↓reduceIte] at h ⊢; exact h
          · simp only [hElse] at h ⊢
            by_cases hEnd : (code == "OP_ENDIF") = true
            · simp only [hEnd, ↓reduceIte] at h ⊢; exact h
            · simp only [hEnd] at h ⊢
              by_cases hIf : (code == "OP_IF") = true
              · simp only [hIf, ↓reduceIte] at h ⊢
                cases hThn : structureFlatIfsAux f1 rest true with
                | none => simp [hThn] at h
                | some pThn =>
                    rcases pThn with ⟨thn, afterThn⟩
                    rw [structureFlatIfsAux_mono f1 f2 rest true (thn, afterThn) hLe' hThn]
                    simp only [hThn] at h
                    cases afterThn with
                    | nil => cases h
                    | cons sep afterSep =>
                        cases sep with
                        | opcode sepCode =>
                            by_cases hS1 : sepCode = "OP_ENDIF"
                            · subst hS1; simp only at h ⊢
                              cases hM : structureFlatIfsAux f1 afterSep stop with
                              | none => simp [hM] at h
                              | some pM =>
                                  rw [structureFlatIfsAux_mono f1 f2 afterSep stop pM hLe' hM]
                                  simpa [hM] using h
                            · by_cases hS2 : sepCode = "OP_ELSE"
                              · subst hS2; simp only at h ⊢
                                cases hE : structureFlatIfsAux f1 afterSep true with
                                | none => simp [hE] at h
                                | some pE =>
                                    rcases pE with ⟨els, afterEls⟩
                                    rw [structureFlatIfsAux_mono f1 f2 afterSep true (els, afterEls) hLe' hE]
                                    simp only [hE] at h
                                    cases afterEls with
                                    | nil => cases h
                                    | cons sep2 afterEnd =>
                                        cases sep2 with
                                        | opcode sep2Code =>
                                            by_cases hS3 : sep2Code = "OP_ENDIF"
                                            · subst hS3; simp only at h ⊢
                                              cases hEmp : els.isEmpty with
                                              | true => simp [hEmp] at h
                                              | false =>
                                                  simp only [hEmp, Bool.false_eq_true, ↓reduceIte] at h ⊢
                                                  cases hM : structureFlatIfsAux f1 afterEnd stop with
                                                  | none => simp [hM] at h
                                                  | some pM =>
                                                      rw [structureFlatIfsAux_mono f1 f2 afterEnd stop pM hLe' hM]
                                                      simpa [hM] using h
                                            · split at h <;> simp_all
                                        | _ => cases h
                              · split at h <;> simp_all
                        | _ => cases h
              · simp only [hIf] at h ⊢
                cases hM : structureFlatIfsAux f1 rest stop with
                | none => simp [hM] at h
                | some pM =>
                    rw [structureFlatIfsAux_mono f1 f2 rest stop pM hLe' hM]
                    simpa [hM] using h
      | ifOp t e =>
          cases e with
          | none =>
              unfold structureFlatIfsAux at h ⊢
              cases hT : structureFlatIfsAux f1 t false with
              | none => simp [hT] at h
              | some pT =>
                  rcases pT with ⟨t', rT⟩
                  rw [structureFlatIfsAux_mono f1 f2 t false (t', rT) hLe' hT]
                  simp only [hT] at h
                  cases rT with
                  | cons _ _ => cases h
                  | nil =>
                      cases hM : structureFlatIfsAux f1 rest stop with
                      | none => simp [hM] at h
                      | some pM =>
                          rw [structureFlatIfsAux_mono f1 f2 rest stop pM hLe' hM]
                          simpa [hM] using h
          | some e =>
              unfold structureFlatIfsAux at h ⊢
              cases hT : structureFlatIfsAux f1 t false with
              | none => simp [hT] at h
              | some pT =>
                  rcases pT with ⟨t', rT⟩
                  rw [structureFlatIfsAux_mono f1 f2 t false (t', rT) hLe' hT]
                  simp only [hT] at h
                  cases rT with
                  | cons _ _ => cases h
                  | nil =>
                      cases hE : structureFlatIfsAux f1 e false with
                      | none => simp [hE] at h
                      | some pE =>
                          rcases pE with ⟨e', rE⟩
                          rw [structureFlatIfsAux_mono f1 f2 e false (e', rE) hLe' hE]
                          simp only [hE] at h
                          cases rE with
                          | cons _ _ => cases h
                          | nil =>
                              cases hM : structureFlatIfsAux f1 rest stop with
                              | none => simp [hM] at h
                              | some pM =>
                                  rw [structureFlatIfsAux_mono f1 f2 rest stop pM hLe' hM]
                                  simpa [hM] using h
      | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
      | placeholder _ _ | pushCodesepIndex | rawBytes _ =>
          unfold structureFlatIfsAux at h ⊢
          cases hM : structureFlatIfsAux f1 rest stop with
          | none => simp [hM] at h
          | some pM =>
              rw [structureFlatIfsAux_mono f1 f2 rest stop pM hLe' hM]
              simpa [hM] using h

/-- When `stop = true`, `structureFlatIfsAux` stops at the first unmatched
`OP_ELSE`/`OP_ENDIF` inside `xs`, so appending arbitrary `ys` simply appends
`ys` to the returned remainder. -/
theorem structureFlatIfsAux_stop_append :
    ∀ (f : Nat) (xs ys xs' rem : List StackOp),
      structureFlatIfsAux f xs true = some (xs', rem) →
      structureFlatIfsAux f (xs ++ ys) true = some (xs', rem ++ ys)
  | 0, _, _, _, _, h => by simp [structureFlatIfsAux] at h
  | _ + 1, [], _, _, _, h => by simp [structureFlatIfsAux] at h
  | f + 1, op :: rest, ys, xs', rem, h => by
      cases op with
      | opcode code =>
          simp only [List.cons_append]
          unfold structureFlatIfsAux at h ⊢
          by_cases hElse : (code == "OP_ELSE") = true
          · simp only [hElse, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at h ⊢
            obtain ⟨rfl, rfl⟩ := h; simp
          · simp only [hElse] at h ⊢
            by_cases hEnd : (code == "OP_ENDIF") = true
            · simp only [hEnd, ↓reduceIte] at h ⊢
              cases h; simp
            · simp only [hEnd] at h ⊢
              by_cases hIf : (code == "OP_IF") = true
              · simp only [hIf, ↓reduceIte] at h ⊢
                cases hThn : structureFlatIfsAux f rest true with
                | none => simp [hThn] at h
                | some pThn =>
                    rcases pThn with ⟨thn, afterThn⟩
                    rw [structureFlatIfsAux_stop_append f rest ys thn afterThn hThn]
                    simp only [hThn] at h
                    cases afterThn with
                    | nil => cases h
                    | cons sep afterSep =>
                        simp only [List.cons_append]
                        cases sep with
                        | opcode sepCode =>
                            by_cases hS1 : sepCode = "OP_ENDIF"
                            · subst hS1; simp only at h ⊢
                              cases hM : structureFlatIfsAux f afterSep true with
                              | none => simp [hM] at h
                              | some pM =>
                                  rcases pM with ⟨more, rM⟩
                                  rw [structureFlatIfsAux_stop_append f afterSep ys more rM hM]
                                  simp only [hM] at h
                                  cases h; rfl
                            · by_cases hS2 : sepCode = "OP_ELSE"
                              · subst hS2; simp only at h ⊢
                                cases hE : structureFlatIfsAux f afterSep true with
                                | none => simp [hE] at h
                                | some pE =>
                                    rcases pE with ⟨els, afterEls⟩
                                    rw [structureFlatIfsAux_stop_append f afterSep ys els afterEls hE]
                                    simp only [hE] at h
                                    cases afterEls with
                                    | nil => cases h
                                    | cons sep2 afterEnd =>
                                        simp only [List.cons_append]
                                        cases sep2 with
                                        | opcode sep2Code =>
                                            by_cases hS3 : sep2Code = "OP_ENDIF"
                                            · subst hS3; simp only at h ⊢
                                              cases hEmp : els.isEmpty with
                                              | true => simp [hEmp] at h
                                              | false =>
                                                  simp only [hEmp, Bool.false_eq_true, ↓reduceIte] at h ⊢
                                                  cases hM : structureFlatIfsAux f afterEnd true with
                                                  | none => simp [hM] at h
                                                  | some pM =>
                                                      rcases pM with ⟨more, rM⟩
                                                      rw [structureFlatIfsAux_stop_append f afterEnd ys more rM hM]
                                                      simp only [hM, Option.some.injEq, Prod.mk.injEq] at h
                                                      obtain ⟨rfl, rfl⟩ := h; rfl
                                            · split at h <;> simp_all
                                        | _ => cases h
                              · split at h <;> simp_all
                        | _ => cases h
              · simp only [hIf] at h ⊢
                cases hM : structureFlatIfsAux f rest true with
                | none => simp [hM] at h
                | some pM =>
                    rcases pM with ⟨more, rM⟩
                    rw [structureFlatIfsAux_stop_append f rest ys more rM hM]
                    simp only [hM] at h
                    cases h; rfl
      | ifOp t e =>
          cases e with
          | none =>
              simp only [List.cons_append]
              unfold structureFlatIfsAux at h ⊢
              cases hT : structureFlatIfsAux f t false with
              | none => simp [hT] at h
              | some pT =>
                  rcases pT with ⟨t', rT⟩
                  simp only [hT] at h ⊢
                  cases rT with
                  | cons _ _ => cases h
                  | nil =>
                      cases hM : structureFlatIfsAux f rest true with
                      | none => simp [hM] at h
                      | some pM =>
                          rcases pM with ⟨more, rM⟩
                          rw [structureFlatIfsAux_stop_append f rest ys more rM hM]
                          simp only [hM, Option.some.injEq, Prod.mk.injEq] at h
                          obtain ⟨rfl, rfl⟩ := h; rfl
          | some e =>
              simp only [List.cons_append]
              unfold structureFlatIfsAux at h ⊢
              cases hT : structureFlatIfsAux f t false with
              | none => simp [hT] at h
              | some pT =>
                  rcases pT with ⟨t', rT⟩
                  simp only [hT] at h ⊢
                  cases rT with
                  | cons _ _ => cases h
                  | nil =>
                      cases hE : structureFlatIfsAux f e false with
                      | none => simp [hE] at h
                      | some pE =>
                          rcases pE with ⟨e', rE⟩
                          simp only [hE] at h ⊢
                          cases rE with
                          | cons _ _ => cases h
                          | nil =>
                              cases hM : structureFlatIfsAux f rest true with
                              | none => simp [hM] at h
                              | some pM =>
                                  rcases pM with ⟨more, rM⟩
                                  rw [structureFlatIfsAux_stop_append f rest ys more rM hM]
                                  simp only [hM] at h ⊢
                                  cases hEmp : (e.isEmpty != e'.isEmpty) with
                                  | true => simp [hEmp] at h
                                  | false =>
                                      simp only [hEmp, Bool.false_eq_true, ↓reduceIte,
                                        Option.some.injEq, Prod.mk.injEq] at h ⊢
                                      obtain ⟨rfl, rfl⟩ := h; exact ⟨rfl, rfl⟩
      | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
      | placeholder _ _ | pushCodesepIndex | rawBytes _ =>
          simp only [List.cons_append]
          unfold structureFlatIfsAux at h ⊢
          cases hM : structureFlatIfsAux f rest true with
          | none => simp [hM] at h
          | some pM =>
              rcases pM with ⟨more, rM⟩
              rw [structureFlatIfsAux_stop_append f rest ys more rM hM]
              simp only [hM, Option.some.injEq, Prod.mk.injEq] at h
              obtain ⟨rfl, rfl⟩ := h; rfl

/-- Appending two self-contained structured op lists preserves `structureFlatIfsAux`. -/
theorem structureFlatIfsAux_append :
    ∀ (f1 f2 : Nat) (xs ys xs' ys' rem : List StackOp) (stop : Bool),
      structureFlatIfsAux (f1 + 1) xs false = some (xs', []) →
      structureFlatIfsAux (f2 + 1) ys stop = some (ys', rem) →
      structureFlatIfsAux (f1 + f2 + 1) (xs ++ ys) stop = some (xs' ++ ys', rem)
  | f1, f2, [], ys, xs', ys', rem, stop, h1, h2 => by
      simp only [structureFlatIfsAux, Option.some.injEq, Prod.mk.injEq] at h1
      obtain ⟨rfl, _⟩ := h1
      simp only [List.nil_append]
      exact structureFlatIfsAux_mono (f2 + 1) (f1 + f2 + 1) ys stop (ys', rem) (by omega) h2
  | 0, _, op :: rest, _, _, _, _, _, h1, _ => by
      cases op with
      | opcode code =>
          unfold structureFlatIfsAux at h1
          by_cases hElse : (code == "OP_ELSE") = true
          · simp [hElse] at h1
          · simp only [hElse] at h1
            by_cases hEnd : (code == "OP_ENDIF") = true
            · simp [hEnd] at h1
            · simp only [hEnd] at h1
              by_cases hIf : (code == "OP_IF") = true
              · simp [hIf, structureFlatIfsAux] at h1
              · simp [hIf, structureFlatIfsAux] at h1
      | ifOp t e => cases e <;> simp [structureFlatIfsAux] at h1
      | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
      | placeholder _ _ | pushCodesepIndex | rawBytes _ =>
          simp [structureFlatIfsAux] at h1
  | f1 + 1, f2, op :: rest, ys, xs', ys', rem, stop, h1, h2 => by
      simp only [List.cons_append]
      have hEq : f1 + 1 + f2 + 1 = (f1 + f2 + 1) + 1 := by omega
      rw [hEq]
      cases op with
      | opcode code =>
          unfold structureFlatIfsAux at h1 ⊢
          by_cases hElse : (code == "OP_ELSE") = true
          · simp [hElse] at h1
          · simp only [hElse] at h1 ⊢
            by_cases hEnd : (code == "OP_ENDIF") = true
            · simp [hEnd] at h1
            · simp only [hEnd] at h1 ⊢
              by_cases hIf : (code == "OP_IF") = true
              · simp only [hIf, ↓reduceIte] at h1 ⊢
                cases hThn : structureFlatIfsAux (f1 + 1) rest true with
                | none => simp [hThn] at h1
                | some pThn =>
                    rcases pThn with ⟨thn, afterThn⟩
                    have hThnApp := structureFlatIfsAux_mono (f1 + 1) (f1 + f2 + 1) (rest ++ ys) true
                      (thn, afterThn ++ ys) (by omega)
                      (structureFlatIfsAux_stop_append (f1 + 1) rest ys thn afterThn hThn)
                    rw [hThnApp]
                    simp only [hThn] at h1
                    cases afterThn with
                    | nil => cases h1
                    | cons sep afterSep =>
                        simp only [List.cons_append]
                        cases sep with
                        | opcode sepCode =>
                            by_cases hS1 : sepCode = "OP_ENDIF"
                            · subst hS1; simp only at h1 ⊢
                              cases hM : structureFlatIfsAux (f1 + 1) afterSep false with
                              | none => simp [hM] at h1
                              | some pM =>
                                  rcases pM with ⟨more, rM⟩
                                  simp only [hM] at h1
                                  cases h1
                                  rw [structureFlatIfsAux_append f1 f2 afterSep ys more ys' rem stop hM h2]
                                  rfl
                            · by_cases hS2 : sepCode = "OP_ELSE"
                              · subst hS2; simp only at h1 ⊢
                                cases hE : structureFlatIfsAux (f1 + 1) afterSep true with
                                | none => simp [hE] at h1
                                | some pE =>
                                    rcases pE with ⟨els, afterEls⟩
                                    have hElsApp := structureFlatIfsAux_mono (f1 + 1) (f1 + f2 + 1) (afterSep ++ ys) true
                                      (els, afterEls ++ ys) (by omega)
                                      (structureFlatIfsAux_stop_append (f1 + 1) afterSep ys els afterEls hE)
                                    rw [hElsApp]
                                    simp only [hE] at h1
                                    cases afterEls with
                                    | nil => cases h1
                                    | cons sep2 afterEnd =>
                                        simp only [List.cons_append]
                                        cases sep2 with
                                        | opcode sep2Code =>
                                            by_cases hS3 : sep2Code = "OP_ENDIF"
                                            · subst hS3; simp only at h1 ⊢
                                              cases hEmp : els.isEmpty with
                                              | true => simp [hEmp] at h1
                                              | false =>
                                                  simp only [hEmp, Bool.false_eq_true, ↓reduceIte] at h1 ⊢
                                                  cases hM : structureFlatIfsAux (f1 + 1) afterEnd false with
                                                  | none => simp [hM] at h1
                                                  | some pM =>
                                                      rcases pM with ⟨more, rM⟩
                                                      simp only [hM, Option.some.injEq, Prod.mk.injEq] at h1
                                                      obtain ⟨rfl, rfl⟩ := h1
                                                      rw [structureFlatIfsAux_append f1 f2 afterEnd ys more ys' rem stop hM h2]
                                                      rfl
                                            · split at h1 <;> simp_all
                                        | _ => cases h1
                              · split at h1 <;> simp_all
                        | _ => cases h1
              · simp only [hIf] at h1 ⊢
                cases hM : structureFlatIfsAux (f1 + 1) rest false with
                | none => simp [hM] at h1
                | some pM =>
                    rcases pM with ⟨more, rM⟩
                    simp only [hM] at h1
                    cases h1
                    rw [structureFlatIfsAux_append f1 f2 rest ys more ys' rem stop hM h2]
                    rfl
      | ifOp t e =>
          cases e with
          | none =>
              unfold structureFlatIfsAux at h1 ⊢
              cases hT : structureFlatIfsAux (f1 + 1) t false with
              | none => simp [hT] at h1
              | some pT =>
                  rcases pT with ⟨t', rT⟩
                  cases rT with
                  | cons _ _ => simp [hT] at h1
                  | nil =>
                      rw [structureFlatIfsAux_mono (f1 + 1) (f1 + f2 + 1) t false (t', []) (by omega) hT]
                      simp only [hT] at h1
                      cases hM : structureFlatIfsAux (f1 + 1) rest false with
                      | none => simp [hM] at h1
                      | some pM =>
                          rcases pM with ⟨more, rM⟩
                          simp only [hM, Option.some.injEq, Prod.mk.injEq] at h1
                          obtain ⟨rfl, rfl⟩ := h1
                          rw [structureFlatIfsAux_append f1 f2 rest ys more ys' rem stop hM h2]
                          rfl
          | some e =>
              unfold structureFlatIfsAux at h1 ⊢
              cases hT : structureFlatIfsAux (f1 + 1) t false with
              | none => simp [hT] at h1
              | some pT =>
                  rcases pT with ⟨t', rT⟩
                  cases rT with
                  | cons _ _ => simp [hT] at h1
                  | nil =>
                      cases hE : structureFlatIfsAux (f1 + 1) e false with
                      | none => simp [hT, hE] at h1
                      | some pE =>
                          rcases pE with ⟨e', rE⟩
                          cases rE with
                          | cons _ _ => simp [hT, hE] at h1
                          | nil =>
                              rw [structureFlatIfsAux_mono (f1 + 1) (f1 + f2 + 1) t false (t', []) (by omega) hT,
                                  structureFlatIfsAux_mono (f1 + 1) (f1 + f2 + 1) e false (e', []) (by omega) hE]
                              simp only [hT, hE] at h1
                              cases hM : structureFlatIfsAux (f1 + 1) rest false with
                              | none => simp [hM] at h1
                              | some pM =>
                                  rcases pM with ⟨more, rM⟩
                                  simp only [hM] at h1
                                  cases hEmp : (e.isEmpty != e'.isEmpty) with
                                  | true => simp [hEmp] at h1
                                  | false =>
                                      simp only [hEmp, Bool.false_eq_true, ↓reduceIte,
                                        Option.some.injEq, Prod.mk.injEq] at h1
                                      obtain ⟨rfl, rfl⟩ := h1
                                      rw [structureFlatIfsAux_append f1 f2 rest ys more ys' rem stop hM h2]
                                      simp [hEmp]
      | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
      | placeholder _ _ | pushCodesepIndex | rawBytes _ =>
          unfold structureFlatIfsAux at h1 ⊢
          cases hM : structureFlatIfsAux (f1 + 1) rest false with
          | none => simp [hM] at h1
          | some pM =>
              rcases pM with ⟨more, rM⟩
              simp only [hM, Option.some.injEq, Prod.mk.injEq] at h1
              obtain ⟨rfl, rfl⟩ := h1
              rw [structureFlatIfsAux_append f1 f2 rest ys more ys' rem stop hM h2]
              rfl

theorem stackOpsNodeCount_append : ∀ (xs ys : List StackOp),
    stackOpsNodeCount (xs ++ ys) = stackOpsNodeCount xs + stackOpsNodeCount ys
  | [], ys => by simp [stackOpsNodeCount]
  | op :: rest, ys => by
      cases op with
      | ifOp t e =>
          cases e with
          | none =>
              simp only [List.cons_append, stackOpsNodeCount]
              rw [stackOpsNodeCount_append rest ys]; omega
          | some e =>
              simp only [List.cons_append, stackOpsNodeCount]
              rw [stackOpsNodeCount_append rest ys]; omega
      | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
      | opcode _ | placeholder _ _ | pushCodesepIndex | rawBytes _ =>
          simp only [List.cons_append, stackOpsNodeCount]
          rw [stackOpsNodeCount_append rest ys]; omega

/-- `structureFlatIfs` distributes over list append. -/
theorem structureFlatIfs_append {xs ys xs' ys' : List StackOp}
    (hx : structureFlatIfs xs = some xs') (hy : structureFlatIfs ys = some ys') :
    structureFlatIfs (xs ++ ys) = some (xs' ++ ys') := by
  unfold structureFlatIfs at hx hy ⊢
  cases hX : structureFlatIfsAux (stackOpsNodeCount xs + 1) xs false with
  | none => simp [hX] at hx
  | some pX =>
      rcases pX with ⟨ox, rx⟩
      cases rx with
      | cons _ _ => simp [hX] at hx
      | nil =>
          simp only [hX, Option.some.injEq] at hx; subst hx
          cases hY : structureFlatIfsAux (stackOpsNodeCount ys + 1) ys false with
          | none => simp [hY] at hy
          | some pY =>
              rcases pY with ⟨oy, ry⟩
              cases ry with
              | cons _ _ => simp [hY] at hy
              | nil =>
                  simp only [hY, Option.some.injEq] at hy; subst hy
                  rw [stackOpsNodeCount_append]
                  have hApp := structureFlatIfsAux_append
                    (stackOpsNodeCount xs) (stackOpsNodeCount ys)
                    xs ys ox oy [] false hX hY
                  rw [hApp]

private theorem structureFlatIfsAux_of_noFlatIfTokens :
    ∀ (ops : List StackOp) (fuel : Nat),
      stackOpsNodeCount ops + 1 ≤ fuel →
      noFlatIfTokens ops = true →
      structureFlatIfsAux fuel ops false = some (ops, [])
  | [], fuel, hFuel, _ => by
      cases fuel with
      | zero => omega
      | succ f => rfl
  | op :: rest, fuel, hFuel, hNo => by
      cases fuel with
      | zero => simp at hFuel
      | succ f =>
          cases op with
          | opcode code =>
              have hNeIf : code ≠ "OP_IF" := by
                intro heq; subst heq; simp [noFlatIfTokens] at hNo
              have hNeElse : code ≠ "OP_ELSE" := by
                intro heq; subst heq; simp [noFlatIfTokens] at hNo
              have hNeEnd : code ≠ "OP_ENDIF" := by
                intro heq; subst heq; simp [noFlatIfTokens] at hNo
              have hNoRest : noFlatIfTokens rest = true := by
                unfold noFlatIfTokens at hNo
                split at hNo <;> simp_all
              have hLe : stackOpsNodeCount rest + 1 ≤ f := by
                simp only [stackOpsNodeCount] at hFuel; omega
              unfold structureFlatIfsAux
              simp only [beq_false_of_ne hNeElse, beq_false_of_ne hNeEnd, beq_false_of_ne hNeIf,
                Bool.false_eq_true, ↓reduceIte]
              rw [structureFlatIfsAux_of_noFlatIfTokens rest f hLe hNoRest]
          | ifOp t e =>
              cases e with
              | none =>
                  simp only [noFlatIfTokens, Bool.and_eq_true] at hNo
                  simp only [stackOpsNodeCount] at hFuel
                  unfold structureFlatIfsAux
                  rw [structureFlatIfsAux_of_noFlatIfTokens t f (by omega) hNo.1,
                      structureFlatIfsAux_of_noFlatIfTokens rest f (by omega) hNo.2]
              | some e =>
                  simp only [noFlatIfTokens, Bool.and_eq_true] at hNo
                  simp only [stackOpsNodeCount] at hFuel
                  unfold structureFlatIfsAux
                  rw [structureFlatIfsAux_of_noFlatIfTokens t f (by omega) hNo.1.1,
                      structureFlatIfsAux_of_noFlatIfTokens e f (by omega) hNo.1.2,
                      structureFlatIfsAux_of_noFlatIfTokens rest f (by omega) hNo.2]
                  simp
          | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
          | placeholder _ _ | pushCodesepIndex | rawBytes _ =>
              simp only [noFlatIfTokens] at hNo
              simp only [stackOpsNodeCount] at hFuel
              unfold structureFlatIfsAux
              rw [structureFlatIfsAux_of_noFlatIfTokens rest f (by omega) hNo]

/-- Any op list with no flat `OP_IF`/`OP_ELSE`/`OP_ENDIF` tokens is a fixed point
of `structureFlatIfs`. -/
theorem structureFlatIfs_of_noFlatIfTokens {ops : List StackOp}
    (h : noFlatIfTokens ops = true) :
    structureFlatIfs ops = some ops := by
  unfold structureFlatIfs
  rw [structureFlatIfsAux_of_noFlatIfTokens ops (stackOpsNodeCount ops + 1) (Nat.le_refl _) h]

/-- Tail-recursive (along list spines) node counter for `@[csimp]` replacement of
`stackOpsNodeCount`, preventing call-stack overflow on large EC/P-384 scripts. -/
def stackOpsNodeCountFastAux (acc : Nat) : List StackOp → Nat
  | [] => acc
  | .ifOp t none :: rest =>
      stackOpsNodeCountFastAux (acc + 1 + stackOpsNodeCountFastAux 0 t) rest
  | .ifOp t (some e) :: rest =>
      stackOpsNodeCountFastAux
        (acc + 1 + stackOpsNodeCountFastAux 0 t + stackOpsNodeCountFastAux 0 e) rest
  | _ :: rest => stackOpsNodeCountFastAux (acc + 1) rest

def stackOpsNodeCountFast (ops : List StackOp) : Nat :=
  stackOpsNodeCountFastAux 0 ops

private theorem stackOpsNodeCountFastAux_eq :
    ∀ (ops : List StackOp) (acc : Nat),
      stackOpsNodeCountFastAux acc ops = acc + stackOpsNodeCount ops
  | [], acc => by simp [stackOpsNodeCountFastAux, stackOpsNodeCount]
  | op :: rest, acc => by
      cases op with
      | ifOp t e =>
          cases e with
          | none =>
              simp only [stackOpsNodeCountFastAux, stackOpsNodeCount]
              rw [stackOpsNodeCountFastAux_eq rest, stackOpsNodeCountFastAux_eq t]
              omega
          | some e =>
              simp only [stackOpsNodeCountFastAux, stackOpsNodeCount]
              rw [stackOpsNodeCountFastAux_eq rest, stackOpsNodeCountFastAux_eq t,
                stackOpsNodeCountFastAux_eq e]
              omega
      | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
      | opcode _ | placeholder _ _ | pushCodesepIndex | rawBytes _ =>
          simp only [stackOpsNodeCountFastAux, stackOpsNodeCount]
          rw [stackOpsNodeCountFastAux_eq rest]
          omega

@[csimp] theorem stackOpsNodeCount_eq_fast :
    @stackOpsNodeCount = @stackOpsNodeCountFast := by
  funext ops
  unfold stackOpsNodeCountFast
  rw [stackOpsNodeCountFastAux_eq]
  omega

/-- Fast path for `structureFlatIfs`: when `ops` has no flat `OP_IF`/`OP_ELSE`/`OP_ENDIF`
tokens (the common case for all lowered crypto/EC/stateful scripts), return `some ops`
directly in O(N) tail-recursive stack space without calling `structureFlatIfsAux`. -/
def structureFlatIfsFast (ops : List StackOp) : Option (List StackOp) :=
  if noFlatIfTokens ops then some ops
  else
    match structureFlatIfsAux (stackOpsNodeCount ops + 1) ops false with
    | some (out, []) => some out
    | _ => none

@[csimp] theorem structureFlatIfs_eq_fast :
    @structureFlatIfs = @structureFlatIfsFast := by
  funext ops
  unfold structureFlatIfsFast
  cases h : noFlatIfTokens ops with
  | true => simp [structureFlatIfs_of_noFlatIfTokens h]
  | false => simp [structureFlatIfs]

/-! ## Splitting Around the Top-Level `.rawBytes` OP_PUSH_TX Marker -/

/-- Split an op list at its first top-level `.rawBytes blob` marker. -/
def splitAtRawBytes : List StackOp → Option (List StackOp × ByteArray × List StackOp)
  | [] => none
  | .rawBytes blob :: rest => some ([], blob, rest)
  | op :: rest =>
      match splitAtRawBytes rest with
      | some (pre, blob, post) => some (op :: pre, blob, post)
      | none => none

/-- Tail-recursive implementation of `splitAtRawBytes` for `@[csimp]`. -/
def splitAtRawBytesFastAux (acc : List StackOp) :
    List StackOp → Option (List StackOp × ByteArray × List StackOp)
  | [] => none
  | .rawBytes blob :: rest => some (acc.reverse, blob, rest)
  | op :: rest => splitAtRawBytesFastAux (op :: acc) rest

def splitAtRawBytesFast (ops : List StackOp) :
    Option (List StackOp × ByteArray × List StackOp) :=
  splitAtRawBytesFastAux [] ops

private theorem splitAtRawBytesFastAux_eq :
    ∀ (ops acc : List StackOp),
      splitAtRawBytesFastAux acc ops =
        (splitAtRawBytes ops).map (fun (pre, blob, post) => (acc.reverse ++ pre, blob, post))
  | [], acc => by simp [splitAtRawBytesFastAux, splitAtRawBytes]
  | op :: rest, acc => by
      cases op with
      | rawBytes blob =>
          simp [splitAtRawBytesFastAux, splitAtRawBytes]
      | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
      | opcode _ | ifOp _ _ | placeholder _ _ | pushCodesepIndex =>
          unfold splitAtRawBytesFastAux splitAtRawBytes
          rw [splitAtRawBytesFastAux_eq rest]
          cases h : splitAtRawBytes rest with
          | none => rfl
          | some tri =>
              rcases tri with ⟨pre, blob, post⟩
              simp [List.reverse_cons, List.append_assoc]

@[csimp] theorem splitAtRawBytes_eq_fast :
    @splitAtRawBytes = @splitAtRawBytesFast := by
  funext ops
  unfold splitAtRawBytesFast
  rw [splitAtRawBytesFastAux_eq]
  cases splitAtRawBytes ops <;> simp

theorem splitAtRawBytes_eq :
    ∀ {ops pre post : List StackOp} {blob : ByteArray},
      splitAtRawBytes ops = some (pre, blob, post) →
      ops = pre ++ [.rawBytes blob] ++ post
  | [], _, _, _, h => by simp [splitAtRawBytes] at h
  | .rawBytes b :: rest, pre, post, blob, h => by
      simp only [splitAtRawBytes, Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl, rfl⟩ := h; rfl
  | op :: rest, pre, post, blob, h => by
      cases op with
      | rawBytes b =>
          simp only [splitAtRawBytes, Option.some.injEq, Prod.mk.injEq] at h
          obtain ⟨rfl, rfl, rfl⟩ := h; rfl
      | push _ | dup | swap | roll _ | pick _ | pickStruct _ | drop | nip | over | rot | tuck
      | opcode _ | ifOp _ _ | placeholder _ _ | pushCodesepIndex =>
          unfold splitAtRawBytes at h
          cases hRec : splitAtRawBytes rest with
          | none => simp [hRec] at h
          | some tri =>
              rcases tri with ⟨pre', b', post'⟩
              simp only [hRec, Option.some.injEq, Prod.mk.injEq] at h
              obtain ⟨rfl, rfl, rfl⟩ := h
              have ih := splitAtRawBytes_eq hRec
              simp [ih]

/-! ## Master Stateful Emit/Parse/Eval Bridge Around `OP_PUSH_TX` -/

private theorem compEmittableOpsExt_append_se : ∀ (xs ys : List StackOp),
    compEmittableOpsExt (xs ++ ys) = (compEmittableOpsExt xs && compEmittableOpsExt ys)
  | [], ys => by simp [compEmittableOpsExt]
  | x :: xs, ys => by
      simp only [List.cons_append, compEmittableOpsExt, compEmittableOpsExt_append_se xs ys,
        Bool.and_assoc]

private theorem canonOpsExt_append_se : ∀ (xs ys : List StackOp),
    canonOpsExt (xs ++ ys) = canonOpsExt xs ++ canonOpsExt ys
  | [], ys => rfl
  | x :: xs, ys => by simp only [List.cons_append, canonOpsExt, canonOpsExt_append_se xs ys]

/- Decidable check that `canonOpsExt` preserves **exact** `.ok` states and error-ness
(extending `canonOpsExtFixed` to also allow `.pickStruct d` → `.pick d` and
`.opcode "OP_DUP"` / `"OP_SWAP"` / `"OP_NIP"` / `"OP_OVER"` / `"OP_ROT"` /
`"OP_TUCK"` / `"OP_DROP"`, whose `stepNonIf` semantics agree up to underflow error message). -/
mutual
def canonOpExtRunEq : StackOp → Bool
  | .placeholder _ _ | .pushCodesepIndex => false
  | .push (.bool _) => false
  | .push (.bigint i) => decide (i = -1 ∨ (0 ≤ i ∧ i ≤ 16))
  | .push (.bytes bs) =>
      decide (bs.size ≠ 0 ∧ (bs.size ≠ 1 ∨
        (¬(1 ≤ (bs.get! 0).toNat ∧ (bs.get! 0).toNat ≤ 16) ∧ bs.get! 0 ≠ 0x81)))
  | .ifOp thn none => canonOpsExtRunEq thn
  | .ifOp _ (some []) => false
  | .ifOp thn (some (e :: es)) => canonOpsExtRunEq thn && canonOpsExtRunEq (e :: es)
  | _ => true

def canonOpsExtRunEq : List StackOp → Bool
  | [] => true
  | op :: rest => canonOpExtRunEq op && canonOpsExtRunEq rest
end

/-- Exact equality on `.ok` results, and both-error agreement (ignoring error strings). -/
def OkEqOrBothErr (r1 r2 : EvalResult StackState) : Prop :=
  match r1, r2 with
  | .ok s1, .ok s2 => s1 = s2
  | .error _, .error _ => True
  | _, _ => False

private theorem okEqOrBothErr_refl (r : EvalResult StackState) : OkEqOrBothErr r r := by
  cases r <;> simp [OkEqOrBothErr]

private theorem stepNonIf_canonOpExt_rel_of_runEq :
    ∀ (op : StackOp) (s : StackState),
      canonOpExtRunEq op = true →
      (∀ t e, op ≠ .ifOp t e) →
      OkEqOrBothErr (stepNonIf (canonOpExt op) s) (stepNonIf op s)
  | .pickStruct d, s, _, _ => by
      simp only [canonOpExt, stepNonIf, applyPick, applyPickStruct]
      by_cases hd : d ≥ s.stack.length
      · simp [hd, OkEqOrBothErr]
      · simp [hd, OkEqOrBothErr]
  | .placeholder _ _, _, h, _ => by cases h
  | .pushCodesepIndex, _, h, _ => by cases h
  | .push (.bool _), _, h, _ => by cases h
  | .push (.bigint i), s, h, _ => by
      simp only [canonOpExtRunEq, decide_eq_true_eq] at h
      simp [canonOpExt, h, okEqOrBothErr_refl]
  | .push (.bytes bs), s, h, _ => by
      simp only [canonOpExtRunEq, decide_eq_true_eq] at h
      rcases h with ⟨h0, h1 | ⟨h116, h81⟩⟩
      · simp [canonOpExt, h0, h1, okEqOrBothErr_refl]
      · by_cases hSz1 : bs.size = 1
        · simp [canonOpExt, hSz1, h116, h81, okEqOrBothErr_refl]
        · simp [canonOpExt, h0, hSz1, okEqOrBothErr_refl]
  | .dup, s, _, _ | .swap, s, _, _ | .nip, s, _, _ | .over, s, _, _
  | .rot, s, _, _ | .tuck, s, _, _ | .drop, s, _, _
  | .pick _, s, _, _ | .roll _, s, _, _ | .rawBytes _, s, _, _ => okEqOrBothErr_refl _
  | .ifOp t e, _, _, hNo => False.elim (hNo t e rfl)
  | .opcode code, s, _, _ => by
      by_cases h1 : code = "OP_DUP"; · subst h1; simp [canonOpExt, stepNonIf, runOpcode, okEqOrBothErr_refl]
      by_cases h2 : code = "OP_SWAP"; · subst h2; simp [canonOpExt, stepNonIf, runOpcode, okEqOrBothErr_refl]
      by_cases h3 : code = "OP_NIP"; · subst h3; simp [canonOpExt, stepNonIf, runOpcode, okEqOrBothErr_refl]
      by_cases h4 : code = "OP_OVER"; · subst h4; simp [canonOpExt, stepNonIf, runOpcode, okEqOrBothErr_refl]
      by_cases h5 : code = "OP_ROT"; · subst h5; simp [canonOpExt, stepNonIf, runOpcode, okEqOrBothErr_refl]
      by_cases h6 : code = "OP_TUCK"; · subst h6; simp [canonOpExt, stepNonIf, runOpcode, okEqOrBothErr_refl]
      by_cases h7 : code = "OP_DROP"; · subst h7; simp [canonOpExt, stepNonIf, runOpcode, okEqOrBothErr_refl]
      by_cases h8 : code = "OP_0"; · subst h8; simp [canonOpExt, stepNonIf, runOpcode, okEqOrBothErr_refl]
      have hEq : canonOpExt (.opcode code) = .opcode code := by
        unfold canonOpExt
        split <;> first | rfl | (exfalso; simp_all)
      rw [hEq]; exact okEqOrBothErr_refl _

private theorem canonOpExt_ne_ifOp :
    ∀ (op : StackOp), (∀ t e, op ≠ .ifOp t e) → ∀ t e, canonOpExt op ≠ .ifOp t e
  | .ifOp t e, hNo, _, _ => False.elim (hNo t e rfl)
  | .push (.bigint i), _, _, _ => by simp only [canonOpExt]; split <;> simp
  | .push (.bool b), _, _, _ => by cases b <;> simp [canonOpExt]
  | .push (.bytes bs), _, _, _ => by
      unfold canonOpExt
      split
      · simp
      · split
        · dsimp only
          split
          · simp
          · split <;> simp
        · simp
  | .opcode code, _, _, _ => by
      by_cases h1 : code = "OP_DUP"; · subst h1; simp [canonOpExt]
      by_cases h2 : code = "OP_SWAP"; · subst h2; simp [canonOpExt]
      by_cases h3 : code = "OP_NIP"; · subst h3; simp [canonOpExt]
      by_cases h4 : code = "OP_OVER"; · subst h4; simp [canonOpExt]
      by_cases h5 : code = "OP_ROT"; · subst h5; simp [canonOpExt]
      by_cases h6 : code = "OP_TUCK"; · subst h6; simp [canonOpExt]
      by_cases h7 : code = "OP_DROP"; · subst h7; simp [canonOpExt]
      by_cases h8 : code = "OP_0"; · subst h8; simp [canonOpExt]
      have hEq : canonOpExt (.opcode code) = .opcode code := by
        unfold canonOpExt; split <;> first | rfl | (exfalso; simp_all)
      rw [hEq]; intro hC; cases hC
  | .dup, _, _, _ | .swap, _, _, _ | .roll _, _, _, _ | .pick _, _, _, _
  | .pickStruct _, _, _, _ | .drop, _, _, _ | .nip, _, _, _ | .over, _, _, _
  | .rot, _, _, _ | .tuck, _, _, _ | .placeholder _ _, _, _, _
  | .pushCodesepIndex, _, _, _ | .rawBytes _, _, _, _ => by simp [canonOpExt]

theorem runOps_canonOpsExt_rel_of_runEq :
    ∀ (ops : List StackOp),
      canonOpsExtRunEq ops = true →
      ∀ (s : StackState), OkEqOrBothErr (runOps (canonOpsExt ops) s) (runOps ops s)
  | [], _, _ => okEqOrBothErr_refl _
  | op :: rest, h, s => by
      simp only [canonOpsExtRunEq, Bool.and_eq_true] at h
      have ihRest := runOps_canonOpsExt_rel_of_runEq rest h.2
      cases op with
      | ifOp thn els =>
          cases els with
          | none =>
              simp only [canonOpExtRunEq] at h
              have ihThn := runOps_canonOpsExt_rel_of_runEq thn h.1
              simp only [canonOpsExt, canonOpExt, runOps]
              cases hPop : s.pop? with
              | none => exact okEqOrBothErr_refl _
              | some p =>
                  rcases p with ⟨v, s'⟩
                  dsimp only
                  cases hB : asBool? v with
                  | none => exact okEqOrBothErr_refl _
                  | some b =>
                      cases b with
                      | false => exact ihRest s'
                      | true =>
                          dsimp only
                          have hT := ihThn s'
                          cases h1 : runOps (canonOpsExt thn) s' <;> cases h2 : runOps thn s' <;>
                            simp only [h1, h2, OkEqOrBothErr] at hT ⊢
                          · subst hT; exact ihRest _
          | some elsOps =>
              cases elsOps with
              | nil => simp [canonOpExtRunEq] at h
              | cons e es =>
                  simp only [canonOpExtRunEq, Bool.and_eq_true] at h
                  have ihThn := runOps_canonOpsExt_rel_of_runEq thn h.1.1
                  have ihEls := runOps_canonOpsExt_rel_of_runEq (e :: es) h.1.2
                  simp only [canonOpsExt, canonOpExt, runOps]
                  cases hPop : s.pop? with
                  | none => exact okEqOrBothErr_refl _
                  | some p =>
                      rcases p with ⟨v, s'⟩
                      dsimp only
                      cases hB : asBool? v with
                      | none => exact okEqOrBothErr_refl _
                      | some b =>
                          cases b with
                          | false =>
                              dsimp only
                              have hE := ihEls s'
                              simp only [canonOpsExt] at hE
                              cases h1 : runOps (canonOpExt e :: canonOpsExt es) s' <;>
                              cases h2 : runOps (e :: es) s' <;>
                                simp only [h1, h2, OkEqOrBothErr] at hE ⊢
                              · subst hE; exact ihRest _
                          | true =>
                              dsimp only
                              have hT := ihThn s'
                              cases h1 : runOps (canonOpsExt thn) s' <;> cases h2 : runOps thn s' <;>
                                simp only [h1, h2, OkEqOrBothErr] at hT ⊢
                              · subst hT; exact ihRest _
      | push pv =>
          have hNoOrig : ∀ t e, StackOp.push pv ≠ .ifOp t e := fun _ _ hE => StackOp.noConfusion hE
          have hNoCan := canonOpExt_ne_ifOp (.push pv) hNoOrig
          simp only [canonOpsExt]
          rw [runOps_cons_nonIf_eq (canonOpExt (.push pv)) (canonOpsExt rest) s hNoCan,
              runOps_cons_nonIf_eq (.push pv) rest s hNoOrig]
          have hStep := stepNonIf_canonOpExt_rel_of_runEq (.push pv) s h.1 hNoOrig
          cases h1 : stepNonIf (canonOpExt (.push pv)) s <;> cases h2 : stepNonIf (.push pv) s <;>
            simp only [h1, h2, OkEqOrBothErr] at hStep ⊢
          · subst hStep; exact ihRest _
      | opcode code =>
          have hNoOrig : ∀ t e, StackOp.opcode code ≠ .ifOp t e := fun _ _ hE => StackOp.noConfusion hE
          have hNoCan := canonOpExt_ne_ifOp (.opcode code) hNoOrig
          simp only [canonOpsExt]
          rw [runOps_cons_nonIf_eq (canonOpExt (.opcode code)) (canonOpsExt rest) s hNoCan,
              runOps_cons_nonIf_eq (.opcode code) rest s hNoOrig]
          have hStep := stepNonIf_canonOpExt_rel_of_runEq (.opcode code) s h.1 hNoOrig
          cases h1 : stepNonIf (canonOpExt (.opcode code)) s <;> cases h2 : stepNonIf (.opcode code) s <;>
            simp only [h1, h2, OkEqOrBothErr] at hStep ⊢
          · subst hStep; exact ihRest _
      | pickStruct d =>
          have hNoOrig : ∀ t e, StackOp.pickStruct d ≠ .ifOp t e := fun _ _ hE => StackOp.noConfusion hE
          have hNoCan := canonOpExt_ne_ifOp (.pickStruct d) hNoOrig
          simp only [canonOpsExt]
          rw [runOps_cons_nonIf_eq (canonOpExt (.pickStruct d)) (canonOpsExt rest) s hNoCan,
              runOps_cons_nonIf_eq (.pickStruct d) rest s hNoOrig]
          have hStep := stepNonIf_canonOpExt_rel_of_runEq (.pickStruct d) s h.1 hNoOrig
          cases h1 : stepNonIf (canonOpExt (.pickStruct d)) s <;> cases h2 : stepNonIf (.pickStruct d) s <;>
            simp only [h1, h2, OkEqOrBothErr] at hStep ⊢
          · subst hStep; exact ihRest _
      | placeholder _ _ | pushCodesepIndex =>
          all_goals (simp [canonOpExtRunEq] at h)
      | dup | swap | roll _ | pick _ | drop | nip | over | rot | tuck | rawBytes _ =>
          all_goals
            (simp only [canonOpsExt, canonOpExt]
             rw [runOps_cons_nonIf_eq _ (canonOpsExt rest) s (fun _ _ hE => StackOp.noConfusion hE),
                 runOps_cons_nonIf_eq _ rest s (fun _ _ hE => StackOp.noConfusion hE)]
             cases stepNonIf _ s with
             | error _ => exact okEqOrBothErr_refl _
             | ok s' => exact ihRest s')
termination_by ops => sizeOf ops
decreasing_by all_goals (simp_wf; subst_vars; simp_wf; omega)

private theorem topTruthy_eq_of_canonStateRel_se {tags altTags : List CanonTag} {sP sO : StackState}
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

/-- Decidable check that `ops` preserves exact `.ok` states and error-ness under
`canonOpsExt`: either every op is individually run-equal (`canonOpsExtRunEq ops`)
or abstract canonicalization typing (`checkCanonOps`) finishes with empty altstack
and every remaining main-stack slot tagged `.exact`. -/
def checkCanonPre (ops : List StackOp) (dPre : Nat) : Bool :=
  canonOpsExtRunEq ops ||
  match checkCanonOps ops (List.replicate dPre .exact) [] with
  | some (outTags, []) => outTags.all (· == .exact)
  | _ => false

private theorem canonListRel_exact_eq :
    ∀ (tags : List CanonTag) (xs ys : List Value),
      tags.all (· == .exact) = true →
      CanonListRel tags xs ys →
      xs = ys
  | [], [], [], _, _ => rfl
  | [], [], _ :: _, _, h => h.elim
  | [], _ :: _, _, _, h => h.elim
  | _ :: _, [], _, _, h => h.elim
  | _ :: _, _ :: _, [], _, h => h.elim
  | t :: ts, x :: xs, y :: ys, hAll, hRel => by
      simp only [List.all_cons, Bool.and_eq_true, beq_iff_eq] at hAll
      rcases hAll with ⟨rfl, hAllRest⟩
      simp only [CanonListRel, CanonValRel] at hRel
      rw [hRel.1, canonListRel_exact_eq ts xs ys hAllRest hRel.2]

theorem runOps_canonOpsExt_rel_of_checkCanonPre
    (ops : List StackOp) (dPre : Nat)
    (hPre : checkCanonPre ops dPre = true)
    (s : StackState) (hLen : s.stack.length = dPre) (hAlt : s.altstack = []) :
    OkEqOrBothErr (runOps (canonOpsExt ops) s) (runOps ops s) := by
  unfold checkCanonPre at hPre
  rw [Bool.or_eq_true] at hPre
  rcases hPre with hRun | hChkAll
  · exact runOps_canonOpsExt_rel_of_runEq ops hRun s
  · cases hChk : checkCanonOps ops (List.replicate dPre .exact) [] with
    | none => rw [hChk] at hChkAll; cases hChkAll
    | some p =>
        rcases p with ⟨outTags, outAlt⟩
        cases outAlt with
        | cons _ _ => rw [hChk] at hChkAll; cases hChkAll
        | nil =>
            rw [hChk] at hChkAll
            have hRel0 : CanonStateRel (List.replicate dPre .exact) [] s s := by
              refine ⟨?_, ?_, rfl, rfl, rfl⟩
              · have hRep : ∀ (xs : List Value), CanonListRel (List.replicate xs.length .exact) xs xs := by
                  intro xs; induction xs with | nil => trivial | cons x xr ih => exact ⟨rfl, ih⟩
                rw [← hLen]; exact hRep s.stack
              · simp [hAlt, CanonListRel]
            have hRes := runOps_canonOpsExt_of_checkCanonOps ops (List.replicate dPre .exact) []
              outTags [] s s hChk hRel0
            cases h1 : runOps (canonOpsExt ops) s <;> cases h2 : runOps ops s <;>
              simp only [h1, h2, CanonResultRel, OkEqOrBothErr] at hRes ⊢
            rename_i sP sO
            obtain ⟨hStk, hAltR, hOut, hPrp, hPreImg⟩ := hRes
            have hStkEq : sP.stack = sO.stack := canonListRel_exact_eq outTags sP.stack sO.stack hChkAll hStk
            have hAltEq : sP.altstack = sO.altstack := by
              cases hA1 : sP.altstack <;> cases hA2 : sO.altstack <;>
                simp [CanonListRel, hA1, hA2] at hAltR ⊢
            cases sP; cases sO; simp_all

/-- End-to-end byte-emission, parsing, and execution agreement for a stateful
method split around a single top-level `.rawBytes blob` OP_PUSH_TX marker.
Requires `preFold` to satisfy `checkCanonPre` at entry depth `dPre`,
`PushTxBindingSound blob decoded`, and standard `checkCanonMethod` on `postFold`
at depth `dPost`. -/
theorem scriptAccepts_parseScript_emitOpsFast_splitRawPushTx
    {txCtx : ByteArray}
    (finalOps preFin postFin preS postS decoded : List StackOp)
    (blob : ByteArray) (dPre dPost : Nat)
    (hSplit : splitAtRawBytes finalOps = some (preFin, blob, postFin))
    (hStructPre : structureFlatIfs preFin = some preS)
    (hStructPost : structureFlatIfs postFin = some postS)
    (hPushTx : PushTxBindingSoundFor txCtx blob decoded)
    (hEmitPre : compEmittableOpsExt (foldPushRollPick preS) = true)
    (hEmitPost : compEmittableOpsExt (foldPushRollPick postS) = true)
    (hFixPre : checkCanonPre (foldPushRollPick preS) dPre = true)
    (hCanonPost : checkCanonMethod (foldPushRollPick postS) dPost = true)
    (s : StackState) (hLen0 : s.stack.length = dPre) (hAlt0 : s.altstack = [])
    (hAfterDec : ∀ s1 s2, runOps preS s = .ok s1 → runOps decoded s1 = .ok s2 →
      s2.stack.length = dPost ∧ s2.altstack = []) :
    scriptAccepts
      (match parseScript (Emit.emitOpsFast finalOps) with
       | .ok parsed => runOps parsed s
       | .error e => .error (.unsupported s!"parseScript failed: {repr e}")) =
    scriptAccepts (runOps (preS ++ decoded ++ postS) s) := by
  let preFold := foldPushRollPick preS
  let postFold := foldPushRollPick postS
  have hSplitEq := splitAtRawBytes_eq hSplit
  have hEmitEq : Emit.emitOpsFast finalOps = Emit.emitOpsFast (preFold ++ decoded ++ postFold) := by
    rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast, hSplitEq]
    rw [emitOps_append_se, emitOps_append_se, emitOps_append_se, emitOps_append_se]
    have hRaw : Emit.emitOps [.rawBytes blob] = blob := by
      simp [Emit.emitOps, Emit.emitStackOp, ByteArray.append_empty]
    rw [hRaw, ← emitOps_structureFlatIfs hStructPre, ← emitOps_structureFlatIfs hStructPost,
      ← emitOps_foldPushRollPick preS, ← emitOps_foldPushRollPick postS, hPushTx.emitEq]
  have hAllEmit : compEmittableOpsExt (preFold ++ decoded ++ postFold) = true := by
    rw [compEmittableOpsExt_append_se, compEmittableOpsExt_append_se,
      hEmitPre, hPushTx.emittable, hEmitPost]; rfl
  rw [hEmitEq, parseScript_emitOpsFast_of_compEmittableExt _ hAllEmit]
  rw [canonOpsExt_append_se, canonOpsExt_append_se, hPushTx.canonFix]
  dsimp only
  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append,
    Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  have hPreRel := runOps_canonOpsExt_rel_of_checkCanonPre preFold dPre hFixPre s hLen0 hAlt0
  rw [runOps_foldPushRollPick preS s] at hPreRel
  cases hPreC : runOps (canonOpsExt preFold) s with
  | error eC =>
      cases hPre : runOps preS s with
      | error e => simp [scriptAccepts]
      | ok s1 => simp [hPreC, hPre, OkEqOrBothErr] at hPreRel
  | ok s1C =>
      cases hPre : runOps preS s with
      | error e => simp [hPreC, hPre, OkEqOrBothErr] at hPreRel
      | ok s1 =>
          simp only [hPreC, hPre, OkEqOrBothErr] at hPreRel
          subst hPreRel
          dsimp only
          cases hDec : runOps decoded s1C with
          | error e => rfl
          | ok s2 =>
              dsimp only
              obtain ⟨hLen2, hAlt2⟩ := hAfterDec s1C s2 hPre hDec
              rw [← runOps_foldPushRollPick postS s2]
              unfold checkCanonMethod at hCanonPost
              rw [Bool.or_eq_true] at hCanonPost
              rcases hCanonPost with hCanonSome | hFixedPost
              · rw [Option.isSome_iff_exists] at hCanonSome
                obtain ⟨⟨tags', altTags'⟩, hCanon⟩ := hCanonSome
                have hCanonRel :=
                  runParsedBytes_emitOpsFast_canonResultRel_of_compEmittableExt
                    postFold dPost tags' altTags' hEmitPost hCanon s2 hLen2 hAlt2
                rw [parseScript_emitOpsFast_of_compEmittableExt postFold hEmitPost] at hCanonRel
                cases hP : runOps (canonOpsExt postFold) s2 <;>
                cases hO : runOps postFold s2 <;>
                simp only [hP, hO, CanonResultRel, scriptAccepts] at hCanonRel ⊢
                exact topTruthy_eq_of_canonStateRel_se hCanonRel
              · rw [canonOpsExt_eq_self_of_fixed postFold hFixedPost]

end CompSim
end RunarVerification.Stack
