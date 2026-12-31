import RunarVerification.Stack.CompSim.Core
import RunarVerification.Stack.CompSim.Step

/-!
# Stack-Frame Preservation (`opsDepthSafe` / `runOps_frame_of_opsDepthSafe`)

Wave 1b utility shard for `.methodCall` inlining: certifies that a `List StackOp`
(including nested `.ifOp` branches) accesses at most the top `h` stack entries
and preserves any caller stack frame `bot : List Value` lying beneath them.

Zero `sorry`, zero `native_decide`, zero new axioms.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps stepNonIf runOpcode)

/-! ## Opcode Arity Classes (Grouped to Avoid String-Splitter Explosion) -/

private def isArity00 (code : String) : Bool :=
  code == "OP_NOP" || code == "OP_CODESEPARATOR"

private def isArity01 (code : String) : Bool :=
  code == "OP_0" || code == "OP_1NEGATE" ||
  code == "OP_1" || code == "OP_2" || code == "OP_3" ||
  code == "OP_4" || code == "OP_5" || code == "OP_6" || code == "OP_7" ||
  code == "OP_8" || code == "OP_9" || code == "OP_10" || code == "OP_11" ||
  code == "OP_12" || code == "OP_13" || code == "OP_14" || code == "OP_15" ||
  code == "OP_16"

private def isArity11 (code : String) : Bool :=
  code == "OP_NOT" || code == "OP_0NOTEQUAL" || code == "OP_NEGATE" ||
  code == "OP_ABS" || code == "OP_1ADD" || code == "OP_1SUB" ||
  code == "OP_2MUL" || code == "OP_2DIV" || code == "OP_INVERT" ||
  code == "OP_SHA256" || code == "OP_RIPEMD160" || code == "OP_HASH160" ||
  code == "OP_HASH256" || code == "OP_BIN2NUM"

private def isArity21 (code : String) : Bool :=
  code == "OP_ADD" || code == "OP_SUB" || code == "OP_MUL" || code == "OP_DIV" ||
  code == "OP_MOD" || code == "OP_LSHIFT" || code == "OP_RSHIFT" ||
  code == "OP_LSHIFTNUM" || code == "OP_RSHIFTNUM" ||
  code == "OP_LESSTHAN" || code == "OP_GREATERTHAN" ||
  code == "OP_LESSTHANOREQUAL" || code == "OP_GREATERTHANOREQUAL" ||
  code == "OP_MIN" || code == "OP_MAX" || code == "OP_BOOLAND" || code == "OP_BOOLOR" ||
  code == "OP_NUMEQUAL" || code == "OP_NUMNOTEQUAL" || code == "OP_EQUAL" ||
  code == "OP_CAT" || code == "OP_AND" || code == "OP_OR" || code == "OP_XOR" ||
  code == "OP_CHECKSIG" || code == "OP_NUM2BIN" || code == "OP_NIP"

private def isArity20 (code : String) : Bool :=
  code == "OP_2DROP" || code == "OP_EQUALVERIFY" ||
  code == "OP_NUMEQUALVERIFY" || code == "OP_CHECKSIGVERIFY"

/-- `(popCount, pushCount)` for standard main-stack-only opcodes (no altstack access). -/
def opcodeArity? (code : String) : Option (Nat × Nat) :=
  if isArity00 code then some (0, 0)
  else if isArity01 code then some (0, 1)
  else if isArity11 code then some (1, 1)
  else if isArity21 code then some (2, 1)
  else if isArity20 code then some (2, 0)
  else if code == "OP_DUP" || code == "OP_SIZE" then some (1, 2)
  else if code == "OP_DROP" || code == "OP_VERIFY" then some (1, 0)
  else if code == "OP_SWAP" || code == "OP_SPLIT" then some (2, 2)
  else if code == "OP_OVER" || code == "OP_TUCK" then some (2, 3)
  else if code == "OP_2DUP" then some (2, 4)
  else if code == "OP_ROT" then some (3, 3)
  else if code == "OP_WITHIN" then some (3, 1)
  else none

mutual
/-- Check whether a single `StackOp` accesses at most the top `h` stack items and
returns the resulting top-frame height. -/
def opDepthSafe (op : StackOp) (h : Nat) : Option Nat :=
  match op with
  | .push _ | .placeholder _ _ => some (h + 1)
  | .dup => some (h + 1)
  | .drop => if 1 ≤ h then some (h - 1) else none
  | .swap => if 2 ≤ h then some h else none
  | .nip => if 2 ≤ h then some (h - 1) else none
  | .over => some (h + 1)
  | .rot => if 3 ≤ h then some h else none
  | .tuck => if 2 ≤ h then some (h + 1) else none
  | .roll d => if d < h then some h else none
  | .pick _ | .pickStruct _ => some (h + 1)
  | .opcode code =>
      match opcodeArity? code with
      | some (kPop, kPush) => if kPop ≤ h then some (h - kPop + kPush) else none
      | none => none
  | .ifOp thn els =>
      if 1 ≤ h then
        match opsDepthSafe thn (h - 1) with
        | none => none
        | some hT =>
            match els with
            | none => if hT == h - 1 then some hT else none
            | some eOps =>
                match opsDepthSafe eOps (h - 1) with
                | none => none
                | some hE => if hT == hE then some hT else none
      else none
  | .pushCodesepIndex | .rawBytes _ => none
termination_by sizeOf op

/-- Check whether `ops` accesses at most the top `h` stack items throughout execution. -/
def opsDepthSafe (ops : List StackOp) (h : Nat) : Option Nat :=
  match ops with
  | [] => some h
  | op :: rest =>
      match opDepthSafe op h with
      | none => none
      | some h' => opsDepthSafe rest h'
termination_by sizeOf ops
end

/-! ## Frame Preservation Proofs -/

private theorem eraseIdx_append_of_lt {α : Type} {xs ys : List α} {d : Nat} (h : d < xs.length) :
    (xs ++ ys).eraseIdx d = xs.eraseIdx d ++ ys := by
  induction xs generalizing d with
  | nil => simp at h
  | cons x xs ih =>
      cases d with
      | zero => simp
      | succ d' =>
          simp only [List.cons_append, List.eraseIdx_cons_succ]
          rw [ih (by simp at h; omega)]

private theorem getElem!_append_of_lt {α : Type} [Inhabited α] {xs ys : List α} {d : Nat} (h : d < xs.length) :
    (xs ++ ys)[d]! = xs[d]! := by
  rw [List.getElem!_eq_getElem?_getD, List.getElem!_eq_getElem?_getD,
      List.getElem?_append_left h]

private theorem liftIntUnary_frame (f : Int → Value)
    (v : Value) (ts bot alt : List Value) (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray)
    (s' : StackState)
    (hRun : Stack.Eval.liftIntUnary { stack := v :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } f = .ok s') :
    ∃ top', top'.length = ts.length + 1 ∧ s'.stack = top' ++ bot := by
  unfold Stack.Eval.liftIntUnary StackState.pop? at hRun
  cases h : Stack.Eval.asNum? v with
  | none => simp [h] at hRun
  | some i =>
      simp only [h, Except.ok.injEq] at hRun
      subst hRun
      exact ⟨f i :: ts, by simp, rfl⟩

private theorem liftIntBin_frame (f : Int → Int → Value)
    (v1 v0 : Value) (ts bot alt : List Value) (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray)
    (s' : StackState)
    (hRun : Stack.Eval.liftIntBin { stack := v1 :: v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } f = .ok s') :
    ∃ top', top'.length = ts.length + 1 ∧ s'.stack = top' ++ bot := by
  unfold Stack.Eval.liftIntBin at hRun
  simp only [Stack.Eval.popN, StackState.pop?] at hRun
  cases h0 : Stack.Eval.asInt? v0 with
  | none => simp [h0] at hRun
  | some a =>
      cases h1 : Stack.Eval.asInt? v1 with
      | none => simp [h0, h1] at hRun
      | some b =>
          simp only [h0, h1, Except.ok.injEq] at hRun
          subst hRun
          exact ⟨f a b :: ts, by simp, rfl⟩

private theorem liftIntBinNum_frame (f : Int → Int → Value)
    (v1 v0 : Value) (ts bot alt : List Value) (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray)
    (s' : StackState)
    (hRun : Stack.Eval.liftIntBinNum { stack := v1 :: v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } f = .ok s') :
    ∃ top', top'.length = ts.length + 1 ∧ s'.stack = top' ++ bot := by
  unfold Stack.Eval.liftIntBinNum at hRun
  simp only [Stack.Eval.popN, StackState.pop?] at hRun
  cases h0 : Stack.Eval.asNum? v0 with
  | none => simp [h0] at hRun
  | some a =>
      cases h1 : Stack.Eval.asNum? v1 with
      | none => simp [h0, h1] at hRun
      | some b =>
          simp only [h0, h1, Except.ok.injEq] at hRun
          subst hRun
          exact ⟨f a b :: ts, by simp, rfl⟩

private theorem liftBytesUnary_frame (f : ByteArray → Value)
    (v : Value) (ts bot alt : List Value) (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray)
    (s' : StackState)
    (hRun : Stack.Eval.liftBytesUnary { stack := v :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } f = .ok s') :
    ∃ top', top'.length = ts.length + 1 ∧ s'.stack = top' ++ bot := by
  unfold Stack.Eval.liftBytesUnary StackState.pop? at hRun
  cases h : Stack.Eval.asBytes? v with
  | none => simp [h] at hRun
  | some b =>
      simp only [h, Except.ok.injEq] at hRun
      subst hRun
      exact ⟨f b :: ts, by simp, rfl⟩

private theorem liftBytesBin_frame (f : ByteArray → ByteArray → Value)
    (v1 v0 : Value) (ts bot alt : List Value) (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray)
    (s' : StackState)
    (hRun : Stack.Eval.liftBytesBin { stack := v1 :: v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } f = .ok s') :
    ∃ top', top'.length = ts.length + 1 ∧ s'.stack = top' ++ bot := by
  unfold Stack.Eval.liftBytesBin at hRun
  simp only [Stack.Eval.popN, StackState.pop?] at hRun
  cases h0 : Stack.Eval.asBytesNum? v0 with
  | none => simp [h0] at hRun
  | some a =>
      cases h1 : Stack.Eval.asBytesNum? v1 with
      | none => simp [h0, h1] at hRun
      | some b =>
          simp only [h0, h1, Except.ok.injEq] at hRun
          subst hRun
          exact ⟨f a b :: ts, by simp, rfl⟩

private theorem liftBytesBinChecked_frame (f : ByteArray → ByteArray → EvalResult Value)
    (v1 v0 : Value) (ts bot alt : List Value) (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray)
    (s' : StackState)
    (hRun : Stack.Eval.liftBytesBinChecked { stack := v1 :: v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } f = .ok s') :
    ∃ top', top'.length = ts.length + 1 ∧ s'.stack = top' ++ bot := by
  unfold Stack.Eval.liftBytesBinChecked at hRun
  simp only [Stack.Eval.popN, StackState.pop?] at hRun
  cases h0 : Stack.Eval.asBytes? v0 with
  | none => simp [h0] at hRun
  | some a =>
      cases h1 : Stack.Eval.asBytes? v1 with
      | none => simp [h0, h1] at hRun
      | some b =>
          simp only [h0, h1] at hRun
          cases hF : f a b with
          | error e => simp [hF] at hRun
          | ok res =>
              simp only [hF, Except.ok.injEq] at hRun
              subst hRun
              exact ⟨res :: ts, by simp, rfl⟩

private theorem liftBytesNumUnary_frame (f : ByteArray → Value)
    (v0 : Value) (ts bot alt : List Value) (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray)
    (s' : StackState)
    (hRun : Stack.Eval.liftBytesNumUnary { stack := v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } f = .ok s') :
    ∃ top', top'.length = ts.length + 1 ∧ s'.stack = top' ++ bot := by
  unfold Stack.Eval.liftBytesNumUnary at hRun
  simp only [StackState.pop?] at hRun
  cases h0 : Stack.Eval.asBytesNum? v0 with
  | none => simp [h0] at hRun
  | some a =>
      simp only [h0, Except.ok.injEq] at hRun
      subst hRun
      exact ⟨f a :: ts, by simp, rfl⟩

private theorem liftBytesNumBinChecked_frame (f : ByteArray → ByteArray → EvalResult Value)
    (v1 v0 : Value) (ts bot alt : List Value) (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray)
    (s' : StackState)
    (hRun : Stack.Eval.liftBytesNumBinChecked { stack := v1 :: v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } f = .ok s') :
    ∃ top', top'.length = ts.length + 1 ∧ s'.stack = top' ++ bot := by
  unfold Stack.Eval.liftBytesNumBinChecked at hRun
  simp only [Stack.Eval.popN, StackState.pop?] at hRun
  cases h0 : Stack.Eval.asBytesNum? v0 with
  | none => simp [h0] at hRun
  | some a =>
      cases h1 : Stack.Eval.asBytesNum? v1 with
      | none => simp [h0, h1] at hRun
      | some b =>
          simp only [h0, h1] at hRun
          cases hF : f a b with
          | error e => simp [hF] at hRun
          | ok res =>
              simp only [hF, Except.ok.injEq] at hRun
              subst hRun
              exact ⟨res :: ts, by simp, rfl⟩

private theorem runOpcode_frame_01 (code : String) (h01 : isArity01 code = true)
    (top bot alt : List Value) (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray)
    (s' : StackState)
    (hRun : runOpcode code { stack := top ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } = .ok s') :
    ∃ top', top'.length = top.length + 1 ∧ s'.stack = top' ++ bot := by
  unfold isArity01 at h01; simp only [Bool.or_eq_true, beq_iff_eq] at h01
  rcases h01 with (((((((((((((((((rfl | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl)
  all_goals
    change Except.ok (({ stack := top ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push _) = .ok s' at hRun
    simp only [Except.ok.injEq] at hRun
    subst hRun
    exact ⟨_ :: top, by simp, rfl⟩

private theorem runOpcode_frame_11 (code : String) (h11 : isArity11 code = true)
    (v0 : Value) (ts bot alt : List Value) (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray)
    (s' : StackState)
    (hRun : runOpcode code { stack := v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } = .ok s') :
    ∃ top', top'.length = ts.length + 1 ∧ s'.stack = top' ++ bot := by
  unfold isArity11 at h11; simp only [Bool.or_eq_true, beq_iff_eq] at h11
  rcases h11 with (((((((((((((rfl | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl)
  · change (match Stack.Eval.asBool? v0 with
      | some b => Except.ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBool (!b)))
      | none => Except.error _) = .ok s' at hRun
    cases hb : Stack.Eval.asBool? v0 with
    | none => simp [hb] at hRun
    | some b => simp only [hb, Except.ok.injEq] at hRun; subst hRun; exact ⟨.vBool (!b) :: ts, by simp, rfl⟩
  · change (match Stack.Eval.asNum? v0 with
      | some i => Except.ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBool (decide (i ≠ 0))))
      | none => Except.error _) = .ok s' at hRun
    cases hi : Stack.Eval.asNum? v0 with
    | none => simp [hi] at hRun
    | some i => simp only [hi, Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: ts, by simp, rfl⟩
  · exact liftIntUnary_frame _ v0 ts bot alt o p pre s' hRun
  · exact liftIntUnary_frame _ v0 ts bot alt o p pre s' hRun
  · exact liftIntUnary_frame _ v0 ts bot alt o p pre s' hRun
  · exact liftIntUnary_frame _ v0 ts bot alt o p pre s' hRun
  · exact liftIntUnary_frame _ v0 ts bot alt o p pre s' hRun
  · exact liftIntUnary_frame _ v0 ts bot alt o p pre s' hRun
  · exact liftBytesNumUnary_frame _ v0 ts bot alt o p pre s' hRun
  · exact liftBytesNumUnary_frame _ v0 ts bot alt o p pre s' hRun
  · exact liftBytesNumUnary_frame _ v0 ts bot alt o p pre s' hRun
  · exact liftBytesNumUnary_frame _ v0 ts bot alt o p pre s' hRun
  · exact liftBytesNumUnary_frame _ v0 ts bot alt o p pre s' hRun
  · cases v0 with
    | vBytes b =>
        have hEq : runOpcode "OP_BIN2NUM" { stack := Value.vBytes b :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } =
            .ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBigint (decodeMinimalLE b))) := rfl
        rw [hEq, Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: ts, by simp, rfl⟩
    | vOpaque b =>
        have hEq : runOpcode "OP_BIN2NUM" { stack := Value.vOpaque b :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } =
            .ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBigint (decodeMinimalLE b))) := rfl
        rw [hEq, Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: ts, by simp, rfl⟩
    | vBigint i =>
        cases i with
        | ofNat n =>
            cases n with
            | zero =>
                have hEq : runOpcode "OP_BIN2NUM" { stack := Value.vBigint (Int.ofNat 0) :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } =
                    .ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBigint (decodeMinimalLE ByteArray.empty))) := rfl
                rw [hEq, Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: ts, by simp, rfl⟩
            | succ k =>
                have hEq : runOpcode "OP_BIN2NUM" { stack := Value.vBigint (Int.ofNat (k + 1)) :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } =
                    .ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBigint (Int.ofNat (k + 1)))) := rfl
                rw [hEq, Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: ts, by simp, rfl⟩
        | negSucc k =>
            have hEq : runOpcode "OP_BIN2NUM" { stack := Value.vBigint (Int.negSucc k) :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } =
                .ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBigint (Int.negSucc k))) := rfl
            rw [hEq, Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: ts, by simp, rfl⟩
    | vBool b =>
        have hEq : runOpcode "OP_BIN2NUM" { stack := Value.vBool b :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } =
            .ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBigint (if b then 1 else 0))) := rfl
        rw [hEq, Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: ts, by simp, rfl⟩
    | vThis => cases hRun

private theorem runOpcode_frame_21 (code : String) (h21 : isArity21 code = true)
    (v1 v0 : Value) (ts bot alt : List Value) (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray)
    (s' : StackState)
    (hRun : runOpcode code { stack := v1 :: v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } = .ok s') :
    ∃ top', top'.length = ts.length + 1 ∧ s'.stack = top' ++ bot := by
  unfold isArity21 at h21; simp only [Bool.or_eq_true, beq_iff_eq] at h21
  rcases h21 with ((((((((((((((((((((((((((rfl | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl)
  · exact liftIntBinNum_frame _ v1 v0 ts bot alt o p pre s' hRun
  · exact liftIntBinNum_frame _ v1 v0 ts bot alt o p pre s' hRun
  · exact liftIntBinNum_frame _ v1 v0 ts bot alt o p pre s' hRun
  · change (match Stack.Eval.asNum? v0, Stack.Eval.asNum? v1 with
      | some ai, some bi =>
          if bi == 0 then Except.error EvalError.divByZero
          else Except.ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBigint (Int.tdiv ai bi)))
      | _, _ => Except.error _) = .ok s' at hRun
    cases ha : Stack.Eval.asNum? v0 with
    | none => simp [ha] at hRun
    | some ai => cases hb : Stack.Eval.asNum? v1 with
      | none => simp [ha, hb] at hRun
      | some bi =>
          simp only [ha, hb] at hRun
          by_cases h0 : (bi == 0) = true
          · simp [h0] at hRun
          · simp only [h0, Bool.false_eq_true, ↓reduceIte, Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: ts, by simp, rfl⟩
  · change (match Stack.Eval.asNum? v0, Stack.Eval.asNum? v1 with
      | some ai, some bi =>
          if bi == 0 then Except.error EvalError.divByZero
          else Except.ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBigint (Int.tmod ai bi)))
      | _, _ => Except.error _) = .ok s' at hRun
    cases ha : Stack.Eval.asNum? v0 with
    | none => simp [ha] at hRun
    | some ai => cases hb : Stack.Eval.asNum? v1 with
      | none => simp [ha, hb] at hRun
      | some bi =>
          simp only [ha, hb] at hRun
          by_cases h0 : (bi == 0) = true
          · simp [h0] at hRun
          · simp only [h0, Bool.false_eq_true, ↓reduceIte, Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: ts, by simp, rfl⟩
  · change (match Stack.Eval.asBytesNum? v0, Stack.Eval.asNum? v1 with
      | some ab, some bi =>
          if bi < 0 then Except.error _
          else Except.ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBytes (lshiftBytes ab bi.toNat)))
      | _, _ => Except.error _) = .ok s' at hRun
    cases ha : Stack.Eval.asBytesNum? v0 with
    | none => simp [ha] at hRun
    | some ab => cases hb : Stack.Eval.asNum? v1 with
      | none => simp [ha, hb] at hRun
      | some bi =>
          by_cases hNeg : bi < 0
          · simp [ha, hb, hNeg] at hRun
          · simp only [ha, hb, hNeg, ↓reduceIte, Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: ts, by simp, rfl⟩
  · change (match Stack.Eval.asBytesNum? v0, Stack.Eval.asNum? v1 with
      | some ab, some bi =>
          if bi < 0 then Except.error _
          else Except.ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBytes (rshiftBytes ab bi.toNat)))
      | _, _ => Except.error _) = .ok s' at hRun
    cases ha : Stack.Eval.asBytesNum? v0 with
    | none => simp [ha] at hRun
    | some ab => cases hb : Stack.Eval.asNum? v1 with
      | none => simp [ha, hb] at hRun
      | some bi =>
          by_cases hNeg : bi < 0
          · simp [ha, hb, hNeg] at hRun
          · simp only [ha, hb, hNeg, ↓reduceIte, Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: ts, by simp, rfl⟩
  · change (match Stack.Eval.asNum? v0, Stack.Eval.asNum? v1 with
      | some ai, some bi =>
          if bi < 0 then Except.error _
          else Except.ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBigint (ai * (2 ^ bi.toNat))))
      | _, _ => Except.error _) = .ok s' at hRun
    cases ha : Stack.Eval.asNum? v0 with
    | none => simp [ha] at hRun
    | some ai => cases hb : Stack.Eval.asNum? v1 with
      | none => simp [ha, hb] at hRun
      | some bi =>
          by_cases hNeg : bi < 0
          · simp [ha, hb, hNeg] at hRun
          · simp only [ha, hb, hNeg, ↓reduceIte, Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: ts, by simp, rfl⟩
  · change (match Stack.Eval.asNum? v0, Stack.Eval.asNum? v1 with
      | some ai, some bi =>
          if bi < 0 then Except.error _
          else Except.ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBigint (Int.tdiv ai (2 ^ bi.toNat))))
      | _, _ => Except.error _) = .ok s' at hRun
    cases ha : Stack.Eval.asNum? v0 with
    | none => simp [ha] at hRun
    | some ai => cases hb : Stack.Eval.asNum? v1 with
      | none => simp [ha, hb] at hRun
      | some bi =>
          by_cases hNeg : bi < 0
          · simp [ha, hb, hNeg] at hRun
          · simp only [ha, hb, hNeg, ↓reduceIte, Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: ts, by simp, rfl⟩
  · exact liftIntBinNum_frame _ v1 v0 ts bot alt o p pre s' hRun
  · exact liftIntBinNum_frame _ v1 v0 ts bot alt o p pre s' hRun
  · exact liftIntBinNum_frame _ v1 v0 ts bot alt o p pre s' hRun
  · exact liftIntBinNum_frame _ v1 v0 ts bot alt o p pre s' hRun
  · exact liftIntBinNum_frame _ v1 v0 ts bot alt o p pre s' hRun
  · exact liftIntBinNum_frame _ v1 v0 ts bot alt o p pre s' hRun
  · exact liftIntBinNum_frame _ v1 v0 ts bot alt o p pre s' hRun
  · exact liftIntBinNum_frame _ v1 v0 ts bot alt o p pre s' hRun
  · exact liftIntBinNum_frame _ v1 v0 ts bot alt o p pre s' hRun
  · exact liftIntBinNum_frame _ v1 v0 ts bot alt o p pre s' hRun
  · change Except.ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push _) = .ok s' at hRun
    simp only [Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: ts, by simp, rfl⟩
  · exact liftBytesBin_frame _ v1 v0 ts bot alt o p pre s' hRun
  · exact liftBytesNumBinChecked_frame _ v1 v0 ts bot alt o p pre s' hRun
  · exact liftBytesNumBinChecked_frame _ v1 v0 ts bot alt o p pre s' hRun
  · exact liftBytesNumBinChecked_frame _ v1 v0 ts bot alt o p pre s' hRun
  · change (match Stack.Eval.asBytes? v0, Stack.Eval.asBytes? v1 with
      | some sb, some pb =>
          Except.ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBool (ANF.Eval.Crypto.checkSigTx pre sb pb)))
      | _, _ => Except.error _) = .ok s' at hRun
    cases ha : Stack.Eval.asBytes? v0 with
    | none => simp [ha] at hRun
    | some sb => cases hb : Stack.Eval.asBytes? v1 with
      | none => simp [ha, hb] at hRun
      | some pb => simp only [ha, hb, Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: ts, by simp, rfl⟩
  · change (match Stack.Eval.asNum? v0, Stack.Eval.asNum? v1 with
      | some ai, some bi =>
          if bi < 0 then Except.error _
          else match num2binEncode? ai bi.toNat with
            | some out => Except.ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBytes out))
            | none => Except.error _
      | _, _ => Except.error _) = .ok s' at hRun
    cases ha : Stack.Eval.asNum? v0 with
    | none => simp [ha] at hRun
    | some ai => cases hb : Stack.Eval.asNum? v1 with
      | none => simp [ha, hb] at hRun
      | some bi =>
          simp only [ha, hb] at hRun
          by_cases hNeg : bi < 0
          · simp [hNeg] at hRun
          · simp only [hNeg, ↓reduceIte] at hRun
            cases hEnc : num2binEncode? ai bi.toNat with
            | none => simp [hEnc] at hRun
            | some out => simp only [hEnc, Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: ts, by simp, rfl⟩
  · have hNip : runOpcode "OP_NIP" { stack := v1 :: v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } =
        .ok { stack := v1 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } := rfl
    rw [hNip, Except.ok.injEq] at hRun; subst hRun; exact ⟨v1 :: ts, by simp, rfl⟩

private theorem runOpcode_frame_20 (code : String) (h20 : isArity20 code = true)
    (v1 v0 : Value) (ts bot alt : List Value) (o : List ANF.Eval.Output) (p : List (String × Value)) (pre : ByteArray)
    (s' : StackState)
    (hRun : runOpcode code { stack := v1 :: v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } = .ok s') :
    ∃ top', top'.length = ts.length ∧ s'.stack = top' ++ bot := by
  unfold isArity20 at h20; simp only [Bool.or_eq_true, beq_iff_eq] at h20
  rcases h20 with ((rfl | rfl) | rfl) | rfl
  · have hEq : runOpcode "OP_2DROP" { stack := v1 :: v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } =
        .ok { stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } := rfl
    rw [hEq, Except.ok.injEq] at hRun; subst hRun; exact ⟨ts, rfl, rfl⟩
  · have hEq : ∀ (b : Bool),
        (if b = true then Except.ok ({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState)
         else Except.error EvalError.assertFailed) = .ok s' →
        ∃ top', top'.length = ts.length ∧ s'.stack = top' ++ bot := by
      intro b hb; cases b with
      | false => cases hb
      | true => simp only [↓reduceIte, Except.ok.injEq] at hb; subst hb; exact ⟨ts, rfl, rfl⟩
    exact hEq _ hRun
  · change (match Stack.Eval.asNum? v0, Stack.Eval.asNum? v1 with
      | some ai, some bi =>
          if decide (ai = bi) = true then Except.ok ({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState) else Except.error EvalError.assertFailed
      | _, _ => Except.error _) = .ok s' at hRun
    cases ha : Stack.Eval.asNum? v0 with
    | none => simp [ha] at hRun
    | some ai => cases hb : Stack.Eval.asNum? v1 with
      | none => simp [ha, hb] at hRun
      | some bi =>
          simp only [ha, hb] at hRun
          split at hRun
          · simp only [Except.ok.injEq] at hRun; subst hRun; exact ⟨ts, rfl, rfl⟩
          · cases hRun
  · change (match Stack.Eval.asBytes? v0, Stack.Eval.asBytes? v1 with
      | some sb, some pb =>
          if ANF.Eval.Crypto.checkSigTx pre sb pb = true then Except.ok ({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState) else Except.error EvalError.assertFailed
      | _, _ => Except.error _) = .ok s' at hRun
    cases ha : Stack.Eval.asBytes? v0 with
    | none => simp [ha] at hRun
    | some sb => cases hb : Stack.Eval.asBytes? v1 with
      | none => simp [ha, hb] at hRun
      | some pb =>
          simp only [ha, hb] at hRun
          split at hRun
          · simp only [Except.ok.injEq] at hRun; subst hRun; exact ⟨ts, rfl, rfl⟩
          · cases hRun

private theorem runOpcode_frame (code : String) (kPop kPush : Nat)
    (hAr : opcodeArity? code = some (kPop, kPush))
    (top bot : List Value) (s s' : StackState)
    (hStk : s.stack = top ++ bot)
    (hLe : kPop ≤ top.length)
    (hRun : runOpcode code s = .ok s') :
    ∃ top', top'.length = top.length - kPop + kPush ∧ s'.stack = top' ++ bot := by
  cases s with | mk st alt o p pre =>
  simp only at hStk; subst hStk
  unfold opcodeArity? at hAr
  cases h00 : isArity00 code with
  | true =>
      simp only [h00, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hAr
      obtain ⟨rfl, rfl⟩ := hAr
      unfold isArity00 at h00; simp only [Bool.or_eq_true, beq_iff_eq] at h00
      rcases h00 with rfl | rfl
      · have hEq : runOpcode "OP_NOP" { stack := top ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } = .ok _ := rfl
        rw [hEq, Except.ok.injEq] at hRun; subst hRun; exact ⟨top, by omega, rfl⟩
      · have hEq : runOpcode "OP_CODESEPARATOR" { stack := top ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } = .ok _ := rfl
        rw [hEq, Except.ok.injEq] at hRun; subst hRun; exact ⟨top, by omega, rfl⟩
  | false =>
      simp only [h00, Bool.false_eq_true, ↓reduceIte] at hAr
      cases h01 : isArity01 code with
      | true =>
          simp only [h01, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hAr
          obtain ⟨rfl, rfl⟩ := hAr
          exact runOpcode_frame_01 code h01 top bot alt o p pre s' hRun
      | false =>
          simp only [h01, Bool.false_eq_true, ↓reduceIte] at hAr
          cases h11 : isArity11 code with
          | true =>
              simp only [h11, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hAr
              obtain ⟨rfl, rfl⟩ := hAr
              cases top with
              | nil => simp at hLe
              | cons v0 ts =>
                  simp only [List.cons_append, List.length_cons, Nat.add_sub_cancel] at hRun ⊢
                  exact runOpcode_frame_11 code h11 v0 ts bot alt o p pre s' hRun
          | false =>
              simp only [h11, Bool.false_eq_true, ↓reduceIte] at hAr
              cases h21 : isArity21 code with
              | true =>
                  simp only [h21, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hAr
                  obtain ⟨rfl, rfl⟩ := hAr
                  cases top with
                  | nil => simp at hLe
                  | cons v1 r1 => cases r1 with
                    | nil => simp at hLe
                    | cons v0 ts =>
                        simp only [List.cons_append, List.length_cons] at hRun ⊢
                        have hLen : ts.length + 1 + 1 - 2 + 1 = ts.length + 1 := by omega
                        rw [hLen]
                        exact runOpcode_frame_21 code h21 v1 v0 ts bot alt o p pre s' hRun
              | false =>
                  simp only [h21, Bool.false_eq_true, ↓reduceIte] at hAr
                  cases h20 : isArity20 code with
                  | true =>
                      simp only [h20, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hAr
                      obtain ⟨rfl, rfl⟩ := hAr
                      cases top with
                      | nil => simp at hLe
                      | cons v1 r1 => cases r1 with
                        | nil => simp at hLe
                        | cons v0 ts =>
                            simp only [List.cons_append, List.length_cons] at hRun ⊢
                            have hLen : ts.length + 1 + 1 - 2 + 0 = ts.length := by omega
                            rw [hLen]
                            exact runOpcode_frame_20 code h20 v1 v0 ts bot alt o p pre s' hRun
                  | false =>
                      simp only [h20, Bool.false_eq_true, ↓reduceIte] at hAr
                      cases hA : (code == "OP_DUP" || code == "OP_SIZE") with
                      | true =>
                          simp only [hA, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hAr; obtain ⟨rfl, rfl⟩ := hAr
                          cases top with
                          | nil => simp at hLe
                          | cons v0 ts =>
                              simp only [List.cons_append, List.length_cons] at hRun ⊢
                              have hLen : ts.length + 1 - 1 + 2 = ts.length + 2 := by omega
                              rw [hLen]
                              simp only [Bool.or_eq_true, beq_iff_eq] at hA
                              rcases hA with rfl | rfl
                              · have hEq : runOpcode "OP_DUP" { stack := v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } = .ok _ := rfl
                                rw [hEq, Except.ok.injEq] at hRun; subst hRun; exact ⟨v0 :: v0 :: ts, by simp, rfl⟩
                              · change (match Stack.Eval.asBytesNum? v0 with
                                  | some b => Except.ok (({ stack := v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBigint b.size))
                                  | none => Except.error _) = .ok s' at hRun
                                cases hb : Stack.Eval.asBytesNum? v0 with
                                | none => simp [hb] at hRun
                                | some b => simp only [hb, Except.ok.injEq] at hRun; subst hRun; exact ⟨.vBigint b.size :: v0 :: ts, by simp, rfl⟩
                      | false =>
                          simp only [hA, Bool.false_eq_true, ↓reduceIte] at hAr
                          cases hB : (code == "OP_DROP" || code == "OP_VERIFY") with
                          | true =>
                              simp only [hB, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hAr; obtain ⟨rfl, rfl⟩ := hAr
                              cases top with
                              | nil => simp at hLe
                              | cons v0 ts =>
                                  simp only [List.cons_append, List.length_cons] at hRun ⊢
                                  have hLen : ts.length + 1 - 1 + 0 = ts.length := by omega
                                  rw [hLen]
                                  simp only [Bool.or_eq_true, beq_iff_eq] at hB
                                  rcases hB with rfl | rfl
                                  · have hEq : runOpcode "OP_DROP" { stack := v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } = .ok _ := rfl
                                    rw [hEq, Except.ok.injEq] at hRun; subst hRun; exact ⟨ts, rfl, rfl⟩
                                  · change (match Stack.Eval.asBool? v0 with
                                      | some true => Except.ok ({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState)
                                      | some false => Except.error EvalError.assertFailed
                                      | none => Except.error _) = .ok s' at hRun
                                    cases hb : Stack.Eval.asBool? v0 with
                                    | none => simp [hb] at hRun
                                    | some b => cases b with
                                      | false => simp [hb] at hRun
                                      | true => simp only [hb, Except.ok.injEq] at hRun; subst hRun; exact ⟨ts, rfl, rfl⟩
                          | false =>
                              simp only [hB, Bool.false_eq_true, ↓reduceIte] at hAr
                              cases hC : (code == "OP_SWAP" || code == "OP_SPLIT") with
                              | true =>
                                  simp only [hC, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hAr; obtain ⟨rfl, rfl⟩ := hAr
                                  cases top with
                                  | nil => simp at hLe
                                  | cons v1 r1 => cases r1 with
                                    | nil => simp at hLe
                                    | cons v0 ts =>
                                        simp only [List.cons_append, List.length_cons] at hRun ⊢
                                        have hLen : ts.length + 1 + 1 - 2 + 2 = ts.length + 2 := by omega
                                        rw [hLen]
                                        simp only [Bool.or_eq_true, beq_iff_eq] at hC
                                        rcases hC with rfl | rfl
                                        · have hEq : runOpcode "OP_SWAP" { stack := v1 :: v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } = .ok _ := rfl
                                          rw [hEq, Except.ok.injEq] at hRun; subst hRun; exact ⟨v0 :: v1 :: ts, by simp, rfl⟩
                                        · change (match Stack.Eval.asBytesNum? v0, Stack.Eval.asNonNegativeNatNum? v1 with
                                            | some bs, some idx =>
                                                if idx > bs.size then Except.error _
                                                else Except.ok ((({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBytes (bs.extract 0 idx))).push (.vBytes (bs.extract idx bs.size)))
                                            | _, _ => Except.error _) = .ok s' at hRun
                                          cases ha : Stack.Eval.asBytesNum? v0 with
                                          | none => simp [ha] at hRun
                                          | some bs => cases hb : Stack.Eval.asNonNegativeNatNum? v1 with
                                            | none => simp [ha, hb] at hRun
                                            | some idx =>
                                                simp only [ha, hb] at hRun
                                                split at hRun
                                                · cases hRun
                                                · simp only [Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: _ :: ts, by simp, rfl⟩
                              | false =>
                                  simp only [hC, Bool.false_eq_true, ↓reduceIte] at hAr
                                  cases hD : (code == "OP_OVER" || code == "OP_TUCK") with
                                  | true =>
                                      simp only [hD, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hAr; obtain ⟨rfl, rfl⟩ := hAr
                                      cases top with
                                      | nil => simp at hLe
                                      | cons v1 r1 => cases r1 with
                                        | nil => simp at hLe
                                        | cons v0 ts =>
                                            simp only [List.cons_append, List.length_cons] at hRun ⊢
                                            have hLen : ts.length + 1 + 1 - 2 + 3 = ts.length + 3 := by omega
                                            rw [hLen]
                                            simp only [Bool.or_eq_true, beq_iff_eq] at hD
                                            rcases hD with rfl | rfl
                                            · have hEq : runOpcode "OP_OVER" { stack := v1 :: v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } = .ok _ := rfl
                                              rw [hEq, Except.ok.injEq] at hRun; subst hRun; exact ⟨v0 :: v1 :: v0 :: ts, by simp, rfl⟩
                                            · have hEq : runOpcode "OP_TUCK" { stack := v1 :: v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } = .ok _ := rfl
                                              rw [hEq, Except.ok.injEq] at hRun; subst hRun; exact ⟨v1 :: v0 :: v1 :: ts, by simp, rfl⟩
                                  | false =>
                                      simp only [hD, Bool.false_eq_true, ↓reduceIte] at hAr
                                      cases hE : (code == "OP_2DUP") with
                                      | true =>
                                          simp only [hE, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hAr; obtain ⟨rfl, rfl⟩ := hAr
                                          have hCode := beq_iff_eq.mp hE; subst hCode
                                          cases top with
                                          | nil => simp at hLe
                                          | cons v1 r1 => cases r1 with
                                            | nil => simp at hLe
                                            | cons v0 ts =>
                                                simp only [List.cons_append, List.length_cons] at hRun ⊢
                                                have hLen : ts.length + 1 + 1 - 2 + 4 = ts.length + 4 := by omega
                                                rw [hLen]
                                                have hEq : runOpcode "OP_2DUP" { stack := v1 :: v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } = .ok _ := rfl
                                                rw [hEq, Except.ok.injEq] at hRun; subst hRun; exact ⟨v1 :: v0 :: v1 :: v0 :: ts, by simp, rfl⟩
                                      | false =>
                                          simp only [hE, Bool.false_eq_true, ↓reduceIte] at hAr
                                          cases hF : (code == "OP_ROT") with
                                          | true =>
                                              simp only [hF, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hAr; obtain ⟨rfl, rfl⟩ := hAr
                                              have hCode := beq_iff_eq.mp hF; subst hCode
                                              cases top with
                                              | nil => simp at hLe
                                              | cons v2 r1 => cases r1 with
                                                | nil => simp at hLe
                                                | cons v1 r2 => cases r2 with
                                                  | nil => simp at hLe
                                                  | cons v0 ts =>
                                                      simp only [List.cons_append, List.length_cons] at hRun ⊢
                                                      have hLen : ts.length + 1 + 1 + 1 - 3 + 3 = ts.length + 3 := by omega
                                                      rw [hLen]
                                                      have hEq : runOpcode "OP_ROT" { stack := v2 :: v1 :: v0 :: (ts ++ bot), altstack := alt, outputs := o, props := p, preimage := pre } = .ok _ := rfl
                                                      rw [hEq, Except.ok.injEq] at hRun; subst hRun; exact ⟨v0 :: v2 :: v1 :: ts, by simp, rfl⟩
                                          | false =>
                                              simp only [hF, Bool.false_eq_true, ↓reduceIte] at hAr
                                              cases hG : (code == "OP_WITHIN") with
                                              | false => simp [hG] at hAr
                                              | true =>
                                                  simp only [hG, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hAr; obtain ⟨rfl, rfl⟩ := hAr
                                                  have hCode := beq_iff_eq.mp hG; subst hCode
                                                  cases top with
                                                  | nil => simp at hLe
                                                  | cons v2 r1 => cases r1 with
                                                    | nil => simp at hLe
                                                    | cons v1 r2 => cases r2 with
                                                      | nil => simp at hLe
                                                      | cons v0 ts =>
                                                          simp only [List.cons_append, List.length_cons] at hRun ⊢
                                                          have hLen : ts.length + 1 + 1 + 1 - 3 + 1 = ts.length + 1 := by omega
                                                          rw [hLen]
                                                          change (match Stack.Eval.asNum? v0, Stack.Eval.asNum? v1, Stack.Eval.asNum? v2 with
                                                            | some x, some lo, some hi =>
                                                                Except.ok (({ stack := ts ++ bot, altstack := alt, outputs := o, props := p, preimage := pre } : StackState).push (.vBool (decide (lo ≤ x ∧ x < hi))))
                                                            | _, _, _ => Except.error _) = .ok s' at hRun
                                                          cases hx : Stack.Eval.asNum? v0 with
                                                          | none => simp [hx] at hRun
                                                          | some x => cases hlo : Stack.Eval.asNum? v1 with
                                                            | none => simp [hx, hlo] at hRun
                                                            | some lo => cases hhi : Stack.Eval.asNum? v2 with
                                                              | none => simp [hx, hlo, hhi] at hRun
                                                              | some hi => simp only [hx, hlo, hhi, Except.ok.injEq] at hRun; subst hRun; exact ⟨_ :: ts, by simp, rfl⟩

private theorem stepNonIf_frame (op : StackOp) (h h' : Nat)
    (hNotIf : ∀ t e, op ≠ .ifOp t e)
    (hSafe : opDepthSafe op h = some h')
    (top bot : List Value) (s s' : StackState)
    (hLen : top.length = h) (hStk : s.stack = top ++ bot)
    (hStep : stepNonIf op s = .ok s') :
    ∃ top', top'.length = h' ∧ s'.stack = top' ++ bot := by
  subst hLen
  cases op with
  | ifOp t e => exact absurd rfl (hNotIf t e)
  | pushCodesepIndex => simp [opDepthSafe] at hSafe
  | rawBytes _ => simp [opDepthSafe] at hSafe
  | push pv =>
      simp only [opDepthSafe, Option.some.injEq] at hSafe; subst hSafe
      cases pv with
      | bigint i => simp only [stepNonIf, Except.ok.injEq] at hStep; subst hStep; exact ⟨.vBigint i :: top, by simp, by simp [StackState.push, hStk]⟩
      | bool b => simp only [stepNonIf, Except.ok.injEq] at hStep; subst hStep; exact ⟨.vBool b :: top, by simp, by simp [StackState.push, hStk]⟩
      | bytes bs => simp only [stepNonIf, Except.ok.injEq] at hStep; subst hStep; exact ⟨.vBytes bs :: top, by simp, by simp [StackState.push, hStk]⟩
  | placeholder _ _ =>
      simp only [opDepthSafe, Option.some.injEq] at hSafe; subst hSafe
      simp only [stepNonIf, Except.ok.injEq] at hStep; subst hStep
      exact ⟨.vBigint 0 :: top, by simp, by simp [StackState.push, hStk]⟩
  | dup =>
      simp only [opDepthSafe, Option.some.injEq] at hSafe; subst hSafe
      cases s; simp only at hStk; subst hStk
      cases hTB : top ++ bot with
      | nil => simp [stepNonIf, Stack.Eval.applyDup, hTB] at hStep
      | cons v rest =>
          simp only [stepNonIf, Stack.Eval.applyDup, hTB, Except.ok.injEq] at hStep; subst hStep
          exact ⟨v :: top, by simp, by simp [StackState.push, hTB]⟩
  | drop =>
      unfold opDepthSafe at hSafe
      split at hSafe
      · simp only [Option.some.injEq] at hSafe; subst hSafe
        cases top with
        | nil => simp_all
        | cons v ts =>
            cases s; simp only at hStk; subst hStk
            simp only [List.cons_append, stepNonIf, Stack.Eval.applyDrop, Except.ok.injEq] at hStep; subst hStep
            exact ⟨ts, by simp, rfl⟩
      · cases hSafe
  | swap =>
      unfold opDepthSafe at hSafe
      split at hSafe
      · simp only [Option.some.injEq] at hSafe; subst hSafe
        cases top with
        | nil => simp_all
        | cons v1 r1 => cases r1 with
          | nil => simp_all
          | cons v0 ts =>
              cases s; simp only at hStk; subst hStk
              simp only [List.cons_append, stepNonIf, Stack.Eval.applySwap, Except.ok.injEq] at hStep; subst hStep
              exact ⟨v0 :: v1 :: ts, by simp, rfl⟩
      · cases hSafe
  | nip =>
      unfold opDepthSafe at hSafe
      split at hSafe
      · simp only [Option.some.injEq] at hSafe; subst hSafe
        cases top with
        | nil => simp_all
        | cons v1 r1 => cases r1 with
          | nil => simp_all
          | cons v0 ts =>
              cases s; simp only at hStk; subst hStk
              simp only [List.cons_append, stepNonIf, Stack.Eval.applyNip, Except.ok.injEq] at hStep; subst hStep
              exact ⟨v1 :: ts, by simp, rfl⟩
      · cases hSafe
  | over =>
      simp only [opDepthSafe, Option.some.injEq] at hSafe; subst hSafe
      cases s; simp only at hStk; subst hStk
      cases hTB : top ++ bot with
      | nil => simp [stepNonIf, Stack.Eval.applyOver, hTB] at hStep
      | cons v1 r1 =>
          cases r1 with
          | nil => simp [stepNonIf, Stack.Eval.applyOver, hTB] at hStep
          | cons v0 rest =>
              simp only [stepNonIf, Stack.Eval.applyOver, hTB, Except.ok.injEq] at hStep; subst hStep
              exact ⟨v0 :: top, by simp, by simp [hTB]⟩
  | rot =>
      unfold opDepthSafe at hSafe
      split at hSafe
      · simp only [Option.some.injEq] at hSafe; subst hSafe
        cases top with
        | nil => simp_all
        | cons v2 r1 => cases r1 with
          | nil => simp_all
          | cons v1 r2 => cases r2 with
            | nil => simp_all
            | cons v0 ts =>
                cases s; simp only at hStk; subst hStk
                simp only [List.cons_append, stepNonIf, Stack.Eval.applyRot, Except.ok.injEq] at hStep; subst hStep
                exact ⟨v0 :: v2 :: v1 :: ts, by simp, rfl⟩
      · cases hSafe
  | tuck =>
      unfold opDepthSafe at hSafe
      split at hSafe
      · simp only [Option.some.injEq] at hSafe; subst hSafe
        cases top with
        | nil => simp_all
        | cons v1 r1 => cases r1 with
          | nil => simp_all
          | cons v0 ts =>
              cases s; simp only at hStk; subst hStk
              simp only [List.cons_append, stepNonIf, Stack.Eval.applyTuck, Except.ok.injEq] at hStep; subst hStep
              exact ⟨v1 :: v0 :: v1 :: ts, by simp, rfl⟩
      · cases hSafe
  | roll d =>
      unfold opDepthSafe at hSafe
      split at hSafe
      · rename_i hLt
        simp only [Option.some.injEq] at hSafe; subst hSafe
        cases s; simp only at hStk; subst hStk
        have hNotGe : ¬(d ≥ (top ++ bot).length) := by simp; omega
        simp only [stepNonIf, Stack.Eval.applyRoll, hNotGe, ↓reduceIte, Except.ok.injEq] at hStep
        subst hStep
        refine ⟨top[d]! :: top.eraseIdx d, by simp [List.length_eraseIdx_of_lt hLt]; omega, ?_⟩
        simp only [getElem!_append_of_lt hLt, eraseIdx_append_of_lt hLt, List.cons_append]
      · cases hSafe
  | pick d =>
      simp only [opDepthSafe, Option.some.injEq] at hSafe; subst hSafe
      cases s; simp only at hStk; subst hStk
      by_cases hGe : d ≥ (top ++ bot).length
      · simp only [stepNonIf, Stack.Eval.applyPick, hGe, ↓reduceIte] at hStep; cases hStep
      · simp only [stepNonIf, Stack.Eval.applyPick, hGe, ↓reduceIte, Except.ok.injEq] at hStep; subst hStep
        exact ⟨(top ++ bot)[d]! :: top, by simp, by simp [StackState.push]⟩
  | pickStruct d =>
      simp only [opDepthSafe, Option.some.injEq] at hSafe; subst hSafe
      cases s; simp only at hStk; subst hStk
      by_cases hGe : d ≥ (top ++ bot).length
      · simp only [stepNonIf, Stack.Eval.applyPickStruct, hGe, ↓reduceIte] at hStep; cases hStep
      · simp only [stepNonIf, Stack.Eval.applyPickStruct, hGe, ↓reduceIte, Except.ok.injEq] at hStep; subst hStep
        exact ⟨(top ++ bot)[d]! :: top, by simp, by simp [StackState.push]⟩
  | opcode code =>
      unfold opDepthSafe at hSafe
      cases hAr : opcodeArity? code with
      | none => simp [hAr] at hSafe
      | some ar =>
          rcases ar with ⟨kPop, kPush⟩
          simp only [hAr] at hSafe
          split at hSafe
          · rename_i hLe
            simp only [Option.some.injEq] at hSafe; subst hSafe
            exact runOpcode_frame code kPop kPush hAr top bot s s' hStk hLe hStep
          · cases hSafe

/-- **Stack-frame preservation theorem:** if `opsDepthSafe ops top.length = some h'`,
then whenever `runOps ops s = .ok s'` with `s.stack = top ++ bot`, the resulting
stack is `top' ++ bot` with `top'.length = h'` (the caller's bottom frame `bot`
is preserved verbatim). -/
theorem runOps_frame_of_opsDepthSafe :
    ∀ (ops : List StackOp) (h h' : Nat) (top bot : List Value) (s s' : StackState),
      opsDepthSafe ops h = some h' →
      top.length = h →
      s.stack = top ++ bot →
      runOps ops s = .ok s' →
      ∃ top', top'.length = h' ∧ s'.stack = top' ++ bot
  | [], h, h', top, bot, s, s', hSafe, hLen, hStk, hRun => by
      unfold opsDepthSafe at hSafe
      simp only [Option.some.injEq] at hSafe; subst hSafe
      rw [Stack.Eval.runOps_nil] at hRun
      simp only [Except.ok.injEq] at hRun; subst hRun
      exact ⟨top, hLen, hStk⟩
  | op :: rest, h, h', top, bot, s, s', hSafe, hLen, hStk, hRun => by
      unfold opsDepthSafe at hSafe
      cases h1 : opDepthSafe op h with
      | none => simp [h1] at hSafe
      | some h1v =>
          simp only [h1] at hSafe
          by_cases hIsIf : ∃ thn els, op = .ifOp thn els
          · rcases hIsIf with ⟨thn, els, rfl⟩
            unfold opDepthSafe at h1
            by_cases hGe : 1 ≤ h
            · simp only [hGe, ↓reduceIte] at h1
              cases hThn : opsDepthSafe thn (h - 1) with
              | none => simp [hThn] at h1
              | some hT =>
                  simp only [hThn] at h1
                  cases top with
                  | nil => simp at hLen; omega
                  | cons v0 ts =>
                      rw [runOps] at hRun
                      simp only [StackState.pop?, hStk, List.cons_append] at hRun
                      cases hb : Stack.Eval.asBool? v0 with
                      | none => simp [hb] at hRun
                      | some b =>
                          simp only [hb] at hRun
                          have hTsLen : ts.length = h - 1 := by simp at hLen; omega
                          cases b with
                          | true =>
                              have hH1Eq : h1v = hT := by
                                cases els with
                                | none =>
                                    by_cases hEq : (hT == h - 1) = true
                                    · simp only [hEq, ↓reduceIte, Option.some.injEq] at h1; exact h1.symm
                                    · simp [hEq] at h1
                                | some eOps =>
                                    cases hE : opsDepthSafe eOps (h - 1) with
                                    | none => simp [hE] at h1
                                    | some hEv =>
                                        simp only [hE] at h1
                                        by_cases hEq : (hT == hEv) = true
                                        · simp only [hEq, ↓reduceIte, Option.some.injEq] at h1; exact h1.symm
                                        · simp [hEq] at h1
                              cases hRunT : runOps thn { s with stack := ts ++ bot } with
                              | error e => simp [hRunT] at hRun
                              | ok sMid =>
                                  simp only [hRunT] at hRun
                                  obtain ⟨topMid, hLenMid, hStkMid⟩ :=
                                    runOps_frame_of_opsDepthSafe thn (h - 1) hT ts bot
                                      { s with stack := ts ++ bot } sMid hThn hTsLen rfl hRunT
                                  rw [hH1Eq] at hSafe
                                  exact runOps_frame_of_opsDepthSafe rest hT h' topMid bot sMid s' hSafe hLenMid hStkMid hRun
                          | false =>
                              cases els with
                              | none =>
                                  by_cases hEq : (hT == h - 1) = true
                                  · simp only [hEq, ↓reduceIte, Option.some.injEq] at h1
                                    have hTEq : hT = h - 1 := beq_iff_eq.mp hEq
                                    rw [← h1, hTEq] at hSafe
                                    exact runOps_frame_of_opsDepthSafe rest (h - 1) h' ts bot
                                      { s with stack := ts ++ bot } s' hSafe hTsLen rfl hRun
                                  · simp [hEq] at h1
                              | some eOps =>
                                  cases hE : opsDepthSafe eOps (h - 1) with
                                  | none => simp [hE] at h1
                                  | some hEv =>
                                      simp only [hE] at h1
                                      by_cases hEq : (hT == hEv) = true
                                      · simp only [hEq, ↓reduceIte, Option.some.injEq] at h1
                                        have hTEq : hT = hEv := beq_iff_eq.mp hEq
                                        cases hRunE : runOps eOps { s with stack := ts ++ bot } with
                                        | error e => simp [hRunE] at hRun
                                        | ok sMid =>
                                            simp only [hRunE] at hRun
                                            obtain ⟨topMid, hLenMid, hStkMid⟩ :=
                                              runOps_frame_of_opsDepthSafe eOps (h - 1) hEv ts bot
                                                { s with stack := ts ++ bot } sMid hE hTsLen rfl hRunE
                                            rw [← h1, hTEq] at hSafe
                                            exact runOps_frame_of_opsDepthSafe rest hEv h' topMid bot sMid s' hSafe hLenMid hStkMid hRun
                                      · simp [hEq] at h1
            · simp [hGe] at h1
          · have hNotIf : ∀ t e, op ≠ .ifOp t e := fun t e hEq => hIsIf ⟨t, e, hEq⟩
            rw [Stack.Eval.runOps_cons_nonIf_eq op rest s hNotIf] at hRun
            cases hStep : stepNonIf op s with
            | error e => simp [hStep] at hRun
            | ok sMid =>
                simp only [hStep] at hRun
                obtain ⟨topMid, hLenMid, hStkMid⟩ :=
                  stepNonIf_frame op h h1v hNotIf h1 top bot s sMid hLen hStk hStep
                exact runOps_frame_of_opsDepthSafe rest h1v h' topMid bot sMid s' hSafe hLenMid hStkMid hRun
termination_by ops _ _ _ _ _ _ _ _ _ _ => sizeOf ops

end CompSim
end RunarVerification.Stack
