import RunarVerification.Stack.SlhDsa
import RunarVerification.Stack.CompSim.StatefulEmit

/-!
# Compositional Simulation — SLH-DSA (FIPS 205 SHA-2) Verifier (`CompSim.SlhDsaProof`)

Wave 4e-3 parametric codegen-to-spec simulation proof for all six FIPS 205 SHA-2
SLH-DSA parameter sets (`SHA2_128s`, `SHA2_128f`, `SHA2_192s`, `SHA2_192f`,
`SHA2_256s`, `SHA2_256f`), retiring all six legacy axioms previously declared in
`RunarVerification/Stack/SlhDsa.lean`.

Zero `sorry`, zero `native_decide`, zero new axioms, `maxHeartbeats ≤ 400000`.
-/

namespace RunarVerification.Stack
namespace CompSim
namespace SlhDsaProof

open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.ANF.Eval.Crypto (sha256 SlhDsaParams)
open RunarVerification.ANF.Eval.Crypto.SlhDsa
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.SlhDsa

/-! ## §1. `RunOptMatch` Combinator & Basic StackOp Lemmas -/

/-- Exact agreement between a Stack VM execution result and an `Option` spec:
`some a` pins `.ok (f a)`, while `none` pins `.error _`. Handles valid and
abort paths uniformly in a single proof. -/
def RunOptMatch {α : Type} (res : EvalResult StackState) (opt : Option α)
    (f : α → StackState) : Prop :=
  match opt with
  | some a => res = .ok (f a)
  | none   => ∃ e, res = .error e

theorem runOptMatch_some {α : Type} {res : EvalResult StackState} {a : α} {f : α → StackState}
    (h : res = .ok (f a)) : RunOptMatch res (some a) f := h

theorem runOptMatch_none {α : Type} {res : EvalResult StackState} {e : EvalError}
    {f : α → StackState} (h : res = .error e) : RunOptMatch res (none : Option α) f := ⟨e, h⟩

theorem runOps_append_optMatch {α β : Type} {ops1 ops2 : List StackOp} {s : StackState}
    {opt1 : Option α} {f1 : α → StackState} {opt2 : α → Option β} {f2 : β → StackState}
    (h1 : RunOptMatch (runOps ops1 s) opt1 f1)
    (h2 : ∀ a, opt1 = some a → RunOptMatch (runOps ops2 (f1 a)) (opt2 a) f2) :
    RunOptMatch (runOps (ops1 ++ ops2) s) (opt1.bind opt2) f2 := by
  rw [Stack.Eval.runOps_append]
  cases hOpt : opt1 with
  | none =>
      simp only [hOpt, RunOptMatch] at h1
      obtain ⟨e, he⟩ := h1
      rw [he]; exact ⟨e, rfl⟩
  | some a =>
      simp only [hOpt, RunOptMatch] at h1
      rw [h1]
      exact h2 a hOpt

theorem runOps_append_match {α β : Type} {ops1 ops2 : List StackOp} {s : StackState}
    {opt1 : Option α} {f1 : α → StackState} {opt2 : α → Option β} {f2 : β → StackState}
    (h1 : RunOptMatch (runOps ops1 s) opt1 f1)
    (h2 : ∀ a, opt1 = some a → RunOptMatch (runOps ops2 (f1 a)) (opt2 a) f2) :
    RunOptMatch (runOps (ops1 ++ ops2) s)
      (match opt1 with | none => none | some a => opt2 a) f2 := by
  have h := runOps_append_optMatch h1 h2
  cases opt1 <;> exact h

theorem runOps_cons_ifOp_bool (thn : List StackOp) (els : Option (List StackOp))
    (restOps : List StackOp) (b : Bool) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBool b :: rest) :
    runOps (.ifOp thn els :: restOps) s =
      if b then runOps (thn ++ restOps) { s with stack := rest }
      else match els with
           | none => runOps restOps { s with stack := rest }
           | some elsB => runOps (elsB ++ restOps) { s with stack := rest } := by
  cases s; simp only at hStk; subst hStk
  conv => lhs; unfold runOps
  simp only [StackState.pop?, asBool?]
  cases b with
  | true =>
      simp only [↓reduceIte]
      rw [Stack.Eval.runOps_append]
      rfl
  | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases els with
      | none => rfl
      | some elsB =>
          dsimp only
          rw [Stack.Eval.runOps_append]
          rfl

theorem runOps_cons_ifOp_int (thn : List StackOp) (els : Option (List StackOp))
    (restOps : List StackOp) (v : Int) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBigint v :: rest) :
    runOps (.ifOp thn els :: restOps) s =
      if v ≠ 0 then runOps (thn ++ restOps) { s with stack := rest }
      else match els with
           | none => runOps restOps { s with stack := rest }
           | some elsB => runOps (elsB ++ restOps) { s with stack := rest } := by
  cases s; simp only at hStk; subst hStk
  conv => lhs; unfold runOps
  simp only [StackState.pop?, asBool?]
  by_cases hv : v = 0
  · subst hv
    simp only [ne_eq, not_true_eq_false, decide_false, ↓reduceIte]
    cases els with
    | none => rfl
    | some elsB => dsimp only; rw [Stack.Eval.runOps_append]; rfl
  · simp only [ne_eq, hv, not_false_eq_true, decide_true, ↓reduceIte]
    rw [Stack.Eval.runOps_append]; rfl

theorem runOps_append_ok_left {α : Type} {ops1 ops2 : List StackOp} {s s1 : StackState}
    {opt : Option α} {f : α → StackState}
    (h1 : runOps ops1 s = .ok s1)
    (h2 : RunOptMatch (runOps ops2 s1) opt f) :
    RunOptMatch (runOps (ops1 ++ ops2) s) opt f := by
  rw [Stack.Eval.runOps_append, h1]
  exact h2

theorem runOps_append_ok_right {α : Type} {ops1 ops2 : List StackOp} {s : StackState}
    {opt : Option α} {f1 f2 : α → StackState}
    (h1 : RunOptMatch (runOps ops1 s) opt f1)
    (h2 : ∀ a, opt = some a → runOps ops2 (f1 a) = .ok (f2 a)) :
    RunOptMatch (runOps (ops1 ++ ops2) s) opt f2 := by
  rw [Stack.Eval.runOps_append]
  cases hOpt : opt with
  | none =>
      simp only [hOpt, RunOptMatch] at h1
      obtain ⟨e, he⟩ := h1
      rw [he]; exact ⟨e, rfl⟩
  | some a =>
      simp only [hOpt, RunOptMatch] at h1
      rw [h1]
      exact h2 a hOpt

theorem runOps_cons_step {op : StackOp} {rest : List StackOp} {s s1 : StackState}
    (hNotIf : ∀ t e, op ≠ .ifOp t e)
    (hStep : stepNonIf op s = .ok s1) :
    runOps (op :: rest) s = runOps rest s1 := by
  rw [Stack.Eval.runOps_cons_nonIf_eq op rest s hNotIf, hStep]

/-! ### Single-op execution lemmas -/

theorem step_push_bytes (b : ByteArray) (s : StackState) :
    stepNonIf (.push (.bytes b)) s = .ok { s with stack := .vBytes b :: s.stack } := rfl

theorem step_push_bigint (n : Int) (s : StackState) :
    stepNonIf (.push (.bigint n)) s = .ok { s with stack := .vBigint n :: s.stack } := rfl

theorem step_op0 (s : StackState) :
    stepNonIf (.opcode "OP_0") s = .ok { s with stack := .vBigint 0 :: s.stack } := rfl

theorem step_dup (v : Value) (rest : List Value) (s : StackState)
    (h : s.stack = v :: rest) :
    stepNonIf .dup s = .ok { s with stack := v :: v :: rest } := by
  cases s; simp only at h; subst h; rfl

theorem step_op_dup (v : Value) (rest : List Value) (s : StackState)
    (h : s.stack = v :: rest) :
    stepNonIf (.opcode "OP_DUP") s = .ok { s with stack := v :: v :: rest } := by
  cases s; simp only at h; subst h; rfl

theorem step_drop (v : Value) (rest : List Value) (s : StackState)
    (h : s.stack = v :: rest) :
    stepNonIf .drop s = .ok { s with stack := rest } := by
  cases s; simp only at h; subst h; rfl

theorem step_nip (a b : Value) (rest : List Value) (s : StackState)
    (h : s.stack = a :: b :: rest) :
    stepNonIf .nip s = .ok { s with stack := a :: rest } := by
  cases s; simp only at h; subst h; rfl

theorem step_op_nip (a b : Value) (rest : List Value) (s : StackState)
    (h : s.stack = a :: b :: rest) :
    stepNonIf (.opcode "OP_NIP") s = .ok { s with stack := a :: rest } := by
  cases s; simp only at h; subst h; rfl

theorem step_swap (a b : Value) (rest : List Value) (s : StackState)
    (h : s.stack = a :: b :: rest) :
    stepNonIf .swap s = .ok { s with stack := b :: a :: rest } := by
  cases s; simp only at h; subst h; rfl

theorem step_over (a b : Value) (rest : List Value) (s : StackState)
    (h : s.stack = a :: b :: rest) :
    stepNonIf .over s = .ok { s with stack := b :: a :: b :: rest } := by
  cases s; simp only at h; subst h; rfl

theorem step_rot (a b c : Value) (rest : List Value) (s : StackState)
    (h : s.stack = a :: b :: c :: rest) :
    stepNonIf .rot s = .ok { s with stack := c :: a :: b :: rest } := by
  cases s; simp only at h; subst h; rfl

theorem step_toAlt (v : Value) (rest : List Value) (s : StackState)
    (h : s.stack = v :: rest) :
    stepNonIf (.opcode "OP_TOALTSTACK") s =
      .ok { s with stack := rest, altstack := v :: s.altstack } := by
  cases s; simp only at h; subst h; rfl

theorem step_fromAlt (v : Value) (altRest : List Value) (s : StackState)
    (h : s.altstack = v :: altRest) :
    stepNonIf (.opcode "OP_FROMALTSTACK") s =
      .ok { s with stack := v :: s.stack, altstack := altRest } := by
  cases s; simp only at h; subst h; rfl

theorem step_pickStruct (d : Nat) (v : Value) (s : StackState)
    (h : s.stack[d]? = some v) :
    stepNonIf (.pickStruct d) s = .ok { s with stack := v :: s.stack } := by
  cases s with
  | mk stk alt out pr pre =>
      simp only at h
      have hLt : d < stk.length := (List.getElem?_eq_some_iff.mp h).1
      have hNotGe : ¬(d ≥ stk.length) := by omega
      have hBang : stk[d]! = v := by
        rw [List.getElem!_eq_getElem?_getD, h]; rfl
      simp only [stepNonIf, Stack.Eval.applyPickStruct, hNotGe, ↓reduceIte, hBang, StackState.push]

theorem step_roll (d : Nat) (v : Value) (s : StackState)
    (h : s.stack[d]? = some v) :
    stepNonIf (.roll d) s = .ok { s with stack := v :: s.stack.eraseIdx d } := by
  cases s with
  | mk stk alt out pr pre =>
      simp only at h
      have hLt : d < stk.length := (List.getElem?_eq_some_iff.mp h).1
      have hNotGe : ¬(d ≥ stk.length) := by omega
      have hBang : stk[d]! = v := by
        rw [List.getElem!_eq_getElem?_getD, h]; rfl
      simp only [stepNonIf, Stack.Eval.applyRoll, hNotGe, ↓reduceIte, hBang]

theorem step_cat (a b : ByteArray) (rest : List Value) (s : StackState)
    (h : s.stack = .vBytes b :: .vBytes a :: rest) :
    stepNonIf (.opcode "OP_CAT") s = .ok { s with stack := .vBytes (a ++ b) :: rest } := by
  cases s; simp only at h; subst h; rfl

theorem asBytesNum?_of_asBytes? {v : Value} {b : ByteArray} (h : asBytes? v = some b) :
    asBytesNum? v = some b := by
  simp [asBytesNum?, h]

theorem step_cat_asBytes (va vb : Value) (a b : ByteArray) (rest : List Value) (s : StackState)
    (h : s.stack = vb :: va :: rest)
    (ha : asBytes? va = some a) (hb : asBytes? vb = some b) :
    stepNonIf (.opcode "OP_CAT") s = .ok { s with stack := .vBytes (a ++ b) :: rest } := by
  cases s; simp only at h; subst h
  simp [stepNonIf, runOpcode, liftBytesBin, popN, StackState.pop?, StackState.push,
    asBytesNum?_of_asBytes? ha, asBytesNum?_of_asBytes? hb]

theorem step_sha256 (b : ByteArray) (rest : List Value) (s : StackState)
    (h : s.stack = .vBytes b :: rest) :
    stepNonIf (.opcode "OP_SHA256") s = .ok { s with stack := .vBytes (sha256 b) :: rest } := by
  cases s; simp only at h; subst h; rfl

theorem step_split_ok (b : ByteArray) (k : Nat) (rest : List Value) (s : StackState)
    (h : s.stack = .vBigint (Int.ofNat k) :: .vBytes b :: rest)
    (hLe : k ≤ b.size) :
    stepNonIf (.opcode "OP_SPLIT") s =
      .ok { s with stack := .vBytes (b.extract k b.size) :: .vBytes (b.extract 0 k) :: rest } := by
  cases s; simp only at h; subst h
  have hNotNeg : ¬((k : Int) < 0) := by omega
  have hNotGt : ¬(b.size < k) := by omega
  simp [stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, hNotNeg, hNotGt]

theorem step_split_err (b : ByteArray) (k : Nat) (rest : List Value) (s : StackState)
    (h : s.stack = .vBigint (Int.ofNat k) :: .vBytes b :: rest)
    (hGt : b.size < k) :
    ∃ e, stepNonIf (.opcode "OP_SPLIT") s = .error e := by
  cases s; simp only at h; subst h
  have hNotNeg : ¬((k : Int) < 0) := by omega
  exact ⟨.unsupported "OP_SPLIT: index past end",
    by simp [stepNonIf, runOpcode, popN, StackState.pop?, hNotNeg, hGt]⟩

theorem step_size (b : ByteArray) (rest : List Value) (s : StackState)
    (h : s.stack = .vBytes b :: rest) :
    stepNonIf (.opcode "OP_SIZE") s =
      .ok { s with stack := .vBigint (Int.ofNat b.size) :: .vBytes b :: rest } := by
  cases s; simp only at h; subst h
  rfl

theorem step_equal_bytes (a b : ByteArray) (rest : List Value) (s : StackState)
    (h : s.stack = .vBytes b :: .vBytes a :: rest) :
    stepNonIf (.opcode "OP_EQUAL") s =
      .ok { s with stack := .vBool (decide (a.toList = b.toList)) :: rest } := by
  cases s; simp only at h; subst h
  simp [stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, asBytes?]

theorem step_equalverify_nat_ok (a b : Nat) (rest : List Value) (s : StackState)
    (h : s.stack = .vBigint (Int.ofNat b) :: .vBigint (Int.ofNat a) :: rest) (hEq : a = b) :
    stepNonIf (.opcode "OP_EQUALVERIFY") s = .ok { s with stack := rest } := by
  cases s; simp only at h; subst h; subst hEq
  by_cases h0 : a = 0
  · subst h0
    simp [stepNonIf, runOpcode, popN, StackState.pop?, asBytes?]
  · have hNe : (a : Int) ≠ 0 := by omega
    simp [stepNonIf, runOpcode, popN, StackState.pop?, asBytes?_vBigint_ne_zero hNe, asInt?]

theorem step_equalverify_nat_err (a b : Nat) (rest : List Value) (s : StackState)
    (h : s.stack = .vBigint (Int.ofNat b) :: .vBigint (Int.ofNat a) :: rest)
    (hbPos : 0 < b) (hNe : a ≠ b) :
    ∃ e, stepNonIf (.opcode "OP_EQUALVERIFY") s = .error e := by
  cases s; simp only at h; subst h
  have hbNe : (b : Int) ≠ 0 := by omega
  by_cases ha0 : a = 0
  · subst ha0
    exact ⟨.assertFailed, by simp [stepNonIf, runOpcode, popN, StackState.pop?,
      asBytes?_vBigint_ne_zero hbNe, asInt?, Ne.symm hbNe]⟩
  · have haNe : (a : Int) ≠ 0 := by omega
    have hNeI : (a : Int) ≠ (b : Int) := by omega
    exact ⟨.assertFailed, by simp [stepNonIf, runOpcode, popN, StackState.pop?,
      asBytes?_vBigint_ne_zero haNe, asBytes?_vBigint_ne_zero hbNe, asInt?, hNeI]⟩

theorem step_add (a b : Int) (rest : List Value) (s : StackState)
    (h : s.stack = .vBigint b :: .vBigint a :: rest) :
    stepNonIf (.opcode "OP_ADD") s = .ok { s with stack := .vBigint (a + b) :: rest } := by
  cases s; simp only at h; subst h; rfl

theorem step_sub (a b : Int) (rest : List Value) (s : StackState)
    (h : s.stack = .vBigint b :: .vBigint a :: rest) :
    stepNonIf (.opcode "OP_SUB") s = .ok { s with stack := .vBigint (a - b) :: rest } := by
  cases s; simp only at h; subst h; rfl

theorem step_1add (a : Int) (rest : List Value) (s : StackState)
    (h : s.stack = .vBigint a :: rest) :
    stepNonIf (.opcode "OP_1ADD") s = .ok { s with stack := .vBigint (a + 1) :: rest } := by
  cases s; simp only at h; subst h; rfl

theorem step_1sub (a : Int) (rest : List Value) (s : StackState)
    (h : s.stack = .vBigint a :: rest) :
    stepNonIf (.opcode "OP_1SUB") s = .ok { s with stack := .vBigint (a - 1) :: rest } := by
  cases s; simp only at h; subst h; rfl

theorem step_0notequal (a : Int) (rest : List Value) (s : StackState)
    (h : s.stack = .vBigint a :: rest) :
    stepNonIf (.opcode "OP_0NOTEQUAL") s = .ok { s with stack := .vBool (decide (a ≠ 0)) :: rest } := by
  cases s; simp only at h; subst h; rfl

theorem step_div (a b : Int) (rest : List Value) (s : StackState)
    (h : s.stack = .vBigint b :: .vBigint a :: rest) (hb : b ≠ 0) :
    stepNonIf (.opcode "OP_DIV") s = .ok { s with stack := .vBigint (Int.tdiv a b) :: rest } := by
  cases s; simp only at h; subst h
  have hBeq : (b == 0) = false := beq_false_of_ne hb
  simp [stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, hBeq]

theorem step_mod (a b : Int) (rest : List Value) (s : StackState)
    (h : s.stack = .vBigint b :: .vBigint a :: rest) (hb : b ≠ 0) :
    stepNonIf (.opcode "OP_MOD") s = .ok { s with stack := .vBigint (Int.tmod a b) :: rest } := by
  cases s; simp only at h; subst h
  have hBeq : (b == 0) = false := beq_false_of_ne hb
  simp [stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, hBeq]

theorem step_bin2num (b : ByteArray) (rest : List Value) (s : StackState)
    (h : s.stack = .vBytes b :: rest) :
    stepNonIf (.opcode "OP_BIN2NUM") s =
      .ok { s with stack := .vBigint (decodeMinimalLE b) :: rest } := by
  cases s; simp only at h; subst h
  simp [stepNonIf, runOpcode, StackState.pop?, StackState.push, asBytes?]

theorem step_num2bin_ok (v : Int) (k : Nat) (bs : ByteArray) (rest : List Value) (s : StackState)
    (h : s.stack = .vBigint (Int.ofNat k) :: .vBigint v :: rest)
    (hEnc : num2binEncode? v k = some bs) :
    stepNonIf (.opcode "OP_NUM2BIN") s = .ok { s with stack := .vBytes bs :: rest } := by
  cases s; simp only at h; subst h
  have hNotNeg : ¬((k : Int) < 0) := by omega
  simp [stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, hNotNeg, hEnc]

theorem step_num2bin_err (v : Int) (k : Nat) (rest : List Value) (s : StackState)
    (h : s.stack = .vBigint (Int.ofNat k) :: .vBigint v :: rest)
    (hEnc : num2binEncode? v k = none) :
    ∃ e, stepNonIf (.opcode "OP_NUM2BIN") s = .error e := by
  cases s; simp only at h; subst h
  have hNotNeg : ¬((k : Int) < 0) := by omega
  exact ⟨.unsupported "OP_NUM2BIN: value does not fit target size",
    by simp [stepNonIf, runOpcode, popN, StackState.pop?, hNotNeg, hEnc]⟩

/-! ## §2. `ByteArray`, `num2binEncode?` Size, and `emitReverseN` -/

theorem ba_eq_of_toList_eq {a b : ByteArray} (h : a.toList = b.toList) : a = b := by
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList,
      RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList] at h
  exact ByteArray.ext (Array.ext' h)

theorem ba_toList_mk (l : List UInt8) : (ByteArray.mk l.toArray).toList = l := by
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]

theorem ba_toList_append (a b : ByteArray) : (a ++ b).toList = a.toList ++ b.toList := by
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList,
      RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList,
      RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  simp [ByteArray.data_append]

theorem ba_length_toList (b : ByteArray) : b.toList.length = b.size := by
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  rfl

theorem num2binEncode?_size {v : Int} {k : Nat} {bs : ByteArray}
    (h : num2binEncode? v k = some bs) : bs.size = k := by
  unfold num2binEncode? at h
  by_cases hv0 : v = 0
  · simp only [hv0, ↓reduceIte, Option.some.injEq] at h; subst h
    unfold padToSize
    change (ByteArray.empty ++ ByteArray.mk (List.replicate (k - ByteArray.empty.size) 0).toArray).size = k
    rw [← ba_length_toList, ba_toList_append, ba_toList_mk]
    have hE : ByteArray.empty.1.toList = [] := rfl
    have hS : ByteArray.empty.size = 0 := rfl
    rw [hE, hS]
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
    simp
  · simp only [hv0, ↓reduceIte] at h
    by_cases hGt : (encodeMinimalLE v).size > k
    · simp only [hGt, ↓reduceIte] at h; cases h
    · simp only [hGt, ↓reduceIte] at h
      have hLe : (encodeMinimalLE v).size ≤ k := Nat.not_lt.mp hGt
      cases hRev : (encodeMinimalLE v).toList.reverse with
      | nil => simp [hRev] at h
      | cons last revBody =>
          simp only [hRev] at h
          have hLen : (encodeMinimalLE v).toList.length = revBody.length + 1 := by
            have := congrArg List.length hRev
            simp at this; exact this
          have hSzEq : (encodeMinimalLE v).size = revBody.length + 1 := by
            rw [← ba_length_toList]; exact hLen
          by_cases hPad0 : k - (encodeMinimalLE v).size = 0
          · simp only [hPad0, ↓reduceIte] at h
            by_cases hNeg : v < 0
            · simp only [hNeg, ↓reduceIte, Option.some.injEq] at h; subst h
              rw [← ba_length_toList, ba_toList_mk]; simp; omega
            · simp only [hNeg, ↓reduceIte, Option.some.injEq] at h; subst h
              rw [← ba_length_toList, ba_toList_mk]; simp; omega
          · simp only [hPad0, ↓reduceIte, Option.some.injEq] at h; subst h
            rw [← ba_length_toList, ba_toList_mk]; simp; omega

theorem extract_size_le (b : ByteArray) (lo hi : Nat) (hHi : hi ≤ b.size) (hLo : lo ≤ hi) :
    (b.extract lo hi).size = hi - lo := by
  simp [ByteArray.size_extract]; omega

theorem extract_toList (b : ByteArray) (lo hi : Nat) :
    (b.extract lo hi).toList = (b.toList.drop lo).take (hi - lo) := by
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList,
      RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  have hExtData : (b.extract lo hi).data = b.data.extract lo (lo + (hi - lo)) := by
    simp [ByteArray.extract, ByteArray.copySlice]
  rw [hExtData, Array.toList_extract]
  simp

theorem extract_extract_one (b : ByteArray) (i : Nat) (hLt : i < b.size) :
    (b.extract i b.size).extract 0 1 = b.extract i (i + 1) ∧
    (b.extract i b.size).extract 1 (b.extract i b.size).size = b.extract (i + 1) b.size := by
  have h1 : (b.extract i b.size).size = b.size - i :=
    extract_size_le b i b.size (Nat.le_refl _) (by omega)
  constructor
  · apply ba_eq_of_toList_eq
    rw [extract_toList, extract_toList, extract_toList]
    simp [List.take_take, Nat.min_eq_left (by omega : 1 ≤ b.size - i)]
  · apply ba_eq_of_toList_eq
    rw [h1, extract_toList, extract_toList, extract_toList]
    rw [List.drop_take, List.drop_drop]
    have hLen1 : (b.toList.drop (i + 1)).length ≤ b.size - i - 1 := by
      simp [ba_length_toList]; omega
    have hLen2 : (b.toList.drop (i + 1)).length ≤ b.size - (i + 1) := by
      simp [ba_length_toList]
    rw [List.take_of_length_le hLen1, List.take_of_length_le hLen1, List.take_of_length_le hLen2]

private def splitPrefixStack (b : ByteArray) : Nat → List Value → List Value
  | 0, rest     => rest
  | k + 1, rest => .vBytes (b.extract k (k + 1)) :: splitPrefixStack b k rest

private theorem runOps_reverseSplitPhase (b : ByteArray) (rest : List Value) :
    ∀ (k : Nat) (s : StackState),
      k ≤ b.size →
      s.stack = .vBytes b :: rest →
      runOps (reverseSplitPhase k) s =
        .ok { s with stack := .vBytes (b.extract k b.size) :: splitPrefixStack b k rest }
  | 0, s, _, hStk => by
      have hSelf : b.extract 0 b.size = b := by
        apply ba_eq_of_toList_eq
        rw [extract_toList]
        simp only [Nat.sub_zero, List.drop_zero]
        exact List.take_of_length_le (by rw [ba_length_toList]; exact Nat.le_refl _)
      simp [reverseSplitPhase, splitPrefixStack, runOps, hSelf, ← hStk]
  | k + 1, s, hLe, hStk => by
      simp only [reverseSplitPhase]
      rw [Stack.Eval.runOps_append, runOps_reverseSplitPhase b rest k s (by omega) hStk]
      dsimp only
      have hSz : (b.extract k b.size).size = b.size - k :=
        extract_size_le b k b.size (Nat.le_refl _) (by omega)
      have h1Le : 1 ≤ (b.extract k b.size).size := by omega
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 1 _)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok _ 1 _ _ rfl h1Le)]
      obtain ⟨hL, hR⟩ := extract_extract_one b k (by omega)
      rw [hL, hR]
      simp [runOps, splitPrefixStack]

private theorem reverseConcatPhase_cons :
    ∀ (k : Nat), reverseConcatPhase (k + 1) = [.swap, .opcode "OP_CAT"] ++ reverseConcatPhase k
  | 0 => rfl
  | k + 1 => by
      change reverseConcatPhase (k + 1) ++ [.swap, .opcode "OP_CAT"] =
        [.swap, .opcode "OP_CAT"] ++ (reverseConcatPhase k ++ [.swap, .opcode "OP_CAT"])
      rw [reverseConcatPhase_cons k, List.append_assoc]

private theorem reverseConcat_aux (b : ByteArray) (rest : List Value) :
    ∀ (k : Nat) (acc : ByteArray) (s : StackState),
      k ≤ b.size →
      s.stack = .vBytes acc :: splitPrefixStack b k rest →
      runOps (reverseConcatPhase k) s =
        .ok { s with stack := .vBytes (acc ++ reverseBytes (b.extract 0 k)) :: rest }
  | 0, acc, s, _, hStk => by
      have hEmp : reverseBytes (b.extract 0 0) = ByteArray.empty := by
        apply ba_eq_of_toList_eq
        simp only [reverseBytes, ba_toList_mk, extract_toList, Nat.sub_zero, List.drop_zero,
          List.take_zero, List.reverse_nil]
        exact (RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList ByteArray.empty).symm
      rw [hEmp, ByteArray.append_empty]
      simp only [reverseConcatPhase, runOps]
      cases s; simp only [splitPrefixStack] at hStk; subst hStk; rfl
  | k + 1, acc, s, hLe, hStk => by
      rw [reverseConcatPhase_cons, Stack.Eval.runOps_append]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ hStk)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
      rw [Stack.Eval.runOps_nil]
      dsimp only
      rw [reverseConcat_aux b rest k (acc ++ b.extract k (k + 1)) _ (by omega) rfl]
      have hEq : acc ++ b.extract k (k + 1) ++ reverseBytes (b.extract 0 k) =
          acc ++ reverseBytes (b.extract 0 (k + 1)) := by
        apply ba_eq_of_toList_eq
        simp only [ba_toList_append, reverseBytes, ba_toList_mk]
        have hSplit : (b.extract 0 (k + 1)).toList =
            (b.extract 0 k).toList ++ (b.extract k (k + 1)).toList := by
          rw [extract_toList, extract_toList, extract_toList]
          simp only [Nat.sub_zero, List.drop_zero]
          have hLt : k < b.toList.length := by rw [ba_length_toList]; omega
          rw [List.take_succ_eq_append_getElem hLt]
          congr 1
          have hDrop : (b.toList.drop k).take 1 = [b.toList[k]] := by
            cases hD : b.toList.drop k with
            | nil =>
                have := congrArg List.length hD; simp at this; omega
            | cons hd tl =>
                have hHead : (b.toList.drop k)[0]? = some hd := by simp [hD]
                rw [List.getElem?_drop, Nat.add_zero, List.getElem?_eq_getElem hLt] at hHead
                injection hHead with hEq; subst hEq; rfl
          simpa [show k + 1 - k = 1 by omega] using hDrop.symm
        have hRev : (b.extract 0 (k + 1)).toList.reverse =
            (b.extract k (k + 1)).toList ++ (b.extract 0 k).toList.reverse := by
          rw [hSplit, List.reverse_append]
          have hLen1 : (b.extract k (k + 1)).toList.length = 1 := by
            rw [ba_length_toList, extract_size_le b k (k + 1) hLe (by omega)]; omega
          cases hL1 : (b.extract k (k + 1)).toList with
          | nil => simp [hL1] at hLen1
          | cons x xs =>
              cases xs with
              | nil => simp
              | cons _ _ => simp [hL1] at hLen1
        rw [hRev, List.append_assoc]
      rw [hEq]

theorem runOps_emitReverseN (n : Nat) (b : ByteArray) (rest : List Value) (s : StackState)
    (hSz : b.size = n) (hStk : s.stack = .vBytes b :: rest) :
    runOps (emitReverseN n) s =
      .ok { s with stack := .vBytes (if n > 1 then reverseBytes b else b) :: rest } := by
  unfold emitReverseN
  by_cases hLe1 : n ≤ 1
  · have hNotGt : ¬(n > 1) := by omega
    simp [hLe1, hNotGt, runOps, ← hStk]
  · have hGt : n > 1 := by omega
    simp only [hLe1, ↓reduceIte, hGt]
    rw [Stack.Eval.runOps_append]
    rw [runOps_reverseSplitPhase b rest (n - 1) s (by omega) hStk]
    dsimp only
    rw [reverseConcat_aux b rest (n - 1) (b.extract (n - 1) b.size) _ (by omega) rfl]
    have hEq : b.extract (n - 1) b.size ++ reverseBytes (b.extract 0 (n - 1)) = reverseBytes b := by
      apply ba_eq_of_toList_eq
      rw [ba_toList_append]
      simp only [reverseBytes, ba_toList_mk]
      have hSplit : b.toList = (b.extract 0 (n - 1)).toList ++ (b.extract (n - 1) b.size).toList := by
        rw [extract_toList, extract_toList]
        simp only [Nat.sub_zero, List.drop_zero]
        have hDropTake : (b.toList.drop (n - 1)).take (b.size - (n - 1)) = b.toList.drop (n - 1) :=
          List.take_of_length_le (by simp [ba_length_toList])
        rw [hDropTake]
        exact (List.take_append_drop (n - 1) b.toList).symm
      have hLenLast : (b.extract (n - 1) b.size).toList.length = 1 := by
        rw [ba_length_toList, extract_size_le b (n - 1) b.size (Nat.le_refl _) (by omega)]
        omega
      have hRevLast : (b.extract (n - 1) b.size).toList.reverse = (b.extract (n - 1) b.size).toList := by
        cases hL : (b.extract (n - 1) b.size).toList with
        | nil => simp [hL] at hLenLast
        | cons x xs =>
            cases xs with
            | nil => rfl
            | cons _ _ => simp [hL] at hLenLast
      have hGoal : b.toList.reverse =
          (b.extract (n - 1) b.size).toList ++ (b.extract 0 (n - 1)).toList.reverse := by
        rw [hSplit, List.reverse_append, hRevLast]
      exact hGoal.symm
    simp only [hEq]

theorem runOps_toBE (k : Nat) (hk : k > 1) (v : Int) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBigint v :: rest) :
    RunOptMatch (runOps ([.push (.bigint (Int.ofNat k)), .opcode "OP_NUM2BIN"] ++ emitReverseN k) s)
      (num2binBE? v k) (fun bs => { s with stack := .vBytes bs :: rest }) := by
  rw [Stack.Eval.runOps_append]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat k) s)]
  unfold num2binBE?
  cases hEnc : num2binEncode? v k with
  | none =>
      obtain ⟨e, he⟩ := step_num2bin_err v k rest
        { s with stack := .vBigint (Int.ofNat k) :: s.stack } (by simp [hStk]) hEnc
      rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
      exact ⟨e, rfl⟩
  | some bs =>
      have hSz : bs.size = k := num2binEncode?_size hEnc
      rw [runOps_cons_step (fun _ _ h => by cases h)
        (step_num2bin_ok v k bs rest { s with stack := .vBigint (Int.ofNat k) :: s.stack } (by simp [hStk]) hEnc)]
      rw [Stack.Eval.runOps_nil]
      dsimp only
      rw [runOps_emitReverseN k bs rest _ hSz rfl]
      simp [RunOptMatch, hk]

theorem runOps_toBE8Wide (v : Int) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBigint v :: rest) :
    RunOptMatch
      (runOps ([.push (.bigint 9), .opcode "OP_NUM2BIN",
                .push (.bigint 8), .opcode "OP_SPLIT", .drop] ++ emitReverseN 8) s)
      (num2bin8WideBE? v) (fun bs => { s with stack := .vBytes bs :: rest }) := by
  rw [Stack.Eval.runOps_append]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 9 s)]
  unfold num2bin8WideBE?
  cases hEnc : num2binEncode? v 9 with
  | none =>
      obtain ⟨e, he⟩ := step_num2bin_err v 9 rest
        { s with stack := .vBigint 9 :: s.stack } (by simp [hStk]) hEnc
      rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
      exact ⟨e, rfl⟩
  | some bs =>
      have hSz : bs.size = 9 := num2binEncode?_size hEnc
      rw [runOps_cons_step (fun _ _ h => by cases h)
        (step_num2bin_ok v 9 bs rest { s with stack := .vBigint 9 :: s.stack } (by simp [hStk]) hEnc)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 8 _)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok bs 8 rest _ rfl (by omega))]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
      rw [Stack.Eval.runOps_nil]
      dsimp only
      have hSz8 : (bs.extract 0 8).size = 8 := extract_size_le bs 0 8 (by omega) (by omega)
      rw [runOps_emitReverseN 8 (bs.extract 0 8) rest _ hSz8 rfl]
      simp [RunOptMatch]

theorem int4BE_eq_natToBE (v : Nat) : int4BE v = natToBE v 4 := by
  apply ba_eq_of_toList_eq
  unfold int4BE intToBytesBE natToBE
  simp only [intToBytesBE.go, natToBE.go, ba_toList_mk, ba_toList_append]
  have hEmp : ByteArray.empty.toList = [] := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; rfl
  simp only [hEmp, List.append_nil, List.cons_append, List.nil_append, Nat.toUInt8,
    Int.ofNat_eq_natCast]
  have h0 : ((v : Int) % 256).toNat = v % 256 := by omega
  have h1 : ((v : Int) / 256 % 256).toNat = v / 256 % 256 := by omega
  have h2 : ((v : Int) / 256 / 256 % 256).toNat = v / 256 / 256 % 256 := by omega
  have h3 : ((v : Int) / 256 / 256 / 256 % 256).toNat = v / 256 / 256 / 256 % 256 := by omega
  rw [h0, h1, h2, h3]

theorem zerosN_4_eq_natToBE : zerosN 4 = natToBE 0 4 := by
  apply ba_eq_of_toList_eq
  rw [← int4BE_eq_natToBE]
  unfold zerosN int4BE intToBytesBE
  simp only [intToBytesBE.go, ba_toList_mk]
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  rfl

/-! ## §3. ADRS Builders & Tweakable Hash `T` -/

theorem runOps_emitBuildADRS18 (layer typ chain ta8Depth : Nat) (kp4 : Kp4Source)
    (ta8 kp4Val : ByteArray) (s : StackState)
    (hTa : s.stack[ta8Depth]? = some (.vBytes ta8))
    (hKp : match kp4 with
           | .zero    => kp4Val = natToBE 0 4
           | .depth d => s.stack[d]? = some (.vBytes kp4Val)) :
    runOps (emitBuildADRS18 layer typ chain ta8Depth kp4) s =
      .ok { s with stack := .vBytes (buildAdrs18Bytes layer ta8 typ kp4Val chain) :: s.stack } := by
  unfold emitBuildADRS18
  simp only [List.cons_append, List.nil_append]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bytes _ s)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct (ta8Depth + 1) (.vBytes ta8) _ (by simpa using hTa))]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bytes _ _)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
  cases kp4 with
  | zero =>
      simp only at hKp; subst hKp
      simp only [List.cons_append, List.nil_append]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bytes _ _)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bytes _ _)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
      rw [Stack.Eval.runOps_nil]
      simp [buildAdrs18Bytes, int4BE_eq_natToBE, zerosN_4_eq_natToBE]
  | depth d =>
      simp only at hKp
      simp only [List.cons_append, List.nil_append]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct (d + 1) (.vBytes kp4Val) _ (by simpa using hKp))]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bytes _ _)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
      rw [Stack.Eval.runOps_nil]
      simp [buildAdrs18Bytes, int4BE_eq_natToBE]

theorem runOps_emitBuildADRS_zero (layer typ chain ta8Depth : Nat) (kp4 : Kp4Source)
    (ta8 kp4Val : ByteArray) (s : StackState)
    (hTa : s.stack[ta8Depth]? = some (.vBytes ta8))
    (hKp : match kp4 with
           | .zero    => kp4Val = natToBE 0 4
           | .depth d => s.stack[d]? = some (.vBytes kp4Val)) :
    runOps (emitBuildADRS layer typ chain ta8Depth kp4 .zero) s =
      .ok { s with stack := .vBytes (buildAdrsBytes layer ta8 typ kp4Val chain (natToBE 0 4)) :: s.stack } := by
  unfold emitBuildADRS
  rw [Stack.Eval.runOps_append, runOps_emitBuildADRS18 layer typ chain ta8Depth kp4 ta8 kp4Val s hTa hKp]
  dsimp only
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bytes _ _)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
  rw [Stack.Eval.runOps_nil]
  simp [buildAdrsBytes, zerosN_4_eq_natToBE]

theorem runOps_emitBuildADRS_stack (layer typ chain ta8Depth : Nat) (kp4 : Kp4Source)
    (ta8 kp4Val hash4 : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes hash4 :: rest)
    (hTa : rest[ta8Depth - 1]? = some (.vBytes ta8))
    (hKp : match kp4 with
           | .zero    => kp4Val = natToBE 0 4
           | .depth d => rest[d - 1]? = some (.vBytes kp4Val)) :
    runOps (emitBuildADRS layer typ chain ta8Depth kp4 .stack) s =
      .ok { s with stack := .vBytes (buildAdrsBytes layer ta8 typ kp4Val chain hash4) :: rest } := by
  unfold emitBuildADRS
  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ s hStk)]
  rw [Stack.Eval.runOps_nil]
  dsimp only
  let s1 : StackState := { s with stack := rest, altstack := .vBytes hash4 :: s.altstack }
  cases kp4 with
  | zero =>
      simp only at hKp ⊢
      have h18 := runOps_emitBuildADRS18 layer typ chain (ta8Depth - 1) .zero ta8 kp4Val s1 hTa hKp
      dsimp only [s1] at h18
      rw [h18]; dsimp only
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
      rw [Stack.Eval.runOps_nil]
      simp [buildAdrsBytes]
  | depth d =>
      simp only at hKp ⊢
      have h18 := runOps_emitBuildADRS18 layer typ chain (ta8Depth - 1) (.depth (d - 1)) ta8 kp4Val s1 hTa hKp
      dsimp only [s1] at h18
      rw [h18]; dsimp only
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
      rw [Stack.Eval.runOps_nil]
      simp [buildAdrsBytes]

theorem runOps_emitSLHT_raw (n pkSeedPadDepth : Nat) (psp adrs msg : ByteArray)
    (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes msg :: .vBytes adrs :: rest)
    (hPspGe : 2 ≤ pkSeedPadDepth)
    (hPsp : rest[pkSeedPadDepth - 2]? = some (.vBytes psp)) :
    RunOptMatch (runOps (emitSLHT_raw n pkSeedPadDepth) s)
      (tHash? psp adrs msg n) (fun res => { s with stack := .vBytes res :: rest }) := by
  unfold emitSLHT_raw
  simp only [List.cons_append, List.nil_append]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ s hStk)]
  have hPick : ((.vBytes (adrs ++ msg) :: rest) : List Value)[pkSeedPadDepth - 1]? = some (.vBytes psp) := by
    cases hD : pkSeedPadDepth - 1 with
    | zero => omega
    | succ d' =>
        have hEq : d' = pkSeedPadDepth - 2 := by omega
        subst hEq; simpa using hPsp
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct (pkSeedPadDepth - 1) (.vBytes psp) _ hPick)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_sha256 _ _ _ rfl)]
  have hCat : psp ++ (adrs ++ msg) = psp ++ adrs ++ msg := by
    rw [ByteArray.append_assoc]
  rw [hCat]
  unfold tHash?
  dsimp only
  by_cases hLt : n < 32
  · simp only [hLt, ↓reduceIte]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat n) _)]
    by_cases hLe : n ≤ (sha256 (psp ++ adrs ++ msg)).size
    · simp only [hLe, ↓reduceIte]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok (sha256 (psp ++ adrs ++ msg)) n rest _ rfl hLe)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
      rw [Stack.Eval.runOps_nil]
      rfl
    · simp only [hLe, ↓reduceIte]
      obtain ⟨e, he⟩ := step_split_err (sha256 (psp ++ adrs ++ msg)) n rest
        { s with stack := .vBigint (Int.ofNat n) :: .vBytes (sha256 (psp ++ adrs ++ msg)) :: rest }
        rfl (by omega)
      rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
      exact ⟨e, rfl⟩
  · simp only [hLt, ↓reduceIte]
    rw [Stack.Eval.runOps_nil]
    rfl

/-! ## §4. WOTS+ Verification (`slhChainStepThen` .. `emitSLHWotsAll`) -/

private theorem num2binEncode?_zero_one :
    num2binEncode? 0 1 = some (ByteArray.mk #[0]) := by
  unfold num2binEncode? padToSize
  simp only [↓reduceIte]
  apply congrArg some
  apply ba_eq_of_toList_eq
  rw [ba_toList_append, ba_toList_mk, ba_toList_mk]
  have hE : ByteArray.empty.1.toList = [] := rfl
  have hS : ByteArray.empty.size = 0 := rfl
  rw [hE, hS]; simp [ba_toList_mk]

theorem runOps_slhChainStepThen (n pkSeedPadDepth : Nat) (psp prefix18 sigElem : ByteArray)
    (steps hashAddr : Int) (rest altRest : List Value) (s : StackState)
    (hStk : s.stack = .vBigint hashAddr :: .vBigint steps :: .vBytes sigElem :: rest)
    (hAlt : s.altstack = .vBytes prefix18 :: altRest)
    (hPspGe : 3 ≤ pkSeedPadDepth)
    (hPsp : rest[pkSeedPadDepth - 3]? = some (.vBytes psp)) :
    RunOptMatch (runOps (slhChainStepThen n pkSeedPadDepth) s)
      ((num2binBE? hashAddr 4).bind (fun h4 => tHash? psp (prefix18 ++ h4) sigElem n))
      (fun newSig =>
        { s with
          stack := .vBigint (hashAddr + 1) :: .vBigint (steps - 1) :: .vBytes newSig :: rest }) := by
  unfold slhChainStepThen
  simp only [List.append_assoc, List.cons_append, List.nil_append]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_dup _ _ s hStk)]
  -- `toBE4 = [push 4, OP_NUM2BIN] ++ emitReverseN 4`
  have hBE4 := runOps_toBE 4 (by omega) hashAddr
    (.vBigint hashAddr :: .vBigint steps :: .vBytes sigElem :: rest)
    { s with stack := .vBigint hashAddr :: .vBigint hashAddr :: .vBigint steps :: .vBytes sigElem :: rest }
    rfl
  rw [show ∀ (xs : List StackOp),
      StackOp.push (.bigint 4) :: StackOp.opcode "OP_NUM2BIN" :: (emitReverseN 4 ++ xs) =
      ([StackOp.push (.bigint 4), StackOp.opcode "OP_NUM2BIN"] ++ emitReverseN 4) ++ xs from fun _ => rfl]
  refine runOps_append_optMatch hBE4 (fun h4 _ => ?_)
  dsimp only
  rw [runOps_cons_step (fun _ _ h => by cases h)
    (step_fromAlt (.vBytes prefix18) altRest
      { s with stack := .vBytes h4 :: .vBigint hashAddr :: .vBigint steps :: .vBytes sigElem :: rest }
      hAlt)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_op_dup _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 3 (.vBytes sigElem) _ rfl)]
  dsimp only [List.eraseIdx]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
  have hPick : ((.vBytes (prefix18 ++ h4 ++ sigElem) :: .vBigint hashAddr :: .vBigint steps :: rest) : List Value)[pkSeedPadDepth]? =
      some (.vBytes psp) := by
    cases hD1 : pkSeedPadDepth with
    | zero => omega
    | succ d1 =>
      cases d1 with
      | zero => omega
      | succ d2 =>
        cases d2 with
        | zero => omega
        | succ d3 =>
            have hEq : d3 = pkSeedPadDepth - 3 := by omega
            subst hEq; simpa using hPsp
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_pickStruct pkSeedPadDepth (.vBytes psp) _ hPick)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_sha256 _ _ _ rfl)]
  have hCat : psp ++ (prefix18 ++ h4 ++ sigElem) = psp ++ (prefix18 ++ h4) ++ sigElem := by
    apply ba_eq_of_toList_eq; simp [ba_toList_append, List.append_assoc]
  rw [hCat]
  have hRestAlt : ({ s with
      stack := .vBytes (sha256 (psp ++ (prefix18 ++ h4) ++ sigElem)) :: .vBigint hashAddr :: .vBigint steps :: rest,
      altstack := .vBytes prefix18 :: altRest } : StackState) =
      { s with stack := .vBytes (sha256 (psp ++ (prefix18 ++ h4) ++ sigElem)) :: .vBigint hashAddr :: .vBigint steps :: rest } := by
    cases s; simp only at hAlt; subst hAlt; rfl
  rw [hRestAlt]
  unfold tHash?
  dsimp only
  by_cases hLt : n < 32
  · simp only [hLt, ↓reduceIte, List.cons_append, List.nil_append]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat n) _)]
    by_cases hLe : n ≤ (sha256 (psp ++ (prefix18 ++ h4) ++ sigElem)).size
    · simp only [hLe, ↓reduceIte]
      rw [runOps_cons_step (fun _ _ h => by cases h)
        (step_split_ok (sha256 (psp ++ (prefix18 ++ h4) ++ sigElem)) n
          (.vBigint hashAddr :: .vBigint steps :: rest) _ rfl hLe)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_rot _ _ _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_1sub _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_rot _ _ _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_1add _ _ _ rfl)]
      rw [Stack.Eval.runOps_nil]
      rfl
    · simp only [hLe, ↓reduceIte]
      obtain ⟨e, he⟩ := step_split_err (sha256 (psp ++ (prefix18 ++ h4) ++ sigElem)) n
        (.vBigint hashAddr :: .vBigint steps :: rest)
        { s with stack := .vBigint (Int.ofNat n) :: .vBytes (sha256 (psp ++ (prefix18 ++ h4) ++ sigElem)) ::
            .vBigint hashAddr :: .vBigint steps :: rest }
        rfl (by omega)
      rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
      exact ⟨e, rfl⟩
  · simp only [hLt, ↓reduceIte, List.nil_append]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_rot _ _ _ _ _ rfl)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_1sub _ _ _ rfl)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_rot _ _ _ _ _ rfl)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_1add _ _ _ rfl)]
    rw [Stack.Eval.runOps_nil]
    rfl

private theorem slhChainLoop_go_eq (body : List StackOp) :
    ∀ (i : Nat) (acc : List StackOp),
      slhChainLoop.go ([.over, .opcode "OP_0NOTEQUAL", .ifOp body none] : List StackOp) i acc =
        acc ++ (List.replicate (15 - i) ([.over, .opcode "OP_0NOTEQUAL", .ifOp body none] : List StackOp)).flatten := by
  intro i
  induction hRem : (15 - i) generalizing i with
  | zero =>
      intro acc
      unfold slhChainLoop.go
      have hGe : i ≥ 15 := by omega
      simp [hGe]
  | succ k ih =>
      intro acc
      unfold slhChainLoop.go
      have hNotGe : ¬(i ≥ 15) := by omega
      simp only [hNotGe, ↓reduceIte]
      rw [ih (i + 1) (by omega)]
      simp [List.replicate_succ, List.append_assoc]

private theorem runOps_slhChainStep_if (n pkSeedPadDepth : Nat) (psp prefix18 sigElem : ByteArray)
    (steps hashAddr : Int) (rest altRest : List Value) (s : StackState)
    (hStk : s.stack = .vBigint hashAddr :: .vBigint steps :: .vBytes sigElem :: rest)
    (hAlt : s.altstack = .vBytes prefix18 :: altRest)
    (hPspGe : 3 ≤ pkSeedPadDepth)
    (hPsp : rest[pkSeedPadDepth - 3]? = some (.vBytes psp)) :
    RunOptMatch (runOps [.over, .opcode "OP_0NOTEQUAL", .ifOp (slhChainStepThen n pkSeedPadDepth) none] s)
      (if steps != 0 then
         (num2binBE? hashAddr 4).bind (fun h4 =>
           (tHash? psp (prefix18 ++ h4) sigElem n).map (fun sig' => (sig', steps - 1, hashAddr + 1)))
       else some (sigElem, steps, hashAddr))
      (fun r => { s with stack := .vBigint r.2.2 :: .vBigint r.2.1 :: .vBytes r.1 :: rest }) := by
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_over _ _ _ s hStk)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_0notequal steps _ _ rfl)]
  rw [runOps_cons_ifOp_bool _ _ _ (decide (steps ≠ 0)) _ _ rfl]
  by_cases hNz : steps = 0
  · subst hNz
    simp only [ne_eq, not_true_eq_false, decide_false, bne_self_eq_false, Bool.false_eq_true,
      ↓reduceIte, Stack.Eval.runOps_nil, RunOptMatch]
  · have hBne : (steps != 0) = true := bne_iff_ne.mpr hNz
    simp only [ne_eq, hNz, not_false_eq_true, decide_true, ↓reduceIte, hBne, List.append_nil]
    have hStep := runOps_slhChainStepThen n pkSeedPadDepth psp prefix18 sigElem steps hashAddr
      rest altRest { s with stack := .vBigint hashAddr :: .vBigint steps :: .vBytes sigElem :: rest }
      rfl hAlt hPspGe hPsp
    cases hBE : num2binBE? hashAddr 4 with
    | none =>
        simp only [hBE, Option.bind_none, RunOptMatch] at hStep ⊢
        exact hStep
    | some h4 =>
        simp only [hBE, Option.bind_some] at hStep ⊢
        cases hT : tHash? psp (prefix18 ++ h4) sigElem n with
        | none =>
            simp only [hT, Option.map_none, RunOptMatch] at hStep ⊢
            exact hStep
        | some sig' =>
            simp only [hT, Option.map_some, RunOptMatch] at hStep ⊢
            exact hStep

private theorem runOps_slhChainLoop_rep (n pkSeedPadDepth : Nat) (psp prefix18 : ByteArray)
    (rest altRest : List Value)
    (hPspGe : 3 ≤ pkSeedPadDepth)
    (hPsp : rest[pkSeedPadDepth - 3]? = some (.vBytes psp)) :
    ∀ (k : Nat) (sigElem : ByteArray) (steps hashAddr : Int) (s : StackState),
      s.stack = .vBigint hashAddr :: .vBigint steps :: .vBytes sigElem :: rest →
      s.altstack = .vBytes prefix18 :: altRest →
      RunOptMatch
        (runOps (List.replicate k ([.over, .opcode "OP_0NOTEQUAL", .ifOp (slhChainStepThen n pkSeedPadDepth) none] : List StackOp)).flatten s)
        (evalChainLoop? psp prefix18 n k sigElem steps hashAddr)
        (fun r => { s with stack := .vBigint r.2.2 :: .vBigint r.2.1 :: .vBytes r.1 :: rest })
  | 0, sigElem, steps, hashAddr, s, hStk, _ => by
      simp only [List.replicate_zero, List.flatten_nil, Stack.Eval.runOps_nil, evalChainLoop?, RunOptMatch]
      cases s; simp only at hStk; subst hStk; rfl
  | k + 1, sigElem, steps, hashAddr, s, hStk, hAlt => by
      simp only [List.replicate_succ, List.flatten_cons]
      have hOne := runOps_slhChainStep_if n pkSeedPadDepth psp prefix18 sigElem steps hashAddr
        rest altRest s hStk hAlt hPspGe hPsp
      have hBind := runOps_append_optMatch hOne (fun r _ =>
        show RunOptMatch _ _ (fun (r' : ByteArray × Int × Int) =>
          { s with stack := .vBigint r'.2.2 :: .vBigint r'.2.1 :: .vBytes r'.1 :: rest }) from
        runOps_slhChainLoop_rep n pkSeedPadDepth psp prefix18 rest altRest hPspGe hPsp
          k r.1 r.2.1 r.2.2
          { s with stack := .vBigint r.2.2 :: .vBigint r.2.1 :: .vBytes r.1 :: rest }
          rfl hAlt)
      have hOptEq :
          ((if steps != 0 then
              (num2binBE? hashAddr 4).bind (fun h4 =>
                (tHash? psp (prefix18 ++ h4) sigElem n).map (fun sig' => (sig', steps - 1, hashAddr + 1)))
            else some (sigElem, steps, hashAddr)).bind
            (fun r => evalChainLoop? psp prefix18 n k r.1 r.2.1 r.2.2)) =
          evalChainLoop? psp prefix18 n (k + 1) sigElem steps hashAddr := by
        conv => rhs; unfold evalChainLoop?
        by_cases hNz : steps = 0
        · subst hNz
          simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, Option.bind_some]
        · have hBne : (steps != 0) = true := bne_iff_ne.mpr hNz
          simp only [hBne, ↓reduceIte]
          cases hBE : num2binBE? hashAddr 4 with
          | none => simp
          | some h4 =>
              simp only [Option.bind_some]
              cases hT : tHash? psp (prefix18 ++ h4) sigElem n with
              | none => simp
              | some sig' => simp
      rw [hOptEq] at hBind
      exact hBind

theorem runOps_slhChainLoop (n pkSeedPadDepth : Nat) (psp prefix18 sigElem : ByteArray)
    (steps hashAddr : Int) (rest altRest : List Value) (s : StackState)
    (hStk : s.stack = .vBigint hashAddr :: .vBigint steps :: .vBytes sigElem :: rest)
    (hAlt : s.altstack = .vBytes prefix18 :: altRest)
    (hPspGe : 3 ≤ pkSeedPadDepth)
    (hPsp : rest[pkSeedPadDepth - 3]? = some (.vBytes psp)) :
    RunOptMatch (runOps (slhChainLoop n pkSeedPadDepth) s)
      (evalChainLoop? psp prefix18 n 15 sigElem steps hashAddr)
      (fun r => { s with stack := .vBigint r.2.2 :: .vBigint r.2.1 :: .vBytes r.1 :: rest }) := by
  unfold slhChainLoop
  rw [slhChainLoop_go_eq, List.nil_append]
  exact runOps_slhChainLoop_rep n pkSeedPadDepth psp prefix18 rest altRest hPspGe hPsp
    15 sigElem steps hashAddr s hStk hAlt

theorem runOps_emitSLHOneChain (n layer chainIdx : Nat)
    (psp ta8 kp4 sig : ByteArray) (csum digit : Int) (endptVal : Value) (endptAcc : ByteArray)
    (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBigint digit :: endptVal :: .vBigint csum :: .vBytes sig ::
              .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest)
    (hEndpt : asBytes? endptVal = some endptAcc) :
    RunOptMatch (runOps (emitSLHOneChain n layer chainIdx 6 5 4) s)
      (evalOneChain? psp ta8 kp4 n layer chainIdx sig csum endptAcc digit)
      (fun r => { s with stack := .vBytes r.2.2 :: .vBigint r.2.1 :: .vBytes r.1 ::
                  .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }) := by
  unfold emitSLHOneChain
  simp only [List.append_assoc, List.cons_append, List.nil_append]
  -- Stage 1: steps = 15 - digit
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 15 s)]
  rw [runOps_cons_step (fun _ _ h => by cases h)
    (step_swap (.vBigint 15) (.vBigint digit)
      (endptVal :: .vBigint csum :: .vBytes sig :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest)
      _ (by simp [hStk]))]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_sub _ _ _ _ rfl)]
  -- Stage 2: save steps, endptVal, csum to alt
  dsimp only
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_op_dup _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
  dsimp only
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
  dsimp only
  -- Stage 3: split n-byte sigElem off sig
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat n) _)]
  dsimp only
  unfold evalOneChain?
  dsimp only
  by_cases hLe : n ≤ sig.size
  · simp only [hLe, ↓reduceIte]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok sig n _ _ rfl hLe)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
    dsimp only
    -- Stage 4: hashAddr = 15 - steps
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_op_dup _ _ _ rfl)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 15 _)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_sub _ _ _ _ rfl)]
    dsimp only
    -- Stage 5: build prefix18, save to alt
    rw [Stack.Eval.runOps_append]
    rw [runOps_emitBuildADRS18 layer SLH_WOTS_HASH chainIdx 4 (.depth 3) ta8 kp4
      { s with
        stack := .vBigint (15 - (15 - digit)) :: .vBigint (15 - digit) ::
          .vBytes (sig.extract 0 n) :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
        altstack := .vBytes (sig.extract n sig.size) :: .vBigint csum :: endptVal ::
          .vBigint (15 - digit) :: s.altstack }
      rfl rfl]
    dsimp only
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
    -- Stage 6: 15-step chain loop
    rw [Stack.Eval.runOps_append]
    have hLoop := runOps_slhChainLoop n 5 psp (buildAdrs18Bytes layer ta8 SLH_WOTS_HASH kp4 chainIdx)
      (sig.extract 0 n) (15 - digit) (15 - (15 - digit))
      (.vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest)
      (.vBytes (sig.extract n sig.size) :: .vBigint csum :: endptVal :: .vBigint (15 - digit) :: s.altstack)
      { s with
        stack := .vBigint (15 - (15 - digit)) :: .vBigint (15 - digit) ::
          .vBytes (sig.extract 0 n) :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
        altstack := .vBytes (buildAdrs18Bytes layer ta8 SLH_WOTS_HASH kp4 chainIdx) ::
          .vBytes (sig.extract n sig.size) :: .vBigint csum :: endptVal ::
          .vBigint (15 - digit) :: s.altstack }
      rfl rfl (by omega) rfl
    rw [show SLH_WOTS_HASH = adrsWotsHash from rfl] at hLoop ⊢
    rw [show (6 - 1 : Nat) = 5 from rfl]
    cases hEv : evalChainLoop? psp (buildAdrs18Bytes layer ta8 adrsWotsHash kp4 chainIdx) n 15
        (sig.extract 0 n) (15 - digit) (15 - (15 - digit)) with
    | none =>
        simp only [hEv, RunOptMatch] at hLoop ⊢
        obtain ⟨e, he⟩ := hLoop
        rw [he]; exact ⟨e, rfl⟩
    | some triple =>
        rcases triple with ⟨endpt, stFin, haFin⟩
        simp only [hEv, RunOptMatch] at hLoop ⊢
        rw [hLoop]; dsimp only
        -- Stage 7-10: cleanup, restore alt, csumAdd, endptCat
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
        dsimp only
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
        dsimp only
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_rot _ _ _ _ _ rfl)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_add _ _ _ _ rfl)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 3 (.vBytes endpt) _ rfl)]
        dsimp only [List.eraseIdx]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat_asBytes endptVal (.vBytes endpt) endptAcc endpt _ _ rfl hEndpt rfl)]
        rw [Stack.Eval.runOps_nil]
        dsimp only
        rw [Int.add_comm (15 - digit) csum]
  · simp only [hLe, ↓reduceIte]
    obtain ⟨e, he⟩ := step_split_err sig n _
      { s with
        stack := .vBigint (Int.ofNat n) :: .vBytes sig :: .vBigint (15 - digit) ::
          .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
        altstack := .vBigint csum :: endptVal :: .vBigint (15 - digit) :: s.altstack }
      rfl (by omega)
    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
    exact ⟨e, rfl⟩

theorem runOps_emitWotsByteBlock (n layer byteIdx : Nat)
    (psp ta8 kp4 sig : ByteArray) (csum : Int) (endptVal : Value) (endptAcc msgRem : ByteArray)
    (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes msgRem :: endptVal :: .vBigint csum :: .vBytes sig ::
              .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest)
    (hEndpt : asBytes? endptVal = some endptAcc) :
    RunOptMatch (runOps (emitWotsByteBlock n layer byteIdx) s)
      (evalWotsByteBlock? psp ta8 kp4 n layer byteIdx sig csum endptAcc msgRem)
      (fun r =>
        let stkBase := .vBytes r.2.2.1 :: .vBigint r.2.1 :: .vBytes r.1 ::
          .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest
        { s with stack := if byteIdx + 1 < n then .vBytes r.2.2.2 :: stkBase else stkBase }) := by
  unfold emitWotsByteBlock evalWotsByteBlock?
  by_cases hNotLast : byteIdx + 1 < n
  · simp only [hNotLast, decide_true, ↓reduceIte, List.append_assoc, List.cons_append, List.nil_append]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 1 s)]
    by_cases h1Le : 1 ≤ msgRem.size
    · simp only [h1Le, ↓reduceIte]
      rw [runOps_cons_step (fun _ _ h => by cases h)
        (step_split_ok msgRem 1
          (endptVal :: .vBigint csum :: .vBytes sig :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest)
          _ (by simp [hStk]) h1Le)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 0 _)]
      dsimp only
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 1 _)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_num2bin_ok 0 1 _ _ _ rfl num2binEncode?_zero_one)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
      dsimp only
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_bin2num _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_op_dup _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 16 _)]
      dsimp only
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_div _ 16 _ _ rfl (by decide))]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 16 _)]
      dsimp only
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_mod _ 16 _ _ rfl (by decide))]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
      dsimp only
      rw [Stack.Eval.runOps_append]
      have hC1 := runOps_emitSLHOneChain n layer (byteIdx * 2) psp ta8 kp4 sig csum
        (Int.tdiv (decodeMinimalLE (msgRem.extract 0 1 ++ ByteArray.mk #[0])) 16)
        endptVal endptAcc rest
        { s with
          stack := .vBigint (Int.tdiv (decodeMinimalLE (msgRem.extract 0 1 ++ ByteArray.mk #[0])) 16) ::
            endptVal :: .vBigint csum :: .vBytes sig :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
          altstack := .vBytes (msgRem.extract 1 msgRem.size) ::
            .vBigint (Int.tmod (decodeMinimalLE (msgRem.extract 0 1 ++ ByteArray.mk #[0])) 16) :: s.altstack }
        rfl hEndpt
      cases h1 : evalOneChain? psp ta8 kp4 n layer (byteIdx * 2) sig csum endptAcc
          (Int.tdiv (decodeMinimalLE (msgRem.extract 0 1 ++ ByteArray.mk #[0])) 16) with
      | none =>
          simp only [h1, RunOptMatch] at hC1 ⊢
          obtain ⟨e, he⟩ := hC1; rw [he]; exact ⟨e, rfl⟩
      | some r1 =>
          rcases r1 with ⟨sig1, csum1, acc1⟩
          simp only [h1, RunOptMatch] at hC1 ⊢
          rw [hC1]; dsimp only
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
          rw [Stack.Eval.runOps_append]
          have hC2 := runOps_emitSLHOneChain n layer (byteIdx * 2 + 1) psp ta8 kp4 sig1 csum1
            (Int.tmod (decodeMinimalLE (msgRem.extract 0 1 ++ ByteArray.mk #[0])) 16)
            (.vBytes acc1) acc1 rest
            { s with
              stack := .vBigint (Int.tmod (decodeMinimalLE (msgRem.extract 0 1 ++ ByteArray.mk #[0])) 16) ::
                .vBytes acc1 :: .vBigint csum1 :: .vBytes sig1 ::
                .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
              altstack := .vBytes (msgRem.extract 1 msgRem.size) :: s.altstack }
            rfl rfl
          cases h2 : evalOneChain? psp ta8 kp4 n layer (byteIdx * 2 + 1) sig1 csum1 acc1
              (Int.tmod (decodeMinimalLE (msgRem.extract 0 1 ++ ByteArray.mk #[0])) 16) with
          | none =>
              simp only [h2, RunOptMatch] at hC2 ⊢
              obtain ⟨e, he⟩ := hC2; rw [he]; exact ⟨e, rfl⟩
          | some r2 =>
              rcases r2 with ⟨sig2, csum2, acc2⟩
              simp only [h2, RunOptMatch] at hC2 ⊢
              rw [hC2]; dsimp only
              rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
              rw [Stack.Eval.runOps_nil]
    · simp only [h1Le, ↓reduceIte]
      obtain ⟨e, he⟩ := step_split_err msgRem 1 _
        { s with stack := .vBigint 1 :: .vBytes msgRem :: endptVal :: .vBigint csum :: .vBytes sig ::
            .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }
        rfl (by omega)
      rw [show ({ s with stack := .vBigint 1 :: s.stack } : StackState) =
          { s with stack := .vBigint 1 :: .vBytes msgRem :: endptVal :: .vBigint csum :: .vBytes sig ::
              .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest } by rw [hStk]]
      rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
      exact ⟨e, rfl⟩
  · simp only [hNotLast, decide_false, Bool.false_eq_true, ↓reduceIte, List.append_assoc, List.cons_append, List.nil_append]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 0 s)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 1 _)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_num2bin_ok 0 1 _ _ _ rfl num2binEncode?_zero_one)]
    dsimp only
    rw [runOps_cons_step (fun _ _ h => by cases h)
      (step_cat msgRem (ByteArray.mk #[0])
        (endptVal :: .vBigint csum :: .vBytes sig :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest)
        _ (by simp [hStk]))]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_bin2num _ _ _ rfl)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_op_dup _ _ _ rfl)]
    dsimp only
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 16 _)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_div _ 16 _ _ rfl (by decide))]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
    dsimp only
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 16 _)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_mod _ 16 _ _ rfl (by decide))]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
    dsimp only
    rw [Stack.Eval.runOps_append]
    have hC1 := runOps_emitSLHOneChain n layer (byteIdx * 2) psp ta8 kp4 sig csum
      (Int.tdiv (decodeMinimalLE (msgRem ++ ByteArray.mk #[0])) 16)
      endptVal endptAcc rest
      { s with
        stack := .vBigint (Int.tdiv (decodeMinimalLE (msgRem ++ ByteArray.mk #[0])) 16) ::
          endptVal :: .vBigint csum :: .vBytes sig :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
        altstack := .vBigint (Int.tmod (decodeMinimalLE (msgRem ++ ByteArray.mk #[0])) 16) :: s.altstack }
      rfl hEndpt
    cases h1 : evalOneChain? psp ta8 kp4 n layer (byteIdx * 2) sig csum endptAcc
        (Int.tdiv (decodeMinimalLE (msgRem ++ ByteArray.mk #[0])) 16) with
    | none =>
        simp only [h1, RunOptMatch] at hC1 ⊢
        obtain ⟨e, he⟩ := hC1; rw [he]; exact ⟨e, rfl⟩
    | some r1 =>
        rcases r1 with ⟨sig1, csum1, acc1⟩
        simp only [h1, RunOptMatch] at hC1 ⊢
        rw [hC1]; dsimp only
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
        have hC2 := runOps_emitSLHOneChain n layer (byteIdx * 2 + 1) psp ta8 kp4 sig1 csum1
          (Int.tmod (decodeMinimalLE (msgRem ++ ByteArray.mk #[0])) 16)
          (.vBytes acc1) acc1 rest
          { s with
            stack := .vBigint (Int.tmod (decodeMinimalLE (msgRem ++ ByteArray.mk #[0])) 16) ::
              .vBytes acc1 :: .vBigint csum1 :: .vBytes sig1 ::
              .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }
          rfl rfl
        cases h2 : evalOneChain? psp ta8 kp4 n layer (byteIdx * 2 + 1) sig1 csum1 acc1
            (Int.tmod (decodeMinimalLE (msgRem ++ ByteArray.mk #[0])) 16) with
        | none =>
            simp only [h2, RunOptMatch, List.append_nil] at hC2 ⊢
            obtain ⟨e, he⟩ := hC2; rw [he]; exact ⟨e, rfl⟩
        | some r2 =>
            rcases r2 with ⟨sig2, csum2, acc2⟩
            simp only [h2, RunOptMatch, List.append_nil] at hC2 ⊢
            rw [hC2]

private theorem emitWotsAllBytes_go_append (n layer : Nat) :
    ∀ (i : Nat) (acc : List StackOp),
      emitWotsAllBytes.go n layer i acc = acc ++ emitWotsAllBytes.go n layer i [] := by
  intro i
  induction hRem : (n - i) generalizing i with
  | zero =>
      intro acc
      unfold emitWotsAllBytes.go
      have hGe : i ≥ n := by omega
      simp [hGe]
  | succ k ih =>
      intro acc
      unfold emitWotsAllBytes.go
      have hNotGe : ¬(i ≥ n) := by omega
      simp only [hNotGe, ↓reduceIte, List.nil_append]
      rw [ih (i + 1) (by omega) (acc ++ emitWotsByteBlock n layer i),
          ih (i + 1) (by omega) (emitWotsByteBlock n layer i), List.append_assoc]

private theorem runOps_emitWotsAllBytes_go (n layer : Nat) (psp ta8 kp4 : ByteArray)
    (rest : List Value) :
    ∀ (rem i : Nat), n - i = rem → 0 < rem →
    ∀ (sig : ByteArray) (csum : Int) (endptVal : Value) (endptAcc msgRem : ByteArray) (s : StackState),
      s.stack = .vBytes msgRem :: endptVal :: .vBigint csum :: .vBytes sig ::
                .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest →
      asBytes? endptVal = some endptAcc →
      RunOptMatch (runOps (emitWotsAllBytes.go n layer i []) s)
        (evalWotsAllBytes? psp ta8 kp4 n layer i sig csum endptAcc msgRem)
        (fun r => { s with stack := .vBytes r.2.2 :: .vBigint r.2.1 :: .vBytes r.1 ::
                    .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest })
  | 0, _, _, hPos, _, _, _, _, _, _, _, _ => by omega
  | 1, i, hRem, _, sig, csum, endptVal, endptAcc, msgRem, s, hStk, hEndpt => by
      have hNotGe : ¬(i ≥ n) := by omega
      have hLast : ¬(i + 1 < n) := by omega
      have hNextGe : i + 1 ≥ n := by omega
      unfold emitWotsAllBytes.go evalWotsAllBytes?
      simp only [hNotGe, ↓reduceIte, List.nil_append]
      rw [emitWotsAllBytes_go_append]
      unfold emitWotsAllBytes.go
      simp only [hNextGe, ↓reduceIte, List.append_nil]
      have hBlk := runOps_emitWotsByteBlock n layer i psp ta8 kp4 sig csum endptVal endptAcc msgRem rest s hStk hEndpt
      simp only [hLast, ↓reduceIte] at hBlk
      cases hEv : evalWotsByteBlock? psp ta8 kp4 n layer i sig csum endptAcc msgRem with
      | none =>
          simp only [hEv, RunOptMatch] at hBlk ⊢; exact hBlk
      | some r =>
          rcases r with ⟨sig', csum', acc', msgRem'⟩
          simp only [hEv, RunOptMatch] at hBlk ⊢
          unfold evalWotsAllBytes?
          simp only [hNextGe, ↓reduceIte]
          exact hBlk
  | k + 2, i, hRem, _, sig, csum, endptVal, endptAcc, msgRem, s, hStk, hEndpt => by
      have hNotGe : ¬(i ≥ n) := by omega
      have hNotLast : i + 1 < n := by omega
      unfold emitWotsAllBytes.go evalWotsAllBytes?
      simp only [hNotGe, ↓reduceIte, List.nil_append]
      rw [emitWotsAllBytes_go_append]
      have hBlk := runOps_emitWotsByteBlock n layer i psp ta8 kp4 sig csum endptVal endptAcc msgRem rest s hStk hEndpt
      simp only [hNotLast, ↓reduceIte] at hBlk
      cases hEv : evalWotsByteBlock? psp ta8 kp4 n layer i sig csum endptAcc msgRem with
      | none =>
          simp only [hEv, RunOptMatch] at hBlk ⊢
          rw [Stack.Eval.runOps_append]
          obtain ⟨e, he⟩ := hBlk; rw [he]; exact ⟨e, rfl⟩
      | some r =>
          rcases r with ⟨sig', csum', acc', msgRem'⟩
          simp only [hEv, RunOptMatch] at hBlk ⊢
          rw [Stack.Eval.runOps_append, hBlk]
          exact runOps_emitWotsAllBytes_go n layer psp ta8 kp4 rest (k + 1) (i + 1) (by omega) (by omega)
            sig' csum' (.vBytes acc') acc' msgRem' _ rfl rfl

private theorem emitWotsChecksumChains_go_append (n layer len1 len2 : Nat) :
    ∀ (ci : Nat) (acc : List StackOp),
      emitWotsChecksumChains.go n layer len1 len2 ci acc =
        acc ++ emitWotsChecksumChains.go n layer len1 len2 ci [] := by
  intro ci
  induction hRem : (len2 - ci) generalizing ci with
  | zero =>
      intro acc
      unfold emitWotsChecksumChains.go
      have hGe : ci ≥ len2 := by omega
      simp [hGe]
  | succ k ih =>
      intro acc
      unfold emitWotsChecksumChains.go
      have hNotGe : ¬(ci ≥ len2) := by omega
      simp only [hNotGe, ↓reduceIte, List.nil_append, List.append_assoc]
      rw [ih (ci + 1) (by omega)]
      conv => rhs; rw [ih (ci + 1) (by omega)]
      simp only [List.append_assoc]

private theorem runOps_emitWotsChecksumChains_go (n layer len1 len2 : Nat) (psp ta8 kp4 : ByteArray)
    (rest altRest : List Value) :
    ∀ (rem ci : Nat), len2 - ci = rem →
    ∀ (sig acc : ByteArray) (digits : List Int) (s : StackState),
      digits.length = rem →
      s.stack = .vBytes acc :: .vBytes sig :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest →
      s.altstack = digits.map Value.vBigint ++ altRest →
      RunOptMatch (runOps (emitWotsChecksumChains.go n layer len1 len2 ci []) s)
        (evalWotsChecksumChains? psp ta8 kp4 n layer len1 len2 ci sig acc digits)
        (fun r => { s with
          stack := .vBytes r.2 :: .vBytes r.1 :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
          altstack := altRest })
  | 0, ci, hRem, sig, acc, digits, s, hLen, hStk, hAlt => by
      have hGe : ci ≥ len2 := by omega
      cases digits with
      | cons _ _ => simp at hLen
      | nil =>
          unfold emitWotsChecksumChains.go evalWotsChecksumChains?
          simp only [hGe, ↓reduceIte, Stack.Eval.runOps_nil, RunOptMatch]
          cases s; simp only [List.map_nil, List.nil_append] at hStk hAlt; subst hStk hAlt; rfl
  | k + 1, ci, hRem, sig, acc, digits, s, hLen, hStk, hAlt => by
      have hNotGe : ¬(ci ≥ len2) := by omega
      cases digits with
      | nil => simp at hLen
      | cons d ds =>
          unfold emitWotsChecksumChains.go evalWotsChecksumChains?
          simp only [hNotGe, ↓reduceIte, List.nil_append]
          rw [emitWotsChecksumChains_go_append]
          simp only [List.append_assoc, List.cons_append, List.nil_append]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ s hStk)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 0 _)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h)
            (step_fromAlt (.vBigint d) (ds.map Value.vBigint ++ altRest) _ (by simp [hAlt]))]
          dsimp only
          rw [Stack.Eval.runOps_append]
          have hCh := runOps_emitSLHOneChain n layer (len1 + ci) psp ta8 kp4 sig 0 d (.vBytes acc) acc rest
            { s with
              stack := .vBigint d :: .vBytes acc :: .vBigint 0 :: .vBytes sig ::
                .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
              altstack := ds.map Value.vBigint ++ altRest }
            rfl rfl
          cases h1 : evalOneChain? psp ta8 kp4 n layer (len1 + ci) sig 0 acc d with
          | none =>
              simp only [h1, RunOptMatch] at hCh ⊢
              obtain ⟨e, he⟩ := hCh; rw [he]; exact ⟨e, rfl⟩
          | some r1 =>
              rcases r1 with ⟨sig', csum', acc'⟩
              simp only [h1, RunOptMatch] at hCh ⊢
              rw [hCh]; dsimp only
              rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
              rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
              exact runOps_emitWotsChecksumChains_go n layer len1 len2 psp ta8 kp4 rest altRest
                k (ci + 1) (by omega) sig' acc' ds _ (by simpa using hLen) rfl rfl

theorem runOps_emitSLHWotsAll (p : Stack.SlhDsa.Params) (pA : SlhDsaParams) (layer : Nat)
    (hn : p.n = pA.n) (hl1 : p.len1 = pA.len1) (hl2 : p.len2 = pA.len2)
    (hnPos : 0 < p.n) (hl2Eq : p.len2 = 3)
    (psp ta8 kp4 wotsSig msg : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes msg :: .vBytes wotsSig :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest) :
    RunOptMatch (runOps (emitSLHWotsAll p layer) s)
      (evalWotsAll? pA layer psp ta8 kp4 wotsSig msg)
      (fun wpk => { s with stack := .vBytes wpk :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }) := by
  unfold emitSLHWotsAll evalWotsAll?
  simp only [List.append_assoc, List.cons_append, List.nil_append]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ s hStk)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 0 _)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_op0 _)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 3 (.vBytes msg) _ rfl)]
  dsimp only [List.eraseIdx]
  rw [Stack.Eval.runOps_append]
  unfold emitWotsAllBytes
  have hBytes := runOps_emitWotsAllBytes_go p.n layer psp ta8 kp4 rest p.n 0 (by omega) hnPos
    wotsSig 0 (.vBigint 0) ByteArray.empty msg
    { s with stack := .vBytes msg :: .vBigint 0 :: .vBigint 0 :: .vBytes wotsSig ::
        .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }
    rfl rfl
  rw [← hn]
  cases hEv1 : evalWotsAllBytes? psp ta8 kp4 p.n layer 0 wotsSig 0 ByteArray.empty msg with
  | none =>
      simp only [hEv1, RunOptMatch] at hBytes ⊢
      obtain ⟨e, he⟩ := hBytes; rw [he]; exact ⟨e, rfl⟩
  | some r1 =>
      rcases r1 with ⟨sigRest, totalCsum, endptAcc⟩
      simp only [hEv1, RunOptMatch] at hBytes ⊢
      rw [hBytes]; dsimp only
      -- checksumDigits
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_op_dup _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 16 _)]
      dsimp only
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_mod _ 16 _ _ rfl (by decide))]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_op_dup _ _ _ rfl)]
      dsimp only
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 16 _)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_div _ 16 _ _ rfl (by decide))]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 16 _)]
      dsimp only
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_mod _ 16 _ _ rfl (by decide))]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 256 _)]
      dsimp only
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_div _ 256 _ _ rfl (by decide))]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 16 _)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_mod _ 16 _ _ rfl (by decide))]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
      dsimp only
      -- csChains
      rw [Stack.Eval.runOps_append]
      unfold emitWotsChecksumChains
      let d0 : Int := Int.tmod (Int.tdiv totalCsum 256) 16
      let d1 : Int := Int.tmod (Int.tdiv totalCsum 16) 16
      let d2 : Int := Int.tmod totalCsum 16
      have hCs := runOps_emitWotsChecksumChains_go p.n layer p.len1 p.len2 psp ta8 kp4 rest s.altstack
        3 0 (by omega) sigRest endptAcc [d0, d1, d2]
        { s with
          stack := .vBytes endptAcc :: .vBytes sigRest :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
          altstack := .vBigint d0 :: .vBigint d1 :: .vBigint d2 :: s.altstack }
        rfl rfl rfl
      rw [← hl1, ← hl2]
      cases hEv2 : evalWotsChecksumChains? psp ta8 kp4 p.n layer p.len1 p.len2 0 sigRest endptAcc [d0, d1, d2] with
      | none =>
          simp only [hEv2, RunOptMatch] at hCs ⊢
          obtain ⟨e, he⟩ := hCs; rw [he]; exact ⟨e, rfl⟩
      | some r2 =>
          rcases r2 with ⟨sigFin, endptFinal⟩
          simp only [hEv2, RunOptMatch] at hCs ⊢
          rw [hCs]; dsimp only
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
          rw [Stack.Eval.runOps_append]
          rw [runOps_emitBuildADRS_zero layer SLH_WOTS_PK 0 2 (.depth 1) ta8 kp4 _ rfl rfl]
          dsimp only
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
          exact runOps_emitSLHT_raw p.n 4 psp
            (buildAdrsBytes layer ta8 adrsWotsPk kp4 0 (natToBE 0 4)) endptFinal
            (.vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest) _ rfl (by omega) rfl

/-! ## §5. Merkle Authentication Path (`merkleAuthHashOps` .. `emitSLHMerkle`) -/

private theorem pow2_int_ne_zero (k : Nat) : ((1 <<< k : Nat) : Int) ≠ 0 := by
  have h : 1 <<< k = 2 ^ k := by simp [Nat.shiftLeft_eq]
  rw [h]
  have hPos : 0 < 2 ^ k := Nat.two_pow_pos k
  omega

theorem runOps_merkleAuthHashOps (n layer j : Nat)
    (psp ta8 kp4 authRest children : ByteArray) (leafIdx : Int)
    (rest altRest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes children :: .vBytes authRest ::
              .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest)
    (hAlt : s.altstack = .vBigint leafIdx :: altRest) :
    RunOptMatch (runOps (merkleAuthHashOps n layer j) s)
      ((num2binBE? (Int.tdiv leafIdx (1 <<< (j + 1))) 4).bind (fun h4 =>
        tHash? psp (buildAdrsBytes layer ta8 adrsTree (natToBE 0 4) (j + 1) h4) children n))
      (fun node' => { s with stack := .vBytes node' :: .vBytes authRest ::
                        .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }) := by
  unfold merkleAuthHashOps
  simp only [Nat.succ_pos, ↓reduceIte, List.append_assoc, List.cons_append, List.nil_append]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ s hAlt)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_op_dup _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint ((1 <<< (j + 1) : Nat) : Int) _)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_div _ _ _ _ rfl (pow2_int_ne_zero (j + 1)))]
  dsimp only
  have hRestS : ({ s with
      stack := .vBigint (Int.tdiv leafIdx ((1 <<< (j + 1) : Nat) : Int)) :: s.stack,
      altstack := .vBigint leafIdx :: altRest } : StackState) =
      { s with stack := .vBigint (Int.tdiv leafIdx ((1 <<< (j + 1) : Nat) : Int)) :: s.stack } := by
    cases s; simp only at hAlt; subst hAlt; rfl
  rw [hRestS]
  rw [show ∀ (xs : List StackOp),
      StackOp.push (.bigint 4) :: StackOp.opcode "OP_NUM2BIN" :: (emitReverseN 4 ++ xs) =
      ([StackOp.push (.bigint 4), StackOp.opcode "OP_NUM2BIN"] ++ emitReverseN 4) ++ xs from fun _ => rfl]
  have hBE4 := runOps_toBE 4 (by omega) (Int.tdiv leafIdx ((1 <<< (j + 1) : Nat) : Int)) s.stack
    { s with stack := .vBigint (Int.tdiv leafIdx ((1 <<< (j + 1) : Nat) : Int)) :: s.stack } rfl
  refine runOps_append_optMatch hBE4 (fun h4 _ => ?_)
  dsimp only
  rw [Stack.Eval.runOps_append]
  rw [runOps_emitBuildADRS_stack layer SLH_TREE (j + 1) 4 .zero ta8 (natToBE 0 4) h4
    (.vBytes children :: .vBytes authRest :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest)
    _ (by simp [hStk]) rfl rfl]
  dsimp only
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
  exact runOps_emitSLHT_raw n 5 psp
    (buildAdrsBytes layer ta8 adrsTree (natToBE 0 4) (j + 1) h4) children
    (.vBytes authRest :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest) _ rfl (by omega) rfl

theorem runOps_merkleStep (n layer j : Nat)
    (psp ta8 kp4 authPath node : ByteArray) (leafIdx : Int)
    (rest altRest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes node :: .vBytes authPath ::
              .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest)
    (hAlt : s.altstack = .vBigint leafIdx :: altRest) :
    RunOptMatch (runOps (merkleStep n layer j) s)
      (evalMerkleStep? psp ta8 n layer j leafIdx authPath node)
      (fun r => { s with stack := .vBytes r.2 :: .vBytes r.1 ::
                  .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }) := by
  unfold merkleStep evalMerkleStep?
  simp only [List.append_assoc, List.cons_append, List.nil_append]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ s hStk)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat n) _)]
  by_cases hLe : n ≤ authPath.size
  · simp only [hLe, ↓reduceIte]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok authPath n _ _ rfl hLe)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
    dsimp only
    rw [runOps_cons_step (fun _ _ h => by cases h)
      (step_fromAlt (.vBigint leafIdx) altRest
        { s with
          stack := .vBytes node :: .vBytes (authPath.extract 0 n) ::
            .vBytes (authPath.extract n authPath.size) :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }
        hAlt)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_op_dup _ _ _ rfl)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
    let bit := Int.tmod (if j > 0 then Int.tdiv leafIdx ((1 <<< j : Nat) : Int) else leafIdx) 2
    have hBitOps :
        runOps ((if j > 0 then [.push (.bigint ((1 <<< j : Nat) : Int)), .opcode "OP_DIV"] else []) ++
                [.push (.bigint 2), .opcode "OP_MOD"])
          { s with
            stack := .vBigint leafIdx :: .vBytes node :: .vBytes (authPath.extract 0 n) ::
              .vBytes (authPath.extract n authPath.size) :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
            altstack := .vBigint leafIdx :: altRest } =
        .ok { s with
            stack := .vBigint bit :: .vBytes node :: .vBytes (authPath.extract 0 n) ::
              .vBytes (authPath.extract n authPath.size) :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
            altstack := .vBigint leafIdx :: altRest } := by
      by_cases hj : j > 0
      · simp only [hj, ↓reduceIte, bit, List.cons_append, List.nil_append]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint ((1 <<< j : Nat) : Int) _)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_div _ _ _ _ rfl (pow2_int_ne_zero j))]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 2 _)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_mod _ 2 _ _ rfl (by decide))]
        rw [Stack.Eval.runOps_nil]
      · simp only [hj, ↓reduceIte, bit, List.nil_append]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 2 _)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_mod _ 2 _ _ rfl (by decide))]
        rw [Stack.Eval.runOps_nil]
    rw [show ∀ (xs : List StackOp),
        ((if j > 0 then [StackOp.push (.bigint ((1 <<< j : Nat) : Int)), StackOp.opcode "OP_DIV"] else []) ++
          (StackOp.push (.bigint 2) :: StackOp.opcode "OP_MOD" :: xs)) =
        ((if j > 0 then [StackOp.push (.bigint ((1 <<< j : Nat) : Int)), StackOp.opcode "OP_DIV"] else []) ++
         [StackOp.push (.bigint 2), StackOp.opcode "OP_MOD"]) ++ xs from fun _ => by simp]
    rw [Stack.Eval.runOps_append, hBitOps]
    dsimp only
    rw [runOps_cons_ifOp_int _ _ _ bit _ _ rfl]
    have hRestAlt : ({ s with
        stack := .vBytes node :: .vBytes (authPath.extract 0 n) ::
          .vBytes (authPath.extract n authPath.size) :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
        altstack := .vBigint leafIdx :: altRest } : StackState) =
        { s with stack := .vBytes node :: .vBytes (authPath.extract 0 n) ::
          .vBytes (authPath.extract n authPath.size) :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest } := by
      cases s; simp only at hAlt; subst hAlt; rfl
    rw [hRestAlt]
    by_cases hBit : bit = 0
    · have hBit' : Int.tmod (if j > 0 then Int.tdiv leafIdx ((1 <<< j : Nat) : Int) else leafIdx) 2 = 0 := hBit
      simp only [hBit, hBit', ne_eq, not_true_eq_false, ↓reduceIte, List.append_nil]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
      have hHash := runOps_merkleAuthHashOps n layer j psp ta8 kp4 (authPath.extract n authPath.size)
        (node ++ authPath.extract 0 n) leafIdx rest altRest
        { s with stack := .vBytes (node ++ authPath.extract 0 n) :: .vBytes (authPath.extract n authPath.size) ::
            .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }
        rfl hAlt
      cases hBE : num2binBE? (Int.tdiv leafIdx (1 <<< (j + 1))) 4 with
      | none =>
          simp only [hBE, Option.bind_none, RunOptMatch] at hHash ⊢
          exact hHash
      | some h4 =>
          simp only [hBE, Option.bind_some] at hHash ⊢
          cases hT : tHash? psp (buildAdrsBytes layer ta8 adrsTree (natToBE 0 4) (j + 1) h4)
              (node ++ authPath.extract 0 n) n with
          | none =>
              simp only [hT, RunOptMatch] at hHash ⊢; exact hHash
          | some node' =>
              simp only [hT, RunOptMatch] at hHash ⊢; exact hHash
    · have hBit' : Int.tmod (if j > 0 then Int.tdiv leafIdx ((1 <<< j : Nat) : Int) else leafIdx) 2 ≠ 0 := hBit
      simp only [hBit, hBit', ne_eq, not_false_eq_true, ↓reduceIte, List.append_nil]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
      have hHash := runOps_merkleAuthHashOps n layer j psp ta8 kp4 (authPath.extract n authPath.size)
        (authPath.extract 0 n ++ node) leafIdx rest altRest
        { s with stack := .vBytes (authPath.extract 0 n ++ node) :: .vBytes (authPath.extract n authPath.size) ::
            .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }
        rfl hAlt
      cases hBE : num2binBE? (Int.tdiv leafIdx (1 <<< (j + 1))) 4 with
      | none =>
          simp only [hBE, Option.bind_none, RunOptMatch] at hHash ⊢
          exact hHash
      | some h4 =>
          simp only [hBE, Option.bind_some] at hHash ⊢
          cases hT : tHash? psp (buildAdrsBytes layer ta8 adrsTree (natToBE 0 4) (j + 1) h4)
              (authPath.extract 0 n ++ node) n with
          | none =>
              simp only [hT, RunOptMatch] at hHash ⊢; exact hHash
          | some node' =>
              simp only [hT, RunOptMatch] at hHash ⊢; exact hHash
  · simp only [hLe, ↓reduceIte]
    obtain ⟨e, he⟩ := step_split_err authPath n _
      { s with
        stack := .vBigint (Int.ofNat n) :: .vBytes authPath ::
          .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
        altstack := .vBytes node :: s.altstack }
      rfl (by omega)
    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
    exact ⟨e, rfl⟩

private theorem mergeSteps_append (layer n hp : Nat) :
    ∀ (j : Nat) (acc : List StackOp),
      emitSLHMerkle.mergeSteps layer n hp j acc =
        acc ++ emitSLHMerkle.mergeSteps layer n hp j [] := by
  intro j
  induction hRem : (hp - j) generalizing j with
  | zero =>
      intro acc; unfold emitSLHMerkle.mergeSteps
      have hGe : j ≥ hp := by omega
      simp [hGe]
  | succ k ih =>
      intro acc; unfold emitSLHMerkle.mergeSteps
      have hNotGe : ¬(j ≥ hp) := by omega
      simp only [hNotGe, ↓reduceIte, List.nil_append]
      rw [ih (j + 1) (by omega) (acc ++ merkleStep n layer j),
          ih (j + 1) (by omega) (merkleStep n layer j), List.append_assoc]

private theorem runOps_mergeSteps (layer n hp : Nat) (psp ta8 kp4 : ByteArray) (leafIdx : Int)
    (rest altRest : List Value) :
    ∀ (rem j : Nat), hp - j = rem →
    ∀ (authPath node : ByteArray) (s : StackState),
      s.stack = .vBytes node :: .vBytes authPath :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest →
      s.altstack = .vBigint leafIdx :: altRest →
      RunOptMatch (runOps (emitSLHMerkle.mergeSteps layer n hp j []) s)
        (evalMerkleClimb? psp ta8 n layer hp leafIdx j authPath node)
        (fun r => { s with stack := .vBytes r.2 :: .vBytes r.1 ::
                    .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest })
  | 0, j, hRem, authPath, node, s, hStk, _ => by
      have hGe : j ≥ hp := by omega
      unfold emitSLHMerkle.mergeSteps evalMerkleClimb?
      simp only [hGe, ↓reduceIte, Stack.Eval.runOps_nil, RunOptMatch]
      cases s; simp only at hStk; subst hStk; rfl
  | k + 1, j, hRem, authPath, node, s, hStk, hAlt => by
      have hNotGe : ¬(j ≥ hp) := by omega
      unfold emitSLHMerkle.mergeSteps evalMerkleClimb?
      simp only [hNotGe, ↓reduceIte, List.nil_append]
      rw [mergeSteps_append]
      have hStep := runOps_merkleStep n layer j psp ta8 kp4 authPath node leafIdx rest altRest s hStk hAlt
      cases hEv : evalMerkleStep? psp ta8 n layer j leafIdx authPath node with
      | none =>
          simp only [hEv, RunOptMatch] at hStep ⊢
          rw [Stack.Eval.runOps_append]
          obtain ⟨e, he⟩ := hStep; rw [he]; exact ⟨e, rfl⟩
      | some r =>
          rcases r with ⟨authRest, node'⟩
          simp only [hEv, RunOptMatch] at hStep ⊢
          rw [Stack.Eval.runOps_append, hStep]
          exact runOps_mergeSteps layer n hp psp ta8 kp4 leafIdx rest altRest k (j + 1) (by omega) authRest node' _ rfl hAlt

theorem runOps_emitSLHMerkle (p : Stack.SlhDsa.Params) (pA : SlhDsaParams) (layer : Nat)
    (hn : p.n = pA.n) (hhp : p.hp = pA.hp)
    (psp ta8 kp4 authPath node : ByteArray) (leafIdx : Int) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes node :: .vBytes authPath :: .vBigint leafIdx ::
              .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest) :
    RunOptMatch (runOps (emitSLHMerkle p layer) s)
      (evalMerkle? pA layer psp ta8 leafIdx authPath node)
      (fun root => { s with stack := .vBytes root :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }) := by
  unfold emitSLHMerkle evalMerkle?
  simp only [List.append_assoc, List.cons_append, List.nil_append]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_roll 2 (.vBigint leafIdx) s (by simp [hStk]))]
  simp only [hStk, List.eraseIdx]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
  rw [Stack.Eval.runOps_append]
  have hClimb := runOps_mergeSteps layer p.n p.hp psp ta8 kp4 leafIdx rest s.altstack
    p.hp 0 (by omega) authPath node
    { s with
      stack := .vBytes node :: .vBytes authPath :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
      altstack := .vBigint leafIdx :: s.altstack }
    rfl rfl
  rw [← hn, ← hhp]
  cases hEv : evalMerkleClimb? psp ta8 p.n layer p.hp leafIdx 0 authPath node with
  | none =>
      simp only [hEv, Option.map_none, RunOptMatch] at hClimb ⊢
      obtain ⟨e, he⟩ := hClimb; rw [he]; exact ⟨e, rfl⟩
  | some r =>
      rcases r with ⟨authFin, root⟩
      simp only [hEv, Option.map_some, RunOptMatch] at hClimb ⊢
      rw [hClimb]; dsimp only
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
      rw [Stack.Eval.runOps_nil]

/-! ## §6. FORS Verification (`forsExtractIdx` .. `emitSLHFors`) -/

theorem runOps_forsExtractIdx (a i : Nat) (md : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes md :: rest) :
    RunOptMatch (runOps (forsExtractIdx a i) s)
      (evalForsExtractIdx? a i md)
      (fun idx => { s with stack := .vBigint idx :: rest }) := by
  unfold forsExtractIdx evalForsExtractIdx?
  dsimp only
  -- Step 1: stripPrefix
  have hStrip :
      RunOptMatch
        (runOps (if i * a / 8 > 0 then [.push (.bigint (Int.ofNat (i * a / 8))), .opcode "OP_SPLIT", .opcode "OP_NIP"] else []) s)
        (if i * a / 8 > 0 then
           if i * a / 8 ≤ md.size then some (md.extract (i * a / 8) md.size) else none
         else some md)
        (fun md1 => { s with stack := .vBytes md1 :: rest }) := by
    by_cases hbs : i * a / 8 > 0
    · simp only [hbs, ↓reduceIte]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat (i * a / 8)) s)]
      by_cases hLe : i * a / 8 ≤ md.size
      · simp only [hLe, ↓reduceIte]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok md (i * a / 8) rest _ (by simp [hStk]) hLe)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_op_nip _ _ _ _ rfl)]
        rw [Stack.Eval.runOps_nil]; rfl
      · simp only [hLe, ↓reduceIte]
        obtain ⟨e, he⟩ := step_split_err md (i * a / 8) rest
          { s with stack := .vBigint (Int.ofNat (i * a / 8)) :: .vBytes md :: rest } rfl (by omega)
        rw [show ({ s with stack := .vBigint (Int.ofNat (i * a / 8)) :: s.stack } : StackState) =
            { s with stack := .vBigint (Int.ofNat (i * a / 8)) :: .vBytes md :: rest } by rw [hStk]]
        rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
        exact ⟨e, rfl⟩
    · simp only [hbs, ↓reduceIte, Stack.Eval.runOps_nil, RunOptMatch]
      cases s; simp only at hStk; subst hStk; rfl
  simp only [List.append_assoc]
  cases hEv1 : (if i * a / 8 > 0 then
      if i * a / 8 ≤ md.size then some (md.extract (i * a / 8) md.size) else none
    else some md) with
  | none =>
      simp only [hEv1, RunOptMatch] at hStrip ⊢
      rw [Stack.Eval.runOps_append]
      obtain ⟨e, he⟩ := hStrip; rw [he]; exact ⟨e, rfl⟩
  | some md1 =>
      simp only [hEv1, RunOptMatch] at hStrip ⊢
      rw [Stack.Eval.runOps_append, hStrip]
      dsimp only
      simp only [List.cons_append, List.nil_append]
      -- Step 2: takeBytes
      let take := (i * a % 8 + a + 7) / 8
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat take) _)]
      by_cases hTLe : take ≤ md1.size
      · simp only [hTLe, ↓reduceIte, take]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok md1 take rest _ rfl hTLe)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
        -- Step 3: reverseTake
        have hSzChunk : (md1.extract 0 take).size = take := extract_size_le md1 0 take hTLe (Nat.zero_le _)
        have hRev : runOps (if take > 1 then emitReverseN take else [])
            { s with stack := .vBytes (md1.extract 0 take) :: rest } =
            .ok { s with stack := .vBytes (if take > 1 then reverseBytes (md1.extract 0 take) else md1.extract 0 take) :: rest } := by
          by_cases hGt : take > 1
          · simp only [hGt, ↓reduceIte]
            rw [runOps_emitReverseN take (md1.extract 0 take) rest _ hSzChunk rfl]
            simp [hGt]
          · simp only [hGt, ↓reduceIte, Stack.Eval.runOps_nil]
        rw [Stack.Eval.runOps_append, hRev]
        dsimp only
        -- Step 4: unsignedConv
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 0 _)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 1 _)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_num2bin_ok 0 1 _ _ _ rfl num2binEncode?_zero_one)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_bin2num _ _ _ rfl)]
        -- Step 5: shiftOps + modOps
        let chunkRev := if take > 1 then reverseBytes (md1.extract 0 take) else md1.extract 0 take
        let raw := decodeMinimalLE (chunkRev ++ ByteArray.mk #[0])
        let rightShift : Int := Int.ofNat (take * 8) - Int.ofNat (i * a % 8) - Int.ofNat a
        have hShift :
            runOps (if rightShift > 0 then [.push (.bigint ((1 <<< rightShift.toNat : Nat) : Int)), .opcode "OP_DIV"] else [])
              { s with stack := .vBigint raw :: rest } =
            .ok { s with stack := .vBigint (if rightShift > 0 then Int.tdiv raw ((1 <<< rightShift.toNat : Nat) : Int) else raw) :: rest } := by
          by_cases hRs : rightShift > 0
          · simp only [hRs, ↓reduceIte]
            rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint ((1 <<< rightShift.toNat : Nat) : Int) _)]
            rw [runOps_cons_step (fun _ _ h => by cases h) (step_div _ _ _ _ rfl (pow2_int_ne_zero _))]
            rw [Stack.Eval.runOps_nil]
          · simp only [hRs, ↓reduceIte, Stack.Eval.runOps_nil]
        rw [Stack.Eval.runOps_append, hShift]
        dsimp only
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (1 <<< a) _)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_mod _ _ _ _ rfl (pow2_int_ne_zero a))]
        rw [Stack.Eval.runOps_nil]
      · simp only [hTLe, ↓reduceIte, take]
        obtain ⟨e, he⟩ := step_split_err md1 take rest
          { s with stack := .vBigint (Int.ofNat take) :: .vBytes md1 :: rest } rfl (by omega)
        rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
        exact ⟨e, rfl⟩

theorem runOps_forsLeafHashOps (n a i : Nat)
    (psp ta8 kp4 sigRest sk : ByteArray) (idx : Int) (rest altRest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes sk :: .vBytes sigRest :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest)
    (hAlt : s.altstack = .vBigint idx :: altRest) :
    RunOptMatch (runOps (forsLeafHashOps n a i) s)
      ((num2binBE? (if i > 0 then idx + Int.ofNat (i * (1 <<< a)) else idx) 4).bind (fun h4 =>
        tHash? psp (buildAdrsBytes 0 ta8 adrsForsTree kp4 0 h4) sk n))
      (fun leaf => { s with stack := .vBytes leaf :: .vBytes sigRest ::
                      .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }) := by
  unfold forsLeafHashOps
  simp only [List.append_assoc, List.cons_append, List.nil_append]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ s hAlt)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_op_dup _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
  have hRestAlt : ({ s with
      stack := .vBigint idx :: s.stack,
      altstack := .vBigint idx :: altRest } : StackState) =
      { s with stack := .vBigint idx :: s.stack } := by
    cases s; simp only at hAlt; subst hAlt; rfl
  rw [hRestAlt]
  have hAdd :
      runOps (if i > 0 then [.push (.bigint (Int.ofNat (i * (1 <<< a)))), .opcode "OP_ADD"] else [])
        { s with stack := .vBigint idx :: s.stack } =
      .ok { s with stack := .vBigint (if i > 0 then idx + Int.ofNat (i * (1 <<< a)) else idx) :: s.stack } := by
    by_cases hi : i > 0
    · simp only [hi, ↓reduceIte]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint _ _)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_add _ _ _ _ rfl)]
      rw [Stack.Eval.runOps_nil]
    · simp only [hi, ↓reduceIte, Stack.Eval.runOps_nil]
  rw [Stack.Eval.runOps_append, hAdd]
  dsimp only
  rw [show ∀ (xs : List StackOp),
      StackOp.push (.bigint 4) :: StackOp.opcode "OP_NUM2BIN" :: (emitReverseN 4 ++ xs) =
      ([StackOp.push (.bigint 4), StackOp.opcode "OP_NUM2BIN"] ++ emitReverseN 4) ++ xs from fun _ => rfl]
  have hBE4 := runOps_toBE 4 (by omega)
    (if i > 0 then idx + Int.ofNat (i * (1 <<< a)) else idx) s.stack
    { s with stack := .vBigint (if i > 0 then idx + Int.ofNat (i * (1 <<< a)) else idx) :: s.stack } rfl
  refine runOps_append_optMatch hBE4 (fun h4 _ => ?_)
  dsimp only
  rw [Stack.Eval.runOps_append]
  rw [runOps_emitBuildADRS_stack 0 SLH_FORS_TREE 0 4 (.depth 3) ta8 kp4 h4
    (.vBytes sk :: .vBytes sigRest :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest)
    _ (by simp [hStk]) rfl rfl]
  dsimp only
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
  exact runOps_emitSLHT_raw n 5 psp
    (buildAdrsBytes 0 ta8 adrsForsTree kp4 0 h4) sk
    (.vBytes sigRest :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest) _ rfl (by omega) rfl

theorem runOps_forsAuthHashOps (n a i j : Nat)
    (psp ta8 kp4 sigRest children : ByteArray) (idx : Int) (rest altRest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes children :: .vBytes sigRest :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest)
    (hAlt : s.altstack = .vBigint idx :: altRest) :
    RunOptMatch (runOps (forsAuthHashOps n a i j) s)
      (let base := i * (1 <<< (a - j - 1))
       let hv := Int.tdiv idx (1 <<< (j + 1))
       let hv2 := if base > 0 then hv + Int.ofNat base else hv
       (num2binBE? hv2 4).bind (fun h4 =>
         tHash? psp (buildAdrsBytes 0 ta8 adrsForsTree kp4 (j + 1) h4) children n))
      (fun node' => { s with stack := .vBytes node' :: .vBytes sigRest ::
                       .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }) := by
  unfold forsAuthHashOps
  simp only [Nat.succ_pos, ↓reduceIte, List.append_assoc, List.cons_append, List.nil_append]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ s hAlt)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_op_dup _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint ((1 <<< (j + 1) : Nat) : Int) _)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_div _ _ _ _ rfl (pow2_int_ne_zero (j + 1)))]
  dsimp only
  have hRestAlt : ({ s with
      stack := .vBigint (Int.tdiv idx ((1 <<< (j + 1) : Nat) : Int)) :: s.stack,
      altstack := .vBigint idx :: altRest } : StackState) =
      { s with stack := .vBigint (Int.tdiv idx ((1 <<< (j + 1) : Nat) : Int)) :: s.stack } := by
    cases s; simp only at hAlt; subst hAlt; rfl
  rw [hRestAlt]
  let base := i * (1 <<< (a - j - 1))
  let hv := Int.tdiv idx ((1 <<< (j + 1) : Nat) : Int)
  have hAdd :
      runOps (if base > 0 then [.push (.bigint (Int.ofNat base)), .opcode "OP_ADD"] else [])
        { s with stack := .vBigint hv :: s.stack } =
      .ok { s with stack := .vBigint (if base > 0 then hv + Int.ofNat base else hv) :: s.stack } := by
    by_cases hb : base > 0
    · simp only [hb, ↓reduceIte]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint _ _)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_add _ _ _ _ rfl)]
      rw [Stack.Eval.runOps_nil]
    · simp only [hb, ↓reduceIte, Stack.Eval.runOps_nil]
  rw [Stack.Eval.runOps_append, hAdd]
  dsimp only
  rw [show ∀ (xs : List StackOp),
      StackOp.push (.bigint 4) :: StackOp.opcode "OP_NUM2BIN" :: (emitReverseN 4 ++ xs) =
      ([StackOp.push (.bigint 4), StackOp.opcode "OP_NUM2BIN"] ++ emitReverseN 4) ++ xs from fun _ => rfl]
  have hBE4 := runOps_toBE 4 (by omega)
    (if base > 0 then hv + Int.ofNat base else hv) s.stack
    { s with stack := .vBigint (if base > 0 then hv + Int.ofNat base else hv) :: s.stack } rfl
  refine runOps_append_optMatch hBE4 (fun h4 _ => ?_)
  dsimp only
  rw [Stack.Eval.runOps_append]
  rw [runOps_emitBuildADRS_stack 0 SLH_FORS_TREE (j + 1) 4 (.depth 3) ta8 kp4 h4
    (.vBytes children :: .vBytes sigRest :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest)
    _ (by simp [hStk]) rfl rfl]
  dsimp only
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
  exact runOps_emitSLHT_raw n 5 psp
    (buildAdrsBytes 0 ta8 adrsForsTree kp4 (j + 1) h4) children
    (.vBytes sigRest :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest) _ rfl (by omega) rfl

theorem runOps_forsAuthStep (n a i j : Nat)
    (psp ta8 kp4 sigRem node : ByteArray) (idx : Int) (rest altRest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes node :: .vBytes sigRem :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest)
    (hAlt : s.altstack = .vBigint idx :: altRest) :
    RunOptMatch (runOps (Stack.SlhDsa.forsAuthStep n a i j) s)
      (evalForsAuthStep? psp ta8 kp4 n a i j idx sigRem node)
      (fun r => { s with stack := .vBytes r.2 :: .vBytes r.1 ::
                  .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }) := by
  unfold Stack.SlhDsa.forsAuthStep evalForsAuthStep?
  simp only [List.append_assoc, List.cons_append, List.nil_append]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ s hStk)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat n) _)]
  by_cases hLe : n ≤ sigRem.size
  · simp only [hLe, ↓reduceIte]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_split_ok sigRem n _ _ rfl hLe)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
    dsimp only
    rw [runOps_cons_step (fun _ _ h => by cases h)
      (step_fromAlt (.vBigint idx) altRest
        { s with
          stack := .vBytes node :: .vBytes (sigRem.extract 0 n) ::
            .vBytes (sigRem.extract n sigRem.size) :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }
        hAlt)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_op_dup _ _ _ rfl)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
    let bit := Int.tmod (if j > 0 then Int.tdiv idx ((1 <<< j : Nat) : Int) else idx) 2
    have hBitOps :
        runOps ((if j > 0 then [.push (.bigint ((1 <<< j : Nat) : Int)), .opcode "OP_DIV"] else []) ++
                [.push (.bigint 2), .opcode "OP_MOD"])
          { s with
            stack := .vBigint idx :: .vBytes node :: .vBytes (sigRem.extract 0 n) ::
              .vBytes (sigRem.extract n sigRem.size) :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
            altstack := .vBigint idx :: altRest } =
        .ok { s with
            stack := .vBigint bit :: .vBytes node :: .vBytes (sigRem.extract 0 n) ::
              .vBytes (sigRem.extract n sigRem.size) :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
            altstack := .vBigint idx :: altRest } := by
      by_cases hj : j > 0
      · simp only [hj, ↓reduceIte, bit, List.cons_append, List.nil_append]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint ((1 <<< j : Nat) : Int) _)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_div _ _ _ _ rfl (pow2_int_ne_zero j))]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 2 _)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_mod _ 2 _ _ rfl (by decide))]
        rw [Stack.Eval.runOps_nil]
      · simp only [hj, ↓reduceIte, bit, List.nil_append]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint 2 _)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_mod _ 2 _ _ rfl (by decide))]
        rw [Stack.Eval.runOps_nil]
    rw [show ∀ (xs : List StackOp),
        ((if j > 0 then [StackOp.push (.bigint ((1 <<< j : Nat) : Int)), StackOp.opcode "OP_DIV"] else []) ++
          (StackOp.push (.bigint 2) :: StackOp.opcode "OP_MOD" :: xs)) =
        ((if j > 0 then [StackOp.push (.bigint ((1 <<< j : Nat) : Int)), StackOp.opcode "OP_DIV"] else []) ++
         [StackOp.push (.bigint 2), StackOp.opcode "OP_MOD"]) ++ xs from fun _ => by simp]
    rw [Stack.Eval.runOps_append, hBitOps]
    dsimp only
    rw [runOps_cons_ifOp_int _ _ _ bit _ _ rfl]
    have hRestAlt : ({ s with
        stack := .vBytes node :: .vBytes (sigRem.extract 0 n) ::
          .vBytes (sigRem.extract n sigRem.size) :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
        altstack := .vBigint idx :: altRest } : StackState) =
        { s with stack := .vBytes node :: .vBytes (sigRem.extract 0 n) ::
          .vBytes (sigRem.extract n sigRem.size) :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest } := by
      cases s; simp only at hAlt; subst hAlt; rfl
    rw [hRestAlt]
    by_cases hBit : bit = 0
    · have hBit' : Int.tmod (if j > 0 then Int.tdiv idx ((1 <<< j : Nat) : Int) else idx) 2 = 0 := hBit
      simp only [hBit, hBit', ne_eq, not_true_eq_false, ↓reduceIte, List.append_nil]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
      have hHash := runOps_forsAuthHashOps n a i j psp ta8 kp4 (sigRem.extract n sigRem.size)
        (node ++ sigRem.extract 0 n) idx rest altRest
        { s with stack := .vBytes (node ++ sigRem.extract 0 n) :: .vBytes (sigRem.extract n sigRem.size) ::
            .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }
        rfl hAlt
      dsimp only at hHash ⊢
      cases hBE : num2binBE? (if i * (1 <<< (a - j - 1)) > 0 then Int.tdiv idx (1 <<< (j + 1)) + Int.ofNat (i * (1 <<< (a - j - 1))) else Int.tdiv idx (1 <<< (j + 1))) 4 with
      | none =>
          simp only [hBE, Option.bind_none, RunOptMatch] at hHash ⊢; exact hHash
      | some h4 =>
          simp only [hBE, Option.bind_some] at hHash ⊢
          cases hT : tHash? psp (buildAdrsBytes 0 ta8 adrsForsTree kp4 (j + 1) h4)
              (node ++ sigRem.extract 0 n) n with
          | none => simp only [hT, RunOptMatch] at hHash ⊢; exact hHash
          | some node' => simp only [hT, RunOptMatch] at hHash ⊢; exact hHash
    · have hBit' : Int.tmod (if j > 0 then Int.tdiv idx ((1 <<< j : Nat) : Int) else idx) 2 ≠ 0 := hBit
      simp only [hBit, hBit', ne_eq, not_false_eq_true, ↓reduceIte, List.append_nil]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
      have hHash := runOps_forsAuthHashOps n a i j psp ta8 kp4 (sigRem.extract n sigRem.size)
        (sigRem.extract 0 n ++ node) idx rest altRest
        { s with stack := .vBytes (sigRem.extract 0 n ++ node) :: .vBytes (sigRem.extract n sigRem.size) ::
            .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }
        rfl hAlt
      dsimp only at hHash ⊢
      cases hBE : num2binBE? (if i * (1 <<< (a - j - 1)) > 0 then Int.tdiv idx (1 <<< (j + 1)) + Int.ofNat (i * (1 <<< (a - j - 1))) else Int.tdiv idx (1 <<< (j + 1))) 4 with
      | none =>
          simp only [hBE, Option.bind_none, RunOptMatch] at hHash ⊢; exact hHash
      | some h4 =>
          simp only [hBE, Option.bind_some] at hHash ⊢
          cases hT : tHash? psp (buildAdrsBytes 0 ta8 adrsForsTree kp4 (j + 1) h4)
              (sigRem.extract 0 n ++ node) n with
          | none => simp only [hT, RunOptMatch] at hHash ⊢; exact hHash
          | some node' => simp only [hT, RunOptMatch] at hHash ⊢; exact hHash
  · simp only [hLe, ↓reduceIte]
    obtain ⟨e, he⟩ := step_split_err sigRem n _
      { s with
        stack := .vBigint (Int.ofNat n) :: .vBytes sigRem ::
          .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
        altstack := .vBytes node :: s.altstack }
      rfl (by omega)
    rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
    exact ⟨e, rfl⟩

private theorem forsAuthSteps_append (n a i : Nat) :
    ∀ (j : Nat) (acc : List StackOp),
      forsTree.authSteps n a i j acc = acc ++ forsTree.authSteps n a i j [] := by
  intro j
  induction hRem : (a - j) generalizing j with
  | zero =>
      intro acc; unfold forsTree.authSteps
      have hGe : j ≥ a := by omega
      simp [hGe]
  | succ k ih =>
      intro acc; unfold forsTree.authSteps
      have hNotGe : ¬(j ≥ a) := by omega
      simp only [hNotGe, ↓reduceIte, List.nil_append]
      rw [ih (j + 1) (by omega) (acc ++ Stack.SlhDsa.forsAuthStep n a i j),
          ih (j + 1) (by omega) (Stack.SlhDsa.forsAuthStep n a i j), List.append_assoc]

private theorem runOps_forsAuthSteps (n a i : Nat) (psp ta8 kp4 : ByteArray) (idx : Int)
    (rest altRest : List Value) :
    ∀ (rem j : Nat), a - j = rem →
    ∀ (sigRem node : ByteArray) (s : StackState),
      s.stack = .vBytes node :: .vBytes sigRem :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest →
      s.altstack = .vBigint idx :: altRest →
      RunOptMatch (runOps (forsTree.authSteps n a i j []) s)
        (evalForsAuthClimb? psp ta8 kp4 n a i idx j sigRem node)
        (fun r => { s with stack := .vBytes r.2 :: .vBytes r.1 ::
                    .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest })
  | 0, j, hRem, sigRem, node, s, hStk, _ => by
      have hGe : j ≥ a := by omega
      unfold forsTree.authSteps evalForsAuthClimb?
      simp only [hGe, ↓reduceIte, Stack.Eval.runOps_nil, RunOptMatch]
      cases s; simp only at hStk; subst hStk; rfl
  | k + 1, j, hRem, sigRem, node, s, hStk, hAlt => by
      have hNotGe : ¬(j ≥ a) := by omega
      unfold forsTree.authSteps evalForsAuthClimb?
      simp only [hNotGe, ↓reduceIte, List.nil_append]
      rw [forsAuthSteps_append]
      have hStep := runOps_forsAuthStep n a i j psp ta8 kp4 sigRem node idx rest altRest s hStk hAlt
      cases hEv : evalForsAuthStep? psp ta8 kp4 n a i j idx sigRem node with
      | none =>
          simp only [hEv, RunOptMatch] at hStep ⊢
          rw [Stack.Eval.runOps_append]
          obtain ⟨e, he⟩ := hStep; rw [he]; exact ⟨e, rfl⟩
      | some r =>
          rcases r with ⟨sigRest, node'⟩
          simp only [hEv, RunOptMatch] at hStep ⊢
          rw [Stack.Eval.runOps_append, hStep]
          exact runOps_forsAuthSteps n a i psp ta8 kp4 idx rest altRest k (j + 1) (by omega) sigRest node' _ rfl hAlt

theorem runOps_forsTree (n a i : Nat)
    (psp ta8 kp4 md forsSig : ByteArray) (rootAccVal : Value) (rootAcc : ByteArray)
    (rest altRest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes forsSig :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest)
    (hAlt : s.altstack = rootAccVal :: .vBytes md :: altRest)
    (hRootAcc : asBytes? rootAccVal = some rootAcc) :
    RunOptMatch (runOps (forsTree n a i) s)
      (evalForsTree? psp ta8 kp4 n a i md forsSig rootAcc)
      (fun r => { s with
        stack := .vBytes r.1 :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
        altstack := .vBytes r.2 :: .vBytes md :: altRest }) := by
  unfold forsTree evalForsTree?
  simp only [List.append_assoc, List.cons_append, List.nil_append]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ s hAlt)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_op_dup _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
  rw [Stack.Eval.runOps_append]
  have hIdx := runOps_forsExtractIdx a i md s.stack
    { s with stack := .vBytes md :: s.stack, altstack := rootAccVal :: .vBytes md :: altRest } rfl
  cases hEvIdx : evalForsExtractIdx? a i md with
  | none =>
      simp only [hEvIdx, RunOptMatch] at hIdx ⊢
      obtain ⟨e, he⟩ := hIdx; rw [he]; exact ⟨e, rfl⟩
  | some idx =>
      simp only [hEvIdx, RunOptMatch] at hIdx ⊢
      rw [hIdx]; dsimp only
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat n) _)]
      by_cases hLe : n ≤ forsSig.size
      · simp only [hLe, ↓reduceIte]
        rw [runOps_cons_step (fun _ _ h => by cases h)
          (step_split_ok forsSig n (.vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest) _ (by simp [hStk]) hLe)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
        dsimp only
        rw [Stack.Eval.runOps_append]
        have hLeaf := runOps_forsLeafHashOps n a i psp ta8 kp4 (forsSig.extract n forsSig.size)
          (forsSig.extract 0 n) idx rest (rootAccVal :: .vBytes md :: altRest)
          { s with
            stack := .vBytes (forsSig.extract 0 n) :: .vBytes (forsSig.extract n forsSig.size) ::
              .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
            altstack := .vBigint idx :: rootAccVal :: .vBytes md :: altRest }
          rfl rfl
        cases hBE : num2binBE? (if i > 0 then idx + Int.ofNat (i * (1 <<< a)) else idx) 4 with
        | none =>
            simp only [hBE, Option.bind_none, RunOptMatch] at hLeaf ⊢
            obtain ⟨e, he⟩ := hLeaf; rw [he]; exact ⟨e, rfl⟩
        | some h4 =>
            simp only [hBE, Option.bind_some] at hLeaf ⊢
            cases hT : tHash? psp (buildAdrsBytes 0 ta8 adrsForsTree kp4 0 h4) (forsSig.extract 0 n) n with
            | none =>
                simp only [hT, RunOptMatch] at hLeaf ⊢
                obtain ⟨e, he⟩ := hLeaf; rw [he]; exact ⟨e, rfl⟩
            | some leaf =>
                simp only [hT, RunOptMatch] at hLeaf ⊢
                rw [hLeaf]; dsimp only
                rw [Stack.Eval.runOps_append]
                have hWalk := runOps_forsAuthSteps n a i psp ta8 kp4 idx rest
                  (rootAccVal :: .vBytes md :: altRest) a 0 (by omega)
                  (forsSig.extract n forsSig.size) leaf
                  { s with
                    stack := .vBytes leaf :: .vBytes (forsSig.extract n forsSig.size) ::
                      .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
                    altstack := .vBigint idx :: rootAccVal :: .vBytes md :: altRest }
                  rfl rfl
                cases hW : evalForsAuthClimb? psp ta8 kp4 n a i idx 0 (forsSig.extract n forsSig.size) leaf with
                | none =>
                    simp only [hW, RunOptMatch] at hWalk ⊢
                    obtain ⟨e, he⟩ := hWalk; rw [he]; exact ⟨e, rfl⟩
                | some r =>
                    rcases r with ⟨sigRest, treeRoot⟩
                    simp only [hW, RunOptMatch] at hWalk ⊢
                    rw [hWalk]; dsimp only
                    rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
                    rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
                    rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
                    rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
                    rw [runOps_cons_step (fun _ _ h => by cases h)
                      (step_cat_asBytes rootAccVal (.vBytes treeRoot) rootAcc treeRoot _ _ rfl hRootAcc rfl)]
                    rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
                    rw [Stack.Eval.runOps_nil]
      · simp only [hLe, ↓reduceIte]
        obtain ⟨e, he⟩ := step_split_err forsSig n (.vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest)
          { s with
            stack := .vBigint (Int.ofNat n) :: .vBytes forsSig :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
            altstack := .vBigint idx :: rootAccVal :: .vBytes md :: altRest }
          rfl (by omega)
        have hStEq :
            { s with
              stack := .vBigint (Int.ofNat n) :: s.stack,
              altstack := .vBigint idx :: rootAccVal :: .vBytes md :: altRest } =
            { s with
              stack := .vBigint (Int.ofNat n) :: .vBytes forsSig :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
              altstack := .vBigint idx :: rootAccVal :: .vBytes md :: altRest } := by
          rw [hStk]
        rw [hStEq]
        rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
        exact ⟨e, rfl⟩

private theorem forsTrees_append (n a k : Nat) :
    ∀ (i : Nat) (acc : List StackOp),
      emitSLHFors.trees n a k i acc = acc ++ emitSLHFors.trees n a k i [] := by
  intro i
  induction hRem : (k - i) generalizing i with
  | zero =>
      intro acc; unfold emitSLHFors.trees
      have hGe : i ≥ k := by omega
      simp [hGe]
  | succ m ih =>
      intro acc; unfold emitSLHFors.trees
      have hNotGe : ¬(i ≥ k) := by omega
      simp only [hNotGe, ↓reduceIte, List.nil_append]
      rw [ih (i + 1) (by omega) (acc ++ forsTree n a i),
          ih (i + 1) (by omega) (forsTree n a i), List.append_assoc]

private theorem runOps_forsTrees (n a k : Nat) (psp ta8 kp4 md : ByteArray)
    (rest altRest : List Value) :
    ∀ (rem i : Nat), k - i = rem → 0 < rem →
    ∀ (forsSig : ByteArray) (rootAccVal : Value) (rootAcc : ByteArray) (s : StackState),
      s.stack = .vBytes forsSig :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest →
      s.altstack = rootAccVal :: .vBytes md :: altRest →
      asBytes? rootAccVal = some rootAcc →
      RunOptMatch (runOps (emitSLHFors.trees n a k i []) s)
        (evalForsTrees? psp ta8 kp4 n a k md i forsSig rootAcc)
        (fun r => { s with
          stack := .vBytes r.1 :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
          altstack := .vBytes r.2 :: .vBytes md :: altRest })
  | 0, _, _, hPos, _, _, _, _, _, _, _ => by omega
  | 1, i, hRem, _, forsSig, rootAccVal, rootAcc, s, hStk, hAlt, hRA => by
      have hNotGe : ¬(i ≥ k) := by omega
      have hNextGe : i + 1 ≥ k := by omega
      unfold emitSLHFors.trees evalForsTrees?
      simp only [hNotGe, ↓reduceIte, List.nil_append]
      rw [forsTrees_append]
      unfold emitSLHFors.trees
      simp only [hNextGe, ↓reduceIte, List.append_nil]
      have hTr := runOps_forsTree n a i psp ta8 kp4 md forsSig rootAccVal rootAcc rest altRest s hStk hAlt hRA
      cases hEv : evalForsTree? psp ta8 kp4 n a i md forsSig rootAcc with
      | none => simp only [hEv, RunOptMatch] at hTr ⊢; exact hTr
      | some r =>
          simp only [hEv, RunOptMatch] at hTr ⊢
          unfold evalForsTrees?
          simp only [hNextGe, ↓reduceIte]
          exact hTr
  | m + 2, i, hRem, _, forsSig, rootAccVal, rootAcc, s, hStk, hAlt, hRA => by
      have hNotGe : ¬(i ≥ k) := by omega
      unfold emitSLHFors.trees evalForsTrees?
      simp only [hNotGe, ↓reduceIte, List.nil_append]
      rw [forsTrees_append]
      have hTr := runOps_forsTree n a i psp ta8 kp4 md forsSig rootAccVal rootAcc rest altRest s hStk hAlt hRA
      cases hEv : evalForsTree? psp ta8 kp4 n a i md forsSig rootAcc with
      | none =>
          simp only [hEv, RunOptMatch] at hTr ⊢
          rw [Stack.Eval.runOps_append]
          obtain ⟨e, he⟩ := hTr; rw [he]; exact ⟨e, rfl⟩
      | some r =>
          rcases r with ⟨sigRest, rootAcc'⟩
          simp only [hEv, RunOptMatch] at hTr ⊢
          rw [Stack.Eval.runOps_append, hTr]
          exact runOps_forsTrees n a k psp ta8 kp4 md rest altRest (m + 1) (i + 1) (by omega) (by omega)
            sigRest (.vBytes rootAcc') rootAcc' _ rfl rfl rfl

theorem runOps_emitSLHFors (p : Stack.SlhDsa.Params) (pA : SlhDsaParams)
    (hn : p.n = pA.n) (ha : p.a = pA.a) (hk : p.k = pA.k) (hkPos : 0 < p.k)
    (psp ta8 kp4 forsSig md : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes md :: .vBytes forsSig :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest) :
    RunOptMatch (runOps (emitSLHFors p) s)
      (evalFors? pA psp ta8 kp4 forsSig md)
      (fun forsPk => { s with stack := .vBytes forsPk :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest }) := by
  unfold emitSLHFors evalFors?
  simp only [List.append_assoc, List.cons_append, List.nil_append]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ s hStk)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_op0 _)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_toAlt _ _ _ rfl)]
  dsimp only
  rw [Stack.Eval.runOps_append]
  have hTrees := runOps_forsTrees p.n p.a p.k psp ta8 kp4 md rest s.altstack
    p.k 0 (by omega) hkPos forsSig (.vBigint 0) ByteArray.empty
    { s with
      stack := .vBytes forsSig :: .vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest,
      altstack := .vBigint 0 :: .vBytes md :: s.altstack }
    rfl rfl rfl
  rw [← hn, ← ha, ← hk]
  cases hEv : evalForsTrees? psp ta8 kp4 p.n p.a p.k md 0 forsSig ByteArray.empty with
  | none =>
      simp only [hEv, RunOptMatch] at hTrees ⊢
      obtain ⟨e, he⟩ := hTrees; rw [he]; exact ⟨e, rfl⟩
  | some r =>
      rcases r with ⟨sigFin, rootAcc⟩
      simp only [hEv, RunOptMatch] at hTrees ⊢
      rw [hTrees]; dsimp only
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_fromAlt _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
      rw [Stack.Eval.runOps_append]
      rw [runOps_emitBuildADRS_zero 0 SLH_FORS_ROOTS 0 2 (.depth 1) ta8 kp4 _ rfl rfl]
      dsimp only
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
      exact runOps_emitSLHT_raw p.n 4 psp
        (buildAdrsBytes 0 ta8 adrsForsRoots kp4 0 (natToBE 0 4)) rootAcc
        (.vBytes kp4 :: .vBytes ta8 :: .vBytes psp :: rest) _ rfl (by omega) rfl

/-! ## §7. Hmsg (`hmsgMultiBlock` & `emitSLHHmsg`) -/

private theorem hmsgMultiBlock_go_append (outLen blocks : Nat) :
    ∀ (ctr : Nat) (acc : List StackOp),
      hmsgMultiBlock.go outLen blocks ctr acc = acc ++ hmsgMultiBlock.go outLen blocks ctr [] := by
  intro ctr
  induction hRem : (blocks - ctr) generalizing ctr with
  | zero =>
      intro acc; unfold hmsgMultiBlock.go
      have hGe : ctr ≥ blocks := by omega
      simp [hGe]
  | succ m ih =>
      intro acc; unfold hmsgMultiBlock.go
      have hNotGe : ¬(ctr ≥ blocks) := by omega
      simp only [hNotGe, ↓reduceIte, List.nil_append, List.append_assoc]
      rw [ih (ctr + 1) (by omega)]
      conv => rhs; rw [ih (ctr + 1) (by omega)]
      simp only [List.append_assoc]

private theorem runOps_hmsgMultiBlock_go (outLen blocks : Nat) (seed : ByteArray) (rest : List Value) :
    ∀ (rem ctr : Nat), blocks - ctr = rem → 0 < rem →
    ∀ (accVal : Value) (acc : ByteArray) (s : StackState),
      s.stack = .vBytes seed :: accVal :: rest →
      asBytes? accVal = some acc →
      RunOptMatch (runOps (hmsgMultiBlock.go outLen blocks ctr []) s)
        (evalHmsgMulti? seed outLen blocks ctr acc)
        (fun digest => { s with stack := .vBytes digest :: rest })
  | 0, _, _, hPos, _, _, _, _, _ => by omega
  | 1, ctr, hRem, _, accVal, acc, s, hStk, hAcc => by
      have hNotGe : ¬(ctr ≥ blocks) := by omega
      have hIsLast : (ctr + 1 = blocks) := by omega
      unfold hmsgMultiBlock.go evalHmsgMulti?
      simp only [hNotGe, hIsLast, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
        List.nil_append, List.append_assoc]
      rw [hmsgMultiBlock_go_append]
      unfold hmsgMultiBlock.go
      simp only [ge_iff_le, Nat.le_refl, ↓reduceIte, List.append_nil, List.cons_append, List.nil_append]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bytes _ s)]
      rw [runOps_cons_step (fun _ _ h => by cases h)
        (step_cat seed (int4BE ctr) (accVal :: rest) _ (by simp [hStk]))]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_sha256 _ _ _ rfl)]
      rw [int4BE_eq_natToBE]
      by_cases hLt : outLen - ctr * 32 < 32
      · simp only [hLt, ↓reduceIte, List.cons_append, List.nil_append]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat (outLen - ctr * 32)) _)]
        by_cases hLe : outLen - ctr * 32 ≤ (sha256 (seed ++ natToBE ctr 4)).size
        · simp only [hLe, ↓reduceIte]
          rw [runOps_cons_step (fun _ _ h => by cases h)
            (step_split_ok (sha256 (seed ++ natToBE ctr 4)) (outLen - ctr * 32) _ _ rfl hLe)]
          rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
          rw [runOps_cons_step (fun _ _ h => by cases h)
            (step_cat_asBytes accVal (.vBytes ((sha256 (seed ++ natToBE ctr 4)).extract 0 (outLen - ctr * 32))) acc _ rest _ rfl hAcc rfl)]
          rw [Stack.Eval.runOps_nil]; rfl
        · simp only [hLe, ↓reduceIte]
          obtain ⟨e, he⟩ := step_split_err (sha256 (seed ++ natToBE ctr 4)) (outLen - ctr * 32) (accVal :: rest)
            { s with stack := .vBigint (Int.ofNat (outLen - ctr * 32)) :: .vBytes (sha256 (seed ++ natToBE ctr 4)) :: accVal :: rest }
            rfl (by omega)
          rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
          exact ⟨e, rfl⟩
      · simp only [hLt, ↓reduceIte, List.nil_append]
        rw [runOps_cons_step (fun _ _ h => by cases h)
          (step_cat_asBytes accVal (.vBytes (sha256 (seed ++ natToBE ctr 4))) acc _ rest _ rfl hAcc rfl)]
        rw [Stack.Eval.runOps_nil]; rfl
  | m + 2, ctr, hRem, _, accVal, acc, s, hStk, hAcc => by
      have hNotGe : ¬(ctr ≥ blocks) := by omega
      have hNotLast : ¬(ctr + 1 = blocks) := by omega
      unfold hmsgMultiBlock.go evalHmsgMulti?
      simp only [hNotGe, hNotLast, decide_false, Bool.not_false, Bool.false_eq_true, ↓reduceIte,
        List.nil_append, List.cons_append]
      rw [hmsgMultiBlock_go_append]
      simp only [List.cons_append, List.nil_append]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_op_dup _ _ s hStk)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bytes _ _)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_sha256 _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_rot _ _ _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h)
        (step_cat_asBytes accVal (.vBytes (sha256 (seed ++ int4BE ctr))) acc _ _ _ rfl hAcc rfl)]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
      rw [int4BE_eq_natToBE]
      exact runOps_hmsgMultiBlock_go outLen blocks seed rest (m + 1) (ctr + 1) (by omega) (by omega)
        (.vBytes (acc ++ sha256 (seed ++ natToBE ctr 4))) (acc ++ sha256 (seed ++ natToBE ctr 4)) _ rfl rfl

theorem runOps_emitSLHHmsg (outLen : Nat) (hOutPos : 0 < outLen)
    (R pkSeed pkRoot msg : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes msg :: .vBytes pkRoot :: .vBytes pkSeed :: .vBytes R ::
              .vBytes pkSeed :: .vBytes R :: rest) :
    RunOptMatch (runOps (emitSLHHmsg outLen) s)
      (evalHmsg? R pkSeed pkRoot msg outLen)
      (fun digest => { s with stack := .vBytes digest :: rest }) := by
  unfold emitSLHHmsg evalHmsg?
  simp only [List.cons_append, List.nil_append]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ s hStk)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_sha256 _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
  rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
  have hInner : R ++ (pkSeed ++ (pkRoot ++ msg)) = R ++ pkSeed ++ pkRoot ++ msg := by
    simp [ByteArray.append_assoc]
  have hSeed : R ++ (pkSeed ++ sha256 (R ++ pkSeed ++ pkRoot ++ msg)) =
      R ++ pkSeed ++ sha256 (R ++ pkSeed ++ pkRoot ++ msg) := by
    simp [ByteArray.append_assoc]
  rw [hInner, hSeed]
  by_cases hBlk1 : (outLen + 31) / 32 = 1
  · simp only [hBlk1, ↓reduceIte]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bytes _ _)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_cat _ _ _ _ rfl)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_sha256 _ _ _ rfl)]
    rw [zerosN_4_eq_natToBE]
    by_cases hLt : outLen < 32
    · simp only [hLt, ↓reduceIte]
      rw [runOps_cons_step (fun _ _ h => by cases h) (step_push_bigint (Int.ofNat outLen) _)]
      by_cases hLe : outLen ≤ (sha256 (R ++ pkSeed ++ sha256 (R ++ pkSeed ++ pkRoot ++ msg) ++ natToBE 0 4)).size
      · simp only [hLe, ↓reduceIte]
        rw [runOps_cons_step (fun _ _ h => by cases h)
          (step_split_ok (sha256 (R ++ pkSeed ++ sha256 (R ++ pkSeed ++ pkRoot ++ msg) ++ natToBE 0 4)) outLen rest _ rfl hLe)]
        rw [runOps_cons_step (fun _ _ h => by cases h) (step_drop _ _ _ rfl)]
        rw [Stack.Eval.runOps_nil]; rfl
      · simp only [hLe, ↓reduceIte]
        obtain ⟨e, he⟩ := step_split_err (sha256 (R ++ pkSeed ++ sha256 (R ++ pkSeed ++ pkRoot ++ msg) ++ natToBE 0 4)) outLen rest
          { s with stack := .vBigint (Int.ofNat outLen) ::
              .vBytes (sha256 (R ++ pkSeed ++ sha256 (R ++ pkSeed ++ pkRoot ++ msg) ++ natToBE 0 4)) :: rest }
          rfl (by omega)
        rw [Stack.Eval.runOps_cons_nonIf_eq _ _ _ (fun _ _ h => by cases h), he]
        exact ⟨e, rfl⟩
    · simp only [hLt, ↓reduceIte, Stack.Eval.runOps_nil]; rfl
  · simp only [hBlk1, ↓reduceIte]
    unfold hmsgMultiBlock
    simp only [List.cons_append, List.nil_append]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_op0 _)]
    rw [runOps_cons_step (fun _ _ h => by cases h) (step_swap _ _ _ _ rfl)]
    have hBlkPos : 0 < (outLen + 31) / 32 := by omega
    exact runOps_hmsgMultiBlock_go outLen ((outLen + 31) / 32)
      (R ++ pkSeed ++ sha256 (R ++ pkSeed ++ pkRoot ++ msg)) rest
      ((outLen + 31) / 32) 0 (by omega) hBlkPos (.vBigint 0) ByteArray.empty _ rfl rfl

end SlhDsaProof
end CompSim
end RunarVerification.Stack
