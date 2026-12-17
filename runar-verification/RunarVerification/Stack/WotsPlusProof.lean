import RunarVerification.Stack.WotsPlus
import RunarVerification.Stack.Eval
import RunarVerification.Stack.Sim
import RunarVerification.Stack.Accept
import RunarVerification.Crypto.WotsPlusSpec

/-!
# Formal Soundness Proof of the RFC 8391 WOTS+ Script Compiler (`Stack.WotsPlus`)

Proves end-to-end operational equivalence between the Bitcoin Script opcodes
emitted by `RunarVerification.Stack.WotsPlus.wotsPlusBodyOps` (executed on
`RunarVerification.Stack.Eval.runOps`) and the pure RFC 8391 WOTS+ + XMSS L-tree
specification `RunarVerification.Crypto.WotsPlusSpec.verifyWOTSPlus`.

## Trust & Axiom Discipline
* **Zero `sorry` / `admit` / `partial def`.**
* **Zero new axioms.** The only hash assumption is the explicit theorem
  hypothesis `hSha32 : ∀ b, (Crypto.sha256 b).size = 32` (matching FIPS 180-4
  SHA-256's 32-byte digest length without enlarging the TCB).

## Headline Theorems
* `runOps_wotsPlusBodyOps_valid` — exact output state for all valid-length
  inputs (`msg.size = 32`, `sig.size = 2144`, `pubkey.size ≥ 72`), preserving
  arbitrary underlying stack `tail` and altstack `alt`.
* `runOps_wotsPlusBodyOps_abort_bad_msg` — `msg.size ≠ 32 → .error .assertFailed`.
* `runOps_wotsPlusBodyOps_abort_short_pubkey` — `msg.size = 32 → pubkey.size < 72 → .error _`.
* `runOps_wotsPlusBodyOps_abort_bad_sig` — `msg.size = 32 → pubkey.size ≥ 72 → sig.size ≠ 2144 → .error .assertFailed`.
* `wotsPlusBodyOps_scriptAccepts_eq` — **unconditional total biconditional**
  for ALL `msg sig pubkey : ByteArray`, ALL `tail alt : List Value`:
  ```lean
  scriptAccepts (runOps wotsPlusBodyOps
    { stack := .vBytes pubkey :: .vBytes sig :: .vBytes msg :: tail, altstack := alt })
    = WotsPlusSpec.verifyWOTSPlus Crypto.sha256 msg sig pubkey
  ```
* `wotsPlusBodyOps_underflow_rejects` — `< 3` stack items always reject
  (`scriptAccepts = false`).
-/

namespace RunarVerification.Stack
namespace WotsPlusProof

open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.ANF.Eval.Crypto (sha256)
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.WotsPlus
open RunarVerification.Crypto

/-! ## `ByteArray` algebraic helpers -/

theorem byteArray_ext_toList {a b : ByteArray} (h : a.toList = b.toList) : a = b := by
  rw [WotsPlusSpec.toList_eq_data_toList, WotsPlusSpec.toList_eq_data_toList] at h
  cases a; cases b
  exact ByteArray.ext (Array.ext' h)

private theorem toList_append (a b : ByteArray) :
    (a ++ b).toList = a.toList ++ b.toList :=
  WotsPlusSpec.toList_append a b

private theorem toList_length (a : ByteArray) : a.toList.length = a.size :=
  WotsPlusSpec.toList_length a

theorem append_assoc_ba (a b c : ByteArray) :
    (a ++ b) ++ c = a ++ (b ++ c) := by
  apply byteArray_ext_toList
  simp [toList_append, List.append_assoc]

theorem empty_append_ba (a : ByteArray) : ByteArray.empty ++ a = a := by
  apply byteArray_ext_toList
  rw [toList_append, WotsPlusSpec.toList_eq_data_toList ByteArray.empty]
  rfl

private theorem toList_empty : ByteArray.empty.toList = [] := by
  rw [WotsPlusSpec.toList_eq_data_toList]; rfl

theorem append_empty_ba (a : ByteArray) : a ++ ByteArray.empty = a := by
  apply byteArray_ext_toList
  rw [toList_append, toList_empty, List.append_nil]

theorem size_append_ba (a b : ByteArray) : (a ++ b).size = a.size + b.size := by
  rw [← toList_length, toList_append, List.length_append, toList_length, toList_length]

private theorem get!_eq_toList_getElem (b : ByteArray) (i : Nat) (hi : i < b.size) :
    b.get! i = b.toList[i]'(by rw [toList_length]; exact hi) := by
  have hi' : i < b.data.size := hi
  have h1 : b.get! i = b.data.toList[i]'hi' := by
    show b.data[i]! = _
    rw [getElem!_pos b.data i hi', Array.getElem_toList hi']
  rw [h1]
  simp [WotsPlusSpec.toList_eq_data_toList]

private theorem toList_extract (b : ByteArray) (lo hi : Nat) :
    (b.extract lo hi).toList = (b.toList.drop lo).take (hi - lo) := by
  rw [WotsPlusSpec.toList_eq_data_toList, WotsPlusSpec.toList_eq_data_toList]
  have hdata : (b.extract lo hi).data = b.data.extract lo (lo + (hi - lo)) := by
    unfold ByteArray.extract ByteArray.copySlice
    change #[].extract 0 0 ++ b.data.extract lo (lo + (hi - lo)) ++ #[].extract _ = _
    simp
  rw [hdata, Array.toList_extract]
  unfold List.extract
  rw [Nat.add_sub_cancel_left]

theorem extract_append_left (a b : ByteArray) :
    (a ++ b).extract 0 a.size = a := by
  apply byteArray_ext_toList
  rw [toList_extract, toList_append]
  simp [toList_length]

theorem extract_append_right (a b : ByteArray) :
    (a ++ b).extract a.size (a ++ b).size = b := by
  apply byteArray_ext_toList
  rw [toList_extract, toList_append, size_append_ba]
  have hdrop : (a.toList ++ b.toList).drop a.size = b.toList := by
    rw [List.drop_append, List.drop_of_length_le (by rw [toList_length]; exact Nat.le_refl _),
        toList_length, Nat.sub_self, List.drop_zero, List.nil_append]
  rw [hdrop]
  have hlen : a.size + b.size - a.size = b.toList.length := by rw [toList_length]; omega
  rw [hlen, List.take_length]

theorem extract_extract_left (b : ByteArray) (lo hi n : Nat) (h : lo + n ≤ hi) :
    (b.extract lo hi).extract 0 n = b.extract lo (lo + n) := by
  apply byteArray_ext_toList
  rw [toList_extract, toList_extract, toList_extract]
  simp only [List.drop_zero, Nat.sub_zero, List.take_take]
  rw [show min n (hi - lo) = n by omega, show lo + n - lo = n by omega]

theorem extract_extract_right (b : ByteArray) (lo hi n : Nat)
    (h1 : lo + n ≤ hi) (h2 : hi ≤ b.size) :
    (b.extract lo hi).extract n (b.extract lo hi).size = b.extract (lo + n) hi := by
  apply byteArray_ext_toList
  rw [toList_extract, toList_extract, toList_extract, ByteArray.size_extract]
  rw [List.drop_take, List.drop_drop, show min hi b.size - lo = hi - lo by omega, List.take_take]
  rw [show min (hi - lo - n) (hi - lo - n) = hi - (lo + n) by omega, Nat.add_comm]

theorem extract_singleton (b : ByteArray) (i : Nat) (hi : i < b.size) :
    b.extract i (i + 1) = ByteArray.mk #[b.get! i] := by
  apply byteArray_ext_toList
  have hrhs : (ByteArray.mk #[b.get! i]).toList = [b.get! i] := by
    rw [WotsPlusSpec.toList_eq_data_toList]
  have hi' : i < b.toList.length := by rwa [toList_length]
  rw [hrhs, toList_extract, get!_eq_toList_getElem b i hi, List.drop_eq_getElem_cons hi',
      Nat.add_sub_cancel_left]
  rfl

private theorem byteArray_mk_append (xs ys : List UInt8) :
    ByteArray.mk (xs ++ ys).toArray = ByteArray.mk xs.toArray ++ ByteArray.mk ys.toArray := by
  apply byteArray_ext_toList
  rw [toList_append, WotsPlusSpec.toList_eq_data_toList,
      WotsPlusSpec.toList_eq_data_toList, WotsPlusSpec.toList_eq_data_toList]

private theorem wotsBe4_eq_spec (x : Nat) :
    ByteArray.mk (WotsPlus.be4 x).toArray = WotsPlusSpec.be4 x := rfl

private theorem xorBytes_comm (a b : ByteArray) :
    WotsPlusSpec.xorBytes a b = WotsPlusSpec.xorBytes b a := by
  apply byteArray_ext_toList
  rw [WotsPlusSpec.toList_eq_data_toList, WotsPlusSpec.toList_eq_data_toList]
  simp only [WotsPlusSpec.xorBytes, List.toList_toArray]
  have h : ∀ xs ys : List UInt8,
      List.zipWith (· ^^^ ·) xs ys = List.zipWith (· ^^^ ·) ys xs := by
    intro xs
    induction xs with
    | nil => intro ys; cases ys <;> rfl
    | cons x xs ih =>
        intro ys
        cases ys with
        | nil => rfl
        | cons y ys =>
            simp only [List.zipWith_cons_cons, ih ys]
            congr 1
            exact UInt8.xor_comm x y
  exact h a.toList b.toList

private theorem zipBytesWith?_xor_eq {a b : ByteArray} (h : a.size = b.size) :
    zipBytesWith? (· ^^^ ·) a b = some (WotsPlusSpec.xorBytes a b) := by
  simp [zipBytesWith?, h, WotsPlusSpec.xorBytes]

private theorem num2binEncode?_zero (target : Nat) :
    num2binEncode? 0 target = some (ByteArray.mk (Array.replicate target (0 : UInt8))) := by
  simp only [num2binEncode?, ↓reduceIte, padToSize, ByteArray.size, ByteArray.empty]
  congr 1

private theorem decodeMinimalLE_byte_zero (b : UInt8) :
    decodeMinimalLE (ByteArray.mk #[b, 0]) = (b.toNat : Int) := by
  unfold decodeMinimalLE
  rw [WotsPlusSpec.toList_eq_data_toList]
  simp [decodeMagnitudeLE]

private theorem encodeMinimalLE_zero_ba : encodeMinimalLE 0 = ByteArray.empty := rfl

private theorem absToBytesLE_zero : absToBytesLE 0 = [] := by
  rw [absToBytesLE.eq_1]; rfl

private theorem absToBytesLE_small (n : Nat) (h1 : n ≠ 0) (h2 : n < 256) :
    absToBytesLE n = [UInt8.ofNat (n &&& 0xff)] := by
  rw [absToBytesLE.eq_1, dif_neg h1]
  have h0 : n >>> 8 = 0 := by rw [Nat.shiftRight_eq_div_pow]; omega
  calc UInt8.ofNat (n &&& 0xff) :: absToBytesLE (n >>> 8)
      = UInt8.ofNat (n &&& 0xff) :: absToBytesLE 0 :=
        congrArg (fun k => UInt8.ofNat (n &&& 0xff) :: absToBytesLE k) h0
    _ = [UInt8.ofNat (n &&& 0xff)] :=
        congrArg (UInt8.ofNat (n &&& 0xff) :: ·) absToBytesLE_zero

private theorem encodeMinimalLE_one_ba : encodeMinimalLE 1 = ByteArray.mk #[1] := by
  unfold encodeMinimalLE
  have h : absToBytesLE 1 = [1] := absToBytesLE_small 1 (by omega) (by omega)
  simp [h]; decide

private theorem encodeMinimalLE_two_ba : encodeMinimalLE 2 = ByteArray.mk #[2] := by
  unfold encodeMinimalLE
  have h : absToBytesLE 2 = [2] := absToBytesLE_small 2 (by omega) (by omega)
  simp [h]; decide

private theorem encodeMinimalLE_three_ba : encodeMinimalLE 3 = ByteArray.mk #[3] := by
  unfold encodeMinimalLE
  have h : absToBytesLE 3 = [3] := absToBytesLE_small 3 (by omega) (by omega)
  simp [h]; decide

private theorem asBytesNum?_vBigint_one :
    asBytesNum? (.vBigint 1) = some (ByteArray.mk #[1]) := by
  simp [asBytesNum?, asBytes?, encodeMinimalLE_one_ba]

private theorem asBytesNum?_vBigint_three :
    asBytesNum? (.vBigint 3) = some (ByteArray.mk #[3]) := by
  simp [asBytesNum?, asBytes?, encodeMinimalLE_three_ba]

/-! ## Crisp 1-op `runOps` step lemmas (zero large-term `simp` blowup) -/

private theorem runOps_append_ok {ops1 ops2 : List StackOp} {s s1 : StackState}
    (h1 : runOps ops1 s = .ok s1) :
    runOps (ops1 ++ ops2) s = runOps ops2 s1 := by
  rw [Stack.Eval.runOps_append, h1]

private theorem runOps_append_error {ops1 ops2 : List StackOp} {s : StackState} {e : EvalError}
    (h1 : runOps ops1 s = .error e) :
    runOps (ops1 ++ ops2) s = .error e := by
  rw [Stack.Eval.runOps_append, h1]

private theorem step_push_int (i : Int) (stk alt : List Value) (ops : List StackOp) :
    runOps (.push (.bigint i) :: ops) { stack := stk, altstack := alt } =
      runOps ops { stack := .vBigint i :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_push_bytes (b : ByteArray) (stk alt : List Value) (ops : List StackOp) :
    runOps (.push (.bytes b) :: ops) { stack := stk, altstack := alt } =
      runOps ops { stack := .vBytes b :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_op0 (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_0" :: ops) { stack := stk, altstack := alt } =
      runOps ops { stack := .vBigint 0 :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_dup (a : Value) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_DUP" :: ops) { stack := a :: stk, altstack := alt } =
      runOps ops { stack := a :: a :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_swap (a b : Value) (stk alt : List Value) (ops : List StackOp) :
    runOps (.swap :: ops) { stack := a :: b :: stk, altstack := alt } =
      runOps ops { stack := b :: a :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_drop (a : Value) (stk alt : List Value) (ops : List StackOp) :
    runOps (.drop :: ops) { stack := a :: stk, altstack := alt } =
      runOps ops { stack := stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_2drop (a b : Value) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_2DROP" :: ops) { stack := a :: b :: stk, altstack := alt } =
      runOps ops { stack := stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_nip (a b : Value) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_NIP" :: ops) { stack := a :: b :: stk, altstack := alt } =
      runOps ops { stack := a :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_over (a b : Value) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_OVER" :: ops) { stack := a :: b :: stk, altstack := alt } =
      runOps ops { stack := b :: a :: b :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_rot_typed (a b c : Value) (stk alt : List Value) (ops : List StackOp) :
    runOps (.rot :: ops) { stack := a :: b :: c :: stk, altstack := alt } =
      runOps ops { stack := c :: a :: b :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_rot (a b c : Value) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_ROT" :: ops) { stack := a :: b :: c :: stk, altstack := alt } =
      runOps ops { stack := c :: a :: b :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_2swap (a b c d : Value) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_2SWAP" :: ops) { stack := a :: b :: c :: d :: stk, altstack := alt } =
      runOps ops { stack := c :: d :: a :: b :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_toalt (a : Value) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_TOALTSTACK" :: ops) { stack := a :: stk, altstack := alt } =
      runOps ops { stack := stk, altstack := a :: alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_fromalt (a : Value) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_FROMALTSTACK" :: ops) { stack := stk, altstack := a :: alt } =
      runOps ops { stack := a :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_pick2 (a b c : Value) (stk alt : List Value) (ops : List StackOp) :
    runOps (.push (.bigint 2) :: .opcode "OP_PICK" :: ops) { stack := a :: b :: c :: stk, altstack := alt } =
      runOps ops { stack := c :: a :: b :: c :: stk, altstack := alt } := by
  rw [step_push_int, runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  have h : stepNonIf (.opcode "OP_PICK") { stack := .vBigint 2 :: a :: b :: c :: stk, altstack := alt } =
      .ok { stack := c :: a :: b :: c :: stk, altstack := alt } := by
    change applyPick { stack := a :: b :: c :: stk, altstack := alt } 2 = _
    simp [applyPick, StackState.push]
  rw [h]

private theorem step_pick4 (a b c d e : Value) (stk alt : List Value) (ops : List StackOp) :
    runOps (.push (.bigint 4) :: .opcode "OP_PICK" :: ops) { stack := a :: b :: c :: d :: e :: stk, altstack := alt } =
      runOps ops { stack := e :: a :: b :: c :: d :: e :: stk, altstack := alt } := by
  rw [step_push_int, runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  have h : stepNonIf (.opcode "OP_PICK") { stack := .vBigint 4 :: a :: b :: c :: d :: e :: stk, altstack := alt } =
      .ok { stack := e :: a :: b :: c :: d :: e :: stk, altstack := alt } := by
    change applyPick { stack := a :: b :: c :: d :: e :: stk, altstack := alt } 4 = _
    simp [applyPick, StackState.push]
  rw [h]

private theorem step_roll3 (a b c d : Value) (stk alt : List Value) (ops : List StackOp) :
    runOps (.push (.bigint 3) :: .opcode "OP_ROLL" :: ops) { stack := a :: b :: c :: d :: stk, altstack := alt } =
      runOps ops { stack := d :: a :: b :: c :: stk, altstack := alt } := by
  rw [step_push_int, runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  have h : stepNonIf (.opcode "OP_ROLL") { stack := .vBigint 3 :: a :: b :: c :: d :: stk, altstack := alt } =
      .ok { stack := d :: a :: b :: c :: stk, altstack := alt } := by
    change applyRoll { stack := a :: b :: c :: d :: stk, altstack := alt } 3 = _
    simp [applyRoll]
  rw [h]

private theorem step_cat {va vb : Value} {a b : ByteArray}
    (ha : asBytesNum? va = some a) (hb : asBytesNum? vb = some b)
    (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_CAT" :: ops) { stack := vb :: va :: stk, altstack := alt } =
      runOps ops { stack := .vBytes (a ++ b) :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  have h : stepNonIf (.opcode "OP_CAT") { stack := vb :: va :: stk, altstack := alt } =
      .ok { stack := .vBytes (a ++ b) :: stk, altstack := alt } := by
    change (match asBytesNum? va, asBytesNum? vb with
            | some ab, some bb => Except.ok ({ stack := .vBytes (ab ++ bb) :: stk, altstack := alt } : StackState)
            | _, _ => Except.error (EvalError.typeError "binary bytes op expects two byte values")) = _
    rw [ha, hb]
  rw [h]

private theorem step_split (bs : ByteArray) (n : Int) (m : Nat) (hnm : n = (m : Int)) (hLe : m ≤ bs.size)
    (stk alt : List Value) (ops : List StackOp) :
    runOps (.push (.bigint n) :: .opcode "OP_SPLIT" :: ops) { stack := .vBytes bs :: stk, altstack := alt } =
      runOps ops { stack := .vBytes (bs.extract m bs.size) :: .vBytes (bs.extract 0 m) :: stk, altstack := alt } := by
  subst hnm
  rw [step_push_int, runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  have h : stepNonIf (.opcode "OP_SPLIT") { stack := .vBigint m :: .vBytes bs :: stk, altstack := alt } =
      .ok { stack := .vBytes (bs.extract m bs.size) :: .vBytes (bs.extract 0 m) :: stk, altstack := alt } := by
    change (match asBytesNum? (.vBytes bs), asNonNegativeNatNum? (.vBigint m) with
            | some bs', some i =>
                if i > bs'.size then Except.error (EvalError.unsupported "OP_SPLIT: index past end")
                else Except.ok ({ stack := .vBytes (bs'.extract i bs'.size) :: .vBytes (bs'.extract 0 i) :: stk, altstack := alt } : StackState)
            | _, _ => Except.error (EvalError.typeError "OP_SPLIT expects bytes and non-negative index")) = _
    have hnot : ¬ (bs.size < m) := by omega
    have hnn : ¬ ((m : Int) < 0) := by omega
    simp [asBytesNum?_vBytes, asNonNegativeNatNum?_vBigint, hnn, hnot]
  rw [h]

private theorem step_split_oob (bs : ByteArray) (n : Int) (m : Nat) (hnm : n = (m : Int)) (hGt : bs.size < m)
    (stk alt : List Value) (ops : List StackOp) :
    runOps (.push (.bigint n) :: .opcode "OP_SPLIT" :: ops) { stack := .vBytes bs :: stk, altstack := alt } =
      .error (.unsupported "OP_SPLIT: index past end") := by
  subst hnm
  rw [step_push_int, runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  have h : stepNonIf (.opcode "OP_SPLIT") { stack := .vBigint m :: .vBytes bs :: stk, altstack := alt } =
      .error (.unsupported "OP_SPLIT: index past end") := by
    change (match asBytesNum? (.vBytes bs), asNonNegativeNatNum? (.vBigint m) with
            | some bs', some i =>
                if i > bs'.size then Except.error (EvalError.unsupported "OP_SPLIT: index past end")
                else Except.ok ({ stack := .vBytes (bs'.extract i bs'.size) :: .vBytes (bs'.extract 0 i) :: stk, altstack := alt } : StackState)
            | _, _ => Except.error (EvalError.typeError "OP_SPLIT expects bytes and non-negative index")) = _
    have hnn : ¬ ((m : Int) < 0) := by omega
    simp [asBytesNum?_vBytes, asNonNegativeNatNum?_vBigint, hnn, hGt]
  rw [h]

private theorem step_size (bs : ByteArray) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_SIZE" :: ops) { stack := .vBytes bs :: stk, altstack := alt } =
      runOps ops { stack := .vBigint bs.size :: .vBytes bs :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_equalverify_int_ok (a b : Int) (heq : a = b)
    (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_EQUALVERIFY" :: ops) { stack := .vBigint b :: .vBigint a :: stk, altstack := alt } =
      runOps ops { stack := stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  subst heq
  have h : stepNonIf (.opcode "OP_EQUALVERIFY") { stack := .vBigint a :: .vBigint a :: stk, altstack := alt } =
      .ok { stack := stk, altstack := alt } := by
    change (let eq := match asBytes? (.vBigint a), asBytes? (.vBigint a) with
            | some ab, some bb => decide (ab.toList = bb.toList)
            | _, _ =>
                match asInt? (.vBigint a), asInt? (.vBigint a) with
                | some ai, some bi => decide (ai = bi)
                | _, _ =>
                    match asInt? (.vBigint a), asBytes? (.vBigint a) with
                    | some ai, some bb => decide ((encodeMinimalLE ai).toList = bb.toList)
                    | _, _ =>
                        match asBytes? (.vBigint a), asInt? (.vBigint a) with
                        | some ab, some bi => decide (ab.toList = (encodeMinimalLE bi).toList)
                        | _, _ => false
            if eq then Except.ok ({ stack := stk, altstack := alt } : StackState)
            else Except.error EvalError.assertFailed) = _
    by_cases ha : a = 0
    · subst ha; simp [asBytes?]
    · simp [asBytes?_vBigint_ne_zero ha, asInt?]
  rw [h]

private theorem step_equalverify_int_fail (a b : Int) (hne : a ≠ b)
    (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_EQUALVERIFY" :: ops) { stack := .vBigint b :: .vBigint a :: stk, altstack := alt } =
      .error .assertFailed := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  have h : stepNonIf (.opcode "OP_EQUALVERIFY") { stack := .vBigint b :: .vBigint a :: stk, altstack := alt } =
      .error .assertFailed := by
    change (let eq := match asBytes? (.vBigint a), asBytes? (.vBigint b) with
            | some ab, some bb => decide (ab.toList = bb.toList)
            | _, _ =>
                match asInt? (.vBigint a), asInt? (.vBigint b) with
                | some ai, some bi => decide (ai = bi)
                | _, _ =>
                    match asInt? (.vBigint a), asBytes? (.vBigint b) with
                    | some ai, some bb => decide ((encodeMinimalLE ai).toList = bb.toList)
                    | _, _ =>
                        match asBytes? (.vBigint a), asInt? (.vBigint b) with
                        | some ab, some bi => decide (ab.toList = (encodeMinimalLE bi).toList)
                        | _, _ => false
            if eq then Except.ok ({ stack := stk, altstack := alt } : StackState)
            else Except.error EvalError.assertFailed) = _
    by_cases ha : a = 0
    · subst ha
      have hb : b ≠ 0 := fun h => hne h.symm
      simp [asBytes?_vBigint_ne_zero hb, asBytes?_vBigint_zero, asInt?, hne]
    · by_cases hb : b = 0
      · subst hb
        simp [asBytes?_vBigint_ne_zero ha, asBytes?_vBigint_zero, asInt?, ha]
      · simp [asBytes?_vBigint_ne_zero ha, asBytes?_vBigint_ne_zero hb, asInt?, hne]
  rw [h]

private theorem step_num2bin_zero (n : Int) (m : Nat) (hnm : n = (m : Int)) (stk alt : List Value) (ops : List StackOp) :
    runOps (.push (.bigint 0) :: .push (.bigint n) :: .opcode "OP_NUM2BIN" :: ops)
      { stack := stk, altstack := alt } =
      runOps ops { stack := .vBytes (ByteArray.mk (Array.replicate m (0 : UInt8))) :: stk, altstack := alt } := by
  subst hnm
  rw [step_push_int, step_push_int, runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  have h : stepNonIf (.opcode "OP_NUM2BIN") { stack := .vBigint m :: .vBigint 0 :: stk, altstack := alt } =
      .ok { stack := .vBytes (ByteArray.mk (Array.replicate m (0 : UInt8))) :: stk, altstack := alt } := by
    change (if (m : Int) < 0 then Except.error (EvalError.typeError "OP_NUM2BIN expects non-negative size")
            else match num2binEncode? 0 ((m : Int).toNat) with
            | some encoded => Except.ok ({ stack := .vBytes encoded :: stk, altstack := alt } : StackState)
            | none => Except.error (EvalError.unsupported "OP_NUM2BIN: value does not fit target size")) = _
    rw [if_neg (by omega), show ((m : Int).toNat) = m from rfl, num2binEncode?_zero]
  rw [h]

private theorem step_bin2num (b : ByteArray) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_BIN2NUM" :: ops) { stack := .vBytes b :: stk, altstack := alt } =
      runOps ops { stack := .vBigint (decodeMinimalLE b) :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_sha256 (b : ByteArray) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_SHA256" :: ops) { stack := .vBytes b :: stk, altstack := alt } =
      runOps ops { stack := .vBytes (sha256 b) :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_xor (a b : ByteArray) (hEq : a.size = b.size)
    (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_XOR" :: ops) { stack := .vBytes b :: .vBytes a :: stk, altstack := alt } =
      runOps ops { stack := .vBytes (WotsPlusSpec.xorBytes a b) :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  have h : stepNonIf (.opcode "OP_XOR") { stack := .vBytes b :: .vBytes a :: stk, altstack := alt } =
      .ok { stack := .vBytes (WotsPlusSpec.xorBytes a b) :: stk, altstack := alt } := by
    change (match bitwiseBytes "OP_XOR" (· ^^^ ·) a b with
            | Except.ok v => Except.ok ({ stack := v :: stk, altstack := alt } : StackState)
            | Except.error e => Except.error e) = _
    simp [bitwiseBytes, zipBytesWith?_xor_eq hEq]
  rw [h]

private theorem step_add (a b : Int) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_ADD" :: ops) { stack := .vBigint b :: .vBigint a :: stk, altstack := alt } =
      runOps ops { stack := .vBigint (a + b) :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_sub (a b : Int) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_SUB" :: ops) { stack := .vBigint b :: .vBigint a :: stk, altstack := alt } =
      runOps ops { stack := .vBigint (a - b) :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_div (a : Nat) (b : Int) (hb : 0 < b) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_DIV" :: ops) { stack := .vBigint b :: .vBigint (a : Int) :: stk, altstack := alt } =
      runOps ops { stack := .vBigint ((a : Int) / b) :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  have hb0 : b ≠ 0 := by omega
  have h : stepNonIf (.opcode "OP_DIV") { stack := .vBigint b :: .vBigint (a : Int) :: stk, altstack := alt } =
      .ok { stack := .vBigint ((a : Int) / b) :: stk, altstack := alt } := by
    change (if (b == 0) = true then Except.error EvalError.divByZero
            else Except.ok ({ stack := .vBigint (Int.tdiv (a : Int) b) :: stk, altstack := alt } : StackState)) = _
    simp [hb0, Int.tdiv_eq_ediv_of_nonneg (Int.natCast_nonneg a)]
  rw [h]

private theorem step_mod (a : Nat) (b : Int) (hb : 0 < b) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_MOD" :: ops) { stack := .vBigint b :: .vBigint (a : Int) :: stk, altstack := alt } =
      runOps ops { stack := .vBigint ((a : Int) % b) :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  have hb0 : b ≠ 0 := by omega
  have h : stepNonIf (.opcode "OP_MOD") { stack := .vBigint b :: .vBigint (a : Int) :: stk, altstack := alt } =
      .ok { stack := .vBigint ((a : Int) % b) :: stk, altstack := alt } := by
    change (if (b == 0) = true then Except.error EvalError.divByZero
            else Except.ok ({ stack := .vBigint (Int.tmod (a : Int) b) :: stk, altstack := alt } : StackState)) = _
    simp [hb0, Int.tmod_eq_emod_of_nonneg (Int.natCast_nonneg a)]
  rw [h]

private theorem step_equal_bytes (a b : ByteArray) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_EQUAL" :: ops) { stack := .vBytes b :: .vBytes a :: stk, altstack := alt } =
      runOps ops { stack := .vBool (decide (a.toList = b.toList)) :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_not_int (a : Int) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_NOT" :: ops) { stack := .vBigint a :: stk, altstack := alt } =
      runOps ops { stack := .vBool (!(decide (a ≠ 0))) :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_le_int (a b : Int) (stk alt : List Value) (ops : List StackOp) :
    runOps (.opcode "OP_LESSTHANOREQUAL" :: ops) { stack := .vBigint b :: .vBigint a :: stk, altstack := alt } =
      runOps ops { stack := .vBool (decide (a ≤ b)) :: stk, altstack := alt } := by
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  rfl

private theorem step_if_none (c : Bool) (thn rest : List StackOp) (stk alt : List Value) :
    runOps (.ifOp thn none :: rest) { stack := .vBool c :: stk, altstack := alt } =
      if c then
        match runOps thn { stack := stk, altstack := alt } with
        | .error e => .error e
        | .ok s'' => runOps rest s''
      else
        runOps rest { stack := stk, altstack := alt } := by
  cases c
  · simp [runOps, StackState.pop?, asBool?]
  · simp [runOps, StackState.pop?, asBool?]; rfl

/-! ## Node-list concatenation (`concatBytes`) for L-tree & endpoints -/

/-- Concatenate a list of `ByteArray`s left-to-right. -/
def concatBytes (xs : List ByteArray) : ByteArray :=
  xs.foldl (· ++ ·) ByteArray.empty

theorem concatBytes_nil : concatBytes [] = ByteArray.empty := rfl

private theorem foldl_append_shift (xs : List ByteArray) (init : ByteArray) :
    xs.foldl (· ++ ·) init = init ++ concatBytes xs := by
  induction xs generalizing init with
  | nil => simp [concatBytes]
  | cons x xs ih =>
      simp only [concatBytes, List.foldl_cons, empty_append_ba]
      rw [ih (init ++ x), ih x, append_assoc_ba]

theorem concatBytes_cons (x : ByteArray) (xs : List ByteArray) :
    concatBytes (x :: xs) = x ++ concatBytes xs := by
  simp only [concatBytes, List.foldl_cons, empty_append_ba]
  exact foldl_append_shift xs x

theorem concatBytes_append (xs ys : List ByteArray) :
    concatBytes (xs ++ ys) = concatBytes xs ++ concatBytes ys := by
  induction xs with
  | nil => simp [concatBytes_nil]
  | cons x xs ih => rw [List.cons_append, concatBytes_cons, concatBytes_cons, ih, append_assoc_ba]

theorem concatBytes_singleton (x : ByteArray) : concatBytes [x] = x := by
  rw [concatBytes_cons, concatBytes_nil, append_empty_ba]

/-! ## Stage 1: `chainStep` and 15-step chain loop -/

theorem runOps_chainStep
    (hSha32 : ∀ b, (sha256 b).size = 32)
    (pubSeed otsPrefix : ByteArray) (chainIdx step digit : Nat) (x : ByteArray)
    (hx : x.size = 32) (rest alt : List Value) :
    let Z := WotsPlusSpec.toByte32 0
    let P := WotsPlusSpec.toByte32 3 ++ pubSeed ++ otsPrefix
    let base24 := P ++ WotsPlusSpec.be4 chainIdx
    runOps (WotsPlus.chainStep step)
      { stack := .vBytes x :: .vBytes base24 :: .vBigint digit :: .vBytes P :: .vBytes Z :: rest
      , altstack := alt } =
      .ok { stack := .vBytes (if digit ≤ step then
                                WotsPlusSpec.tweakF sha256 pubSeed otsPrefix chainIdx step x
                              else x)
                      :: .vBytes base24 :: .vBigint digit :: .vBytes P :: .vBytes Z :: rest
          , altstack := alt } := by
  intro Z P base24
  unfold WotsPlus.chainStep
  have hCond :
      runOps
        ([int 2, op "OP_PICK"] ++
         (if step = 0 then [op "OP_NOT"] else [int step, op "OP_LESSTHANOREQUAL"]))
        { stack := .vBytes x :: .vBytes base24 :: .vBigint digit :: .vBytes P :: .vBytes Z :: rest
        , altstack := alt } =
      .ok { stack := .vBool (decide (digit ≤ step))
                      :: .vBytes x :: .vBytes base24 :: .vBigint digit :: .vBytes P :: .vBytes Z :: rest
          , altstack := alt } := by
    by_cases hs : step = 0
    · subst hs
      have hnot : (!(decide ((digit : Int) ≠ 0))) = decide (digit ≤ 0) := by
        cases digit <;> simp; omega
      simp only [↓reduceIte, List.cons_append, List.nil_append, int, op]
      rw [step_pick2, step_not_int, hnot]
      exact runOps_nil _
    · have hle : decide ((digit : Int) ≤ (step : Int)) = decide (digit ≤ step) := by simp
      simp only [hs, ↓reduceIte, List.cons_append, List.nil_append, int, op]
      rw [step_pick2, step_push_int, step_le_int, hle]
      exact runOps_nil _
  rw [runOps_append_ok hCond, step_if_none]
  by_cases hle : digit ≤ step
  · simp only [hle, decide_true, ↓reduceIte, op, int, bytes]
    have hAdrs :
        base24 ++ ByteArray.mk (WotsPlus.be4 step ++ [0, 0, 0]).toArray =
          WotsPlusSpec.toByte32 3 ++ pubSeed ++ WotsPlusSpec.otsAdrsBase otsPrefix chainIdx step := by
      simp only [base24, P, WotsPlusSpec.otsAdrsBase, byteArray_mk_append, wotsBe4_eq_spec,
        append_assoc_ba]
    have hKey :
        sha256 (base24 ++ ByteArray.mk (WotsPlus.be4 step ++ [0, 0, 0]).toArray ++ ByteArray.mk #[0]) =
          WotsPlusSpec.prf sha256 pubSeed
            (WotsPlusSpec.otsAdrsBase otsPrefix chainIdx step ++ ByteArray.mk #[0]) := by
      rw [hAdrs]; simp [WotsPlusSpec.prf, append_assoc_ba]
    have hBm :
        sha256 (base24 ++ ByteArray.mk (WotsPlus.be4 step ++ [0, 0, 0]).toArray ++ ByteArray.mk #[1]) =
          WotsPlusSpec.prf sha256 pubSeed
            (WotsPlusSpec.otsAdrsBase otsPrefix chainIdx step ++ ByteArray.mk #[1]) := by
      rw [hAdrs]; simp [WotsPlusSpec.prf, append_assoc_ba]
    have hBm32 : (sha256 (base24 ++ ByteArray.mk (WotsPlus.be4 step ++ [0, 0, 0]).toArray ++ ByteArray.mk #[1])).size = 32 :=
      hSha32 _
    have hBody :
        runOps
          [ .opcode "OP_OVER", .push (.bytes (ByteArray.mk (WotsPlus.be4 step ++ [0, 0, 0]).toArray)), .opcode "OP_CAT"
          , .opcode "OP_DUP", .push (.bytes (ByteArray.mk #[0])), .opcode "OP_CAT", .opcode "OP_SHA256"
          , .swap, .push (.bytes (ByteArray.mk #[1])), .opcode "OP_CAT", .opcode "OP_SHA256"
          , .opcode "OP_ROT", .opcode "OP_XOR", .opcode "OP_CAT"
          , .push (.bigint 4), .opcode "OP_PICK", .swap, .opcode "OP_CAT", .opcode "OP_SHA256" ]
          { stack := .vBytes x :: .vBytes base24 :: .vBigint digit :: .vBytes P :: .vBytes Z :: rest
          , altstack := alt } =
        .ok { stack := .vBytes (WotsPlusSpec.tweakF sha256 pubSeed otsPrefix chainIdx step x)
                        :: .vBytes base24 :: .vBigint digit :: .vBytes P :: .vBytes Z :: rest
            , altstack := alt } := by
      rw [step_over, step_push_bytes, step_cat rfl rfl,
          step_dup, step_push_bytes, step_cat rfl rfl, step_sha256,
          step_swap, step_push_bytes, step_cat rfl rfl, step_sha256,
          step_rot, step_xor _ _ (by omega), step_cat rfl rfl,
          step_pick4, step_swap, step_cat rfl rfl, step_sha256]
      rw [hKey, hBm, xorBytes_comm]
      simp only [WotsPlusSpec.tweakF, Z, append_assoc_ba]
      exact runOps_nil _
    rw [hBody]
    exact runOps_nil _
  · simp [hle, runOps]

/-- Running the 15-step chain loop `(List.range limit).flatMap chainStep` computes
`WotsPlusSpec.chainLoop` for any `limit`. -/
theorem runOps_chainSteps_loop
    (hSha32 : ∀ b, (sha256 b).size = 32)
    (pubSeed otsPrefix : ByteArray) (chainIdx digit limit : Nat) (x : ByteArray)
    (hx : x.size = 32) (rest alt : List Value) :
    let Z := WotsPlusSpec.toByte32 0
    let P := WotsPlusSpec.toByte32 3 ++ pubSeed ++ otsPrefix
    let base24 := P ++ WotsPlusSpec.be4 chainIdx
    runOps ((List.range limit).flatMap WotsPlus.chainStep)
      { stack := .vBytes x :: .vBytes base24 :: .vBigint digit :: .vBytes P :: .vBytes Z :: rest
      , altstack := alt } =
      .ok { stack := .vBytes (WotsPlusSpec.chainLoop sha256 pubSeed otsPrefix chainIdx digit limit x)
                      :: .vBytes base24 :: .vBigint digit :: .vBytes P :: .vBytes Z :: rest
          , altstack := alt } := by
  induction limit with
  | zero => exact runOps_nil _
  | succ k ih =>
      dsimp only
      rw [List.range_succ, List.flatMap_append, List.flatMap_singleton, runOps_append_ok ih]
      have hPrev32 : (WotsPlusSpec.chainLoop sha256 pubSeed otsPrefix chainIdx digit k x).size = 32 := by
        clear ih
        induction k with
        | zero => simpa [WotsPlusSpec.chainLoop] using hx
        | succ m ihm =>
            unfold WotsPlusSpec.chainLoop
            split
            · exact hSha32 _
            · exact ihm
      exact runOps_chainStep hSha32 pubSeed otsPrefix chainIdx k digit _ hPrev32 rest alt

/-! ## Stage 2: Full single WOTS+ chain (`WotsPlus.chain`) -/

/-- Exact operational semantics of `WotsPlus.chain chainIdx`.
Accepts ANY `endptsVal : Value` whose byte coercion `asBytesNum? endptsVal = some endpts`
(covering both `.vBigint 0` before chain 0 and `.vBytes endpts` on chains `1..66`). -/
theorem runOps_chain
    (hSha32 : ∀ b, (sha256 b).size = 32)
    (pubSeed otsPrefix : ByteArray) (chainIdx digit csum : Nat)
    (hDigit : digit ≤ 15)
    (sig : ByteArray) (hSig : 32 ≤ sig.size)
    (endptsVal : Value) (endpts : ByteArray) (hEndpts : asBytesNum? endptsVal = some endpts)
    (tail alt : List Value) :
    let Z := WotsPlusSpec.toByte32 0
    let P := WotsPlusSpec.toByte32 3 ++ pubSeed ++ otsPrefix
    let sigChunk := sig.extract 0 32
    let sigRest  := sig.extract 32 sig.size
    let endpoint := WotsPlusSpec.chainFrom sha256 pubSeed otsPrefix chainIdx digit (15 - digit) sigChunk
    runOps (WotsPlus.chain chainIdx)
      { stack := .vBigint digit :: endptsVal :: .vBigint csum :: .vBytes sig :: .vBytes P :: .vBytes Z :: tail
      , altstack := alt } =
      .ok { stack := .vBytes (endpts ++ endpoint)
                      :: .vBigint ((csum + (15 - digit) : Nat) : Int)
                      :: .vBytes sigRest
                      :: .vBytes P :: .vBytes Z :: tail
          , altstack := alt } := by
  intro Z P sigChunk sigRest endpoint
  unfold WotsPlus.chain
  have hSub : (15 : Int) - (digit : Int) = ((15 - digit : Nat) : Int) := by omega
  have hPre :
      runOps
        [ op "OP_DUP", int 15, .swap, op "OP_SUB", op "OP_TOALTSTACK"
        , .swap, op "OP_TOALTSTACK"
        , .swap, op "OP_TOALTSTACK"
        , .swap, int N, op "OP_SPLIT", op "OP_TOALTSTACK"
        , int 2, op "OP_PICK", bytes (WotsPlus.be4 chainIdx), op "OP_CAT", .swap ]
        { stack := .vBigint digit :: endptsVal :: .vBigint csum :: .vBytes sig :: .vBytes P :: .vBytes Z :: tail
        , altstack := alt } =
      .ok { stack := .vBytes sigChunk :: .vBytes (P ++ WotsPlusSpec.be4 chainIdx)
                      :: .vBigint digit :: .vBytes P :: .vBytes Z :: tail
          , altstack := .vBytes sigRest :: .vBigint csum :: endptsVal :: .vBigint ((15 - digit : Nat) : Int) :: alt } := by
    simp only [op, int, bytes, N]
    rw [step_dup, step_push_int, step_swap, step_sub, hSub, step_toalt,
        step_swap, step_toalt, step_swap, step_toalt,
        step_swap, step_split sig (32 : Nat) 32 rfl hSig, step_toalt,
        step_pick2, step_push_bytes, step_cat rfl rfl, step_swap]
    exact runOps_nil _
  rw [List.append_assoc, runOps_append_ok hPre]
  have hChunk32 : sigChunk.size = 32 := by
    simp only [sigChunk, ByteArray.size_extract]; omega
  rw [runOps_append_ok (runOps_chainSteps_loop hSha32 pubSeed otsPrefix chainIdx digit 15 sigChunk hChunk32 tail _)]
  rw [WotsPlusSpec.chainLoop15_eq_chainFrom sha256 pubSeed otsPrefix chainIdx digit sigChunk hDigit]
  have hAdd : ((15 - digit : Nat) : Int) + (csum : Int) = ((csum + (15 - digit) : Nat) : Int) := by omega
  simp only [op, int]
  rw [step_nip, step_nip, step_fromalt, step_fromalt, step_fromalt, step_fromalt,
      step_rot, step_add, hAdd, step_swap, step_roll3, step_cat hEndpts rfl]
  exact runOps_nil _

/-! ## Stage 3: Message byte loop (`WotsPlus.msgByte` over `0..31`) -/

/-- Exact operational semantics of `WotsPlus.msgByte b` for non-last (`b < 31`) and
last (`b = 31`) bytes. -/
theorem runOps_msgByte
    (hSha32 : ∀ b, (sha256 b).size = 32)
    (pubSeed otsPrefix : ByteArray) (b : Nat) (hb : b < 32)
    (msg : ByteArray) (hMsg : msg.size = 32)
    (sig : ByteArray) (hSig : sig.size = 2144)
    (csum : Nat)
    (endptsVal : Value) (endpts : ByteArray) (hEndpts : asBytesNum? endptsVal = some endpts)
    (tail alt : List Value) :
    let Z := WotsPlusSpec.toByte32 0
    let P := WotsPlusSpec.toByte32 3 ++ pubSeed ++ otsPrefix
    let byte := msg.get! b
    let hi := byte.toNat / 16
    let lo := byte.toNat % 16
    let endHi := WotsPlusSpec.chainFrom sha256 pubSeed otsPrefix (2 * b) hi (15 - hi)
                   (sig.extract ((2 * b) * 32) ((2 * b + 1) * 32))
    let endLo := WotsPlusSpec.chainFrom sha256 pubSeed otsPrefix (2 * b + 1) lo (15 - lo)
                   (sig.extract ((2 * b + 1) * 32) ((2 * b + 2) * 32))
    let endpts' := endpts ++ endHi ++ endLo
    let csum' := csum + (15 - hi) + (15 - lo)
    let sigAfter := sig.extract ((2 * b + 2) * 32) 2144
    runOps (WotsPlus.msgByte b)
      { stack := .vBytes (msg.extract b 32) :: endptsVal :: .vBigint csum
                  :: .vBytes (sig.extract (2 * b * 32) 2144) :: .vBytes P :: .vBytes Z :: tail
      , altstack := alt } =
      .ok { stack := (if b = 31 then [] else [.vBytes (msg.extract (b + 1) 32)]) ++
                     (.vBytes endpts' :: .vBigint csum' :: .vBytes sigAfter :: .vBytes P :: .vBytes Z :: tail)
          , altstack := alt } := by
  intro Z P byte hi lo endHi endLo endpts' csum' sigAfter
  have hHiLe : hi ≤ 15 := by have := byte.toNat_lt; omega
  have hLoLe : lo ≤ 15 := by omega
  have hDivInt : (byte.toNat : Int) / (16 : Int) = (hi : Int) := rfl
  have hModInt : (byte.toNat : Int) % (16 : Int) = (lo : Int) := rfl
  have hSig1Ge : 32 ≤ (sig.extract (2 * b * 32) 2144).size := by
    rw [ByteArray.size_extract, hSig]; omega
  have hSig1Chunk : (sig.extract (2 * b * 32) 2144).extract 0 32 =
      sig.extract ((2 * b) * 32) ((2 * b + 1) * 32) := by
    have h := extract_extract_left sig (2 * b * 32) 2144 32 (by omega)
    simpa [Nat.add_mul] using h
  have hSig1Rest :
      (sig.extract (2 * b * 32) 2144).extract 32 (sig.extract (2 * b * 32) 2144).size =
      sig.extract ((2 * b + 1) * 32) 2144 := by
    have h := extract_extract_right sig (2 * b * 32) 2144 32 (by omega) (by omega)
    simpa [Nat.add_mul] using h
  have hSig2Ge : 32 ≤ (sig.extract ((2 * b + 1) * 32) 2144).size := by
    rw [ByteArray.size_extract, hSig]; omega
  have hSig2Chunk : (sig.extract ((2 * b + 1) * 32) 2144).extract 0 32 =
      sig.extract ((2 * b + 1) * 32) ((2 * b + 2) * 32) := by
    have h := extract_extract_left sig ((2 * b + 1) * 32) 2144 32 (by omega)
    have heq : (2 * b + 1) * 32 + 32 = (2 * b + 2) * 32 := by omega
    simpa [heq] using h
  have hSig2Rest :
      (sig.extract ((2 * b + 1) * 32) 2144).extract 32 (sig.extract ((2 * b + 1) * 32) 2144).size =
      sigAfter := by
    have h := extract_extract_right sig ((2 * b + 1) * 32) 2144 32 (by omega) (by omega)
    have heq : (2 * b + 1) * 32 + 32 = (2 * b + 2) * 32 := by omega
    simpa [sigAfter, heq] using h
  have hCatZero : ByteArray.mk #[byte] ++ ByteArray.mk (Array.replicate 1 (0 : UInt8)) =
      ByteArray.mk #[byte, 0] := by
    apply byteArray_ext_toList
    rw [toList_append, WotsPlusSpec.toList_eq_data_toList,
        WotsPlusSpec.toList_eq_data_toList, WotsPlusSpec.toList_eq_data_toList]
    simp
  unfold WotsPlus.msgByte
  by_cases hLast : b = 31
  · subst hLast
    have hSingle : msg.extract 31 32 = ByteArray.mk #[byte] := extract_singleton msg 31 (by omega)
    simp only [N, show (31 = 32 - 1) by omega, ↓reduceIte, List.nil_append, List.append_nil]
    have hNib :
        runOps
          ([ int 0, int 1, op "OP_NUM2BIN", op "OP_CAT", op "OP_BIN2NUM"
           , op "OP_DUP", int 16, op "OP_DIV", .swap, int 16, op "OP_MOD" ] ++ [op "OP_TOALTSTACK"])
          { stack := .vBytes (msg.extract 31 32) :: endptsVal :: .vBigint csum
                      :: .vBytes (sig.extract (2 * 31 * 32) 2144) :: .vBytes P :: .vBytes Z :: tail
          , altstack := alt } =
        .ok { stack := .vBigint hi :: endptsVal :: .vBigint csum
                        :: .vBytes (sig.extract (2 * 31 * 32) 2144) :: .vBytes P :: .vBytes Z :: tail
            , altstack := .vBigint lo :: alt } := by
      rw [hSingle]
      simp only [List.cons_append, List.nil_append, op, int]
      rw [step_num2bin_zero 1 1 rfl, step_cat rfl rfl, hCatZero, step_bin2num,
          decodeMinimalLE_byte_zero, step_dup, step_push_int, step_div _ 16 (by omega), hDivInt,
          step_swap, step_push_int, step_mod _ 16 (by omega), hModInt, step_toalt]
      exact runOps_nil _
    rw [List.append_assoc, List.append_assoc, runOps_append_ok hNib]
    have hC1 := runOps_chain hSha32 pubSeed otsPrefix (2 * 31) hi csum hHiLe
      (sig.extract (2 * 31 * 32) 2144) hSig1Ge endptsVal endpts hEndpts tail (.vBigint lo :: alt)
    rw [hSig1Chunk, hSig1Rest] at hC1
    rw [runOps_append_ok hC1]
    have hPopLo :
        runOps [op "OP_FROMALTSTACK"]
          { stack := .vBytes (endpts ++ endHi) :: .vBigint ((csum + (15 - hi) : Nat) : Int)
                      :: .vBytes (sig.extract ((2 * 31 + 1) * 32) 2144) :: .vBytes P :: .vBytes Z :: tail
          , altstack := .vBigint lo :: alt } =
        .ok { stack := .vBigint lo :: .vBytes (endpts ++ endHi) :: .vBigint ((csum + (15 - hi) : Nat) : Int)
                        :: .vBytes (sig.extract ((2 * 31 + 1) * 32) 2144) :: .vBytes P :: .vBytes Z :: tail
            , altstack := alt } := by
      simp only [op]; rw [step_fromalt]; exact runOps_nil _
    rw [runOps_append_ok hPopLo]
    have hC2 := runOps_chain hSha32 pubSeed otsPrefix (2 * 31 + 1) lo (csum + (15 - hi)) hLoLe
      (sig.extract ((2 * 31 + 1) * 32) 2144) hSig2Ge (.vBytes (endpts ++ endHi)) (endpts ++ endHi) rfl tail alt
    rw [hSig2Chunk, hSig2Rest] at hC2
    simpa [endpts', csum'] using hC2
  · have hMsgGe1 : 1 ≤ (msg.extract b 32).size := by
      rw [ByteArray.size_extract, hMsg]; omega
    have hMsgByte : (msg.extract b 32).extract 0 1 = ByteArray.mk #[byte] := by
      rw [extract_extract_left msg b 32 1 (by omega)]
      exact extract_singleton msg b (by omega)
    have hMsgRest : (msg.extract b 32).extract 1 (msg.extract b 32).size = msg.extract (b + 1) 32 :=
      extract_extract_right msg b 32 1 (by omega) (by omega)
    simp only [N, show ¬ (b = 32 - 1) by omega, ↓reduceIte]
    have hNib :
        runOps
          ([int 1, op "OP_SPLIT", .swap] ++
           [ int 0, int 1, op "OP_NUM2BIN", op "OP_CAT", op "OP_BIN2NUM"
           , op "OP_DUP", int 16, op "OP_DIV", .swap, int 16, op "OP_MOD" ] ++
           [op "OP_TOALTSTACK", .swap, op "OP_TOALTSTACK"])
          { stack := .vBytes (msg.extract b 32) :: endptsVal :: .vBigint csum
                      :: .vBytes (sig.extract (2 * b * 32) 2144) :: .vBytes P :: .vBytes Z :: tail
          , altstack := alt } =
        .ok { stack := .vBigint hi :: endptsVal :: .vBigint csum
                        :: .vBytes (sig.extract (2 * b * 32) 2144) :: .vBytes P :: .vBytes Z :: tail
            , altstack := .vBytes (msg.extract (b + 1) 32) :: .vBigint lo :: alt } := by
      simp only [List.cons_append, List.nil_append, op, int]
      rw [step_split (msg.extract b 32) 1 1 rfl hMsgGe1, hMsgByte, hMsgRest, step_swap,
          step_num2bin_zero 1 1 rfl, step_cat rfl rfl, hCatZero, step_bin2num,
          decodeMinimalLE_byte_zero, step_dup, step_push_int, step_div _ 16 (by omega), hDivInt,
          step_swap, step_push_int, step_mod _ 16 (by omega), hModInt,
          step_toalt, step_swap, step_toalt]
      exact runOps_nil _
    rw [List.append_assoc, List.append_assoc, List.append_assoc, runOps_append_ok hNib]
    have hC1 := runOps_chain hSha32 pubSeed otsPrefix (2 * b) hi csum hHiLe
      (sig.extract (2 * b * 32) 2144) hSig1Ge endptsVal endpts hEndpts tail
      (.vBytes (msg.extract (b + 1) 32) :: .vBigint lo :: alt)
    rw [hSig1Chunk, hSig1Rest] at hC1
    rw [runOps_append_ok hC1]
    have hMid :
        runOps [op "OP_FROMALTSTACK", op "OP_FROMALTSTACK", .swap, op "OP_TOALTSTACK"]
          { stack := .vBytes (endpts ++ endHi) :: .vBigint ((csum + (15 - hi) : Nat) : Int)
                      :: .vBytes (sig.extract ((2 * b + 1) * 32) 2144) :: .vBytes P :: .vBytes Z :: tail
          , altstack := .vBytes (msg.extract (b + 1) 32) :: .vBigint lo :: alt } =
        .ok { stack := .vBigint lo :: .vBytes (endpts ++ endHi) :: .vBigint ((csum + (15 - hi) : Nat) : Int)
                        :: .vBytes (sig.extract ((2 * b + 1) * 32) 2144) :: .vBytes P :: .vBytes Z :: tail
            , altstack := .vBytes (msg.extract (b + 1) 32) :: alt } := by
      simp only [op]; rw [step_fromalt, step_fromalt, step_swap, step_toalt]; exact runOps_nil _
    rw [runOps_append_ok hMid]
    have hC2 := runOps_chain hSha32 pubSeed otsPrefix (2 * b + 1) lo (csum + (15 - hi)) hLoLe
      (sig.extract ((2 * b + 1) * 32) 2144) hSig2Ge (.vBytes (endpts ++ endHi)) (endpts ++ endHi) rfl tail
      (.vBytes (msg.extract (b + 1) 32) :: alt)
    rw [hSig2Chunk, hSig2Rest] at hC2
    rw [runOps_append_ok hC2]
    simp only [op]; rw [step_fromalt]; exact runOps_nil _

/-- Helper: endpoints accumulated by the first `k` message bytes (`2 * k` chains). -/
private def msgEndpointsPrefix (pubSeed otsPrefix msg sig : ByteArray) (k : Nat) : List ByteArray :=
  (List.range (2 * k)).map fun i =>
    let d := (WotsPlusSpec.msgDigits msg)[i]!
    WotsPlusSpec.chainFrom sha256 pubSeed otsPrefix i d (15 - d)
      (sig.extract (i * 32) ((i + 1) * 32))

/-- Helper: checksum accumulated by the first `k` message bytes. -/
private def msgChecksumPrefix (msg : ByteArray) (k : Nat) : Nat :=
  ((msg.toList.take k).flatMap WotsPlusSpec.byteNibbles).foldl (fun acc d => acc + (15 - d)) 0

private theorem msgDigits_getElem_even (msg : ByteArray) (b : Nat) (hb : b < msg.size) :
    (WotsPlusSpec.msgDigits msg)[2 * b]! = (msg.get! b).toNat / 16 := by
  have hb' : b < msg.toList.length := by rwa [toList_length]
  rw [get!_eq_toList_getElem msg b hb]
  unfold WotsPlusSpec.msgDigits
  have h : ∀ (l : List UInt8) (b : Nat) (hb : b < l.length),
      (l.flatMap WotsPlusSpec.byteNibbles)[2 * b]! = (l[b]'hb).toNat / 16 := by
    intro l
    induction l with
    | nil => intro b hb; simp at hb
    | cons a as ih =>
        intro b hb
        cases b with
        | zero => simp [WotsPlusSpec.byteNibbles]
        | succ k =>
            have hk : k < as.length := by simpa using hb
            have hidx : 2 * (k + 1) = 2 * k + 2 := by omega
            rw [hidx, List.flatMap_cons]
            simpa [WotsPlusSpec.byteNibbles] using ih k hk
  exact h msg.toList b hb'

private theorem msgDigits_getElem_odd (msg : ByteArray) (b : Nat) (hb : b < msg.size) :
    (WotsPlusSpec.msgDigits msg)[2 * b + 1]! = (msg.get! b).toNat % 16 := by
  have hb' : b < msg.toList.length := by rwa [toList_length]
  rw [get!_eq_toList_getElem msg b hb]
  unfold WotsPlusSpec.msgDigits
  have h : ∀ (l : List UInt8) (b : Nat) (hb : b < l.length),
      (l.flatMap WotsPlusSpec.byteNibbles)[2 * b + 1]! = (l[b]'hb).toNat % 16 := by
    intro l
    induction l with
    | nil => intro b hb; simp at hb
    | cons a as ih =>
        intro b hb
        cases b with
        | zero => simp [WotsPlusSpec.byteNibbles]
        | succ k =>
            have hk : k < as.length := by simpa using hb
            have hidx : 2 * (k + 1) + 1 = (2 * k + 1) + 2 := by omega
            rw [hidx, List.flatMap_cons]
            simpa [WotsPlusSpec.byteNibbles] using ih k hk
  exact h msg.toList b hb'

private theorem msgEndpointsPrefix_succ (pubSeed otsPrefix msg sig : ByteArray)
    (b : Nat) (hb : b < msg.size) :
    concatBytes (msgEndpointsPrefix pubSeed otsPrefix msg sig (b + 1)) =
      concatBytes (msgEndpointsPrefix pubSeed otsPrefix msg sig b) ++
      WotsPlusSpec.chainFrom sha256 pubSeed otsPrefix (2 * b)
        ((msg.get! b).toNat / 16) (15 - (msg.get! b).toNat / 16)
        (sig.extract ((2 * b) * 32) ((2 * b + 1) * 32)) ++
      WotsPlusSpec.chainFrom sha256 pubSeed otsPrefix (2 * b + 1)
        ((msg.get! b).toNat % 16) (15 - (msg.get! b).toNat % 16)
        (sig.extract ((2 * b + 1) * 32) ((2 * b + 2) * 32)) := by
  unfold msgEndpointsPrefix
  have hr : 2 * (b + 1) = (2 * b + 1) + 1 := by omega
  rw [hr, List.range_succ, List.range_succ, List.map_append, List.map_append,
      List.map_singleton, List.map_singleton,
      concatBytes_append, concatBytes_append,
      concatBytes_singleton, concatBytes_singleton,
      msgDigits_getElem_even msg b hb, msgDigits_getElem_odd msg b hb]

private theorem msgChecksumPrefix_succ (msg : ByteArray) (b : Nat) (hb : b < msg.size) :
    msgChecksumPrefix msg (b + 1) =
      msgChecksumPrefix msg b + (15 - (msg.get! b).toNat / 16) + (15 - (msg.get! b).toNat % 16) := by
  unfold msgChecksumPrefix
  have hb' : b < msg.toList.length := by rwa [toList_length]
  rw [List.take_succ_eq_append_getElem hb', List.flatMap_append, List.flatMap_singleton,
      List.foldl_append, WotsPlusSpec.byteNibbles, ← get!_eq_toList_getElem msg b hb]
  rfl

/-- Running the first `k ≤ 31` message bytes `(List.range k).flatMap msgByte` accumulates
the first `2 * k` endpoints and the prefix checksum. -/
private theorem runOps_msgBytes_prefix
    (hSha32 : ∀ b, (sha256 b).size = 32)
    (pubSeed otsPrefix msg sig : ByteArray)
    (hMsg : msg.size = 32) (hSig : sig.size = 2144)
    (k : Nat) (hk : k ≤ 31) (tail alt : List Value) :
    let Z := WotsPlusSpec.toByte32 0
    let P := WotsPlusSpec.toByte32 3 ++ pubSeed ++ otsPrefix
    runOps ((List.range k).flatMap WotsPlus.msgByte)
      { stack := .vBytes msg :: .vBigint 0 :: .vBigint 0 :: .vBytes sig :: .vBytes P :: .vBytes Z :: tail
      , altstack := alt } =
      .ok { stack := .vBytes (msg.extract k 32)
                      :: (if k = 0 then .vBigint 0
                          else .vBytes (concatBytes (msgEndpointsPrefix pubSeed otsPrefix msg sig k)))
                      :: .vBigint (msgChecksumPrefix msg k)
                      :: .vBytes (sig.extract (2 * k * 32) 2144)
                      :: .vBytes P :: .vBytes Z :: tail
          , altstack := alt } := by
  induction k with
  | zero =>
      have hMsgFull : msg.extract 0 32 = msg := by
        apply byteArray_ext_toList
        rw [toList_extract, List.drop_zero, Nat.sub_zero, ← hMsg, ← toList_length, List.take_length]
      have hSigFull : sig.extract 0 2144 = sig := by
        apply byteArray_ext_toList
        rw [toList_extract, List.drop_zero, Nat.sub_zero, ← hSig, ← toList_length, List.take_length]
      simp [msgChecksumPrefix, hMsgFull, hSigFull, runOps]
  | succ b ih =>
      dsimp only
      rw [List.range_succ, List.flatMap_append, List.flatMap_singleton]
      rw [runOps_append_ok (ih (by omega))]
      have hEndpts :
          asBytesNum? (if b = 0 then .vBigint 0
                       else .vBytes (concatBytes (msgEndpointsPrefix pubSeed otsPrefix msg sig b))) =
          some (concatBytes (msgEndpointsPrefix pubSeed otsPrefix msg sig b)) := by
        split
        · rename_i hb0
          subst hb0
          simp [msgEndpointsPrefix, concatBytes_nil, encodeMinimalLE_zero_ba]
        · rfl
      have hStep := runOps_msgByte hSha32 pubSeed otsPrefix b (by omega) msg hMsg sig hSig
        (msgChecksumPrefix msg b) _ (concatBytes (msgEndpointsPrefix pubSeed otsPrefix msg sig b))
        hEndpts tail alt
      have hNotLast : b ≠ 31 := by omega
      simp only [hNotLast, ↓reduceIte, List.singleton_append] at hStep
      rw [hStep, ← msgEndpointsPrefix_succ pubSeed otsPrefix msg sig b (by omega),
          ← msgChecksumPrefix_succ msg b (by omega)]
      have h2 : 2 * b + 2 = 2 * (b + 1) := by omega
      simp [h2]

/-- Running all 32 message bytes `(List.range 32).flatMap msgByte` consumes `msg`
completely and produces all 64 message chain endpoints and the exact RFC 8391 checksum. -/
theorem runOps_msgBytes_all
    (hSha32 : ∀ b, (sha256 b).size = 32)
    (pubSeed otsPrefix msg sig : ByteArray)
    (hMsg : msg.size = 32) (hSig : sig.size = 2144) (tail alt : List Value) :
    let Z := WotsPlusSpec.toByte32 0
    let P := WotsPlusSpec.toByte32 3 ++ pubSeed ++ otsPrefix
    runOps ((List.range 32).flatMap WotsPlus.msgByte)
      { stack := .vBytes msg :: .vBigint 0 :: .vBigint 0 :: .vBytes sig :: .vBytes P :: .vBytes Z :: tail
      , altstack := alt } =
      .ok { stack := .vBytes (concatBytes (msgEndpointsPrefix pubSeed otsPrefix msg sig 32))
                      :: .vBigint (WotsPlusSpec.checksum msg)
                      :: .vBytes (sig.extract 2048 2144)
                      :: .vBytes P :: .vBytes Z :: tail
          , altstack := alt } := by
  dsimp only
  have h32 : List.range 32 = List.range 31 ++ [31] := List.range_succ
  rw [h32, List.flatMap_append, List.flatMap_singleton]
  rw [runOps_append_ok (runOps_msgBytes_prefix hSha32 pubSeed otsPrefix msg sig hMsg hSig 31 (by omega) tail alt)]
  simp only [show (31 ≠ 0) by omega, ↓reduceIte]
  have hLast := runOps_msgByte hSha32 pubSeed otsPrefix 31 (by omega) msg hMsg sig hSig
    (msgChecksumPrefix msg 31)
    (.vBytes (concatBytes (msgEndpointsPrefix pubSeed otsPrefix msg sig 31)))
    (concatBytes (msgEndpointsPrefix pubSeed otsPrefix msg sig 31))
    rfl tail alt
  simp only [↓reduceIte, List.nil_append] at hLast
  rw [hLast, ← msgEndpointsPrefix_succ pubSeed otsPrefix msg sig 31 (by omega),
      ← msgChecksumPrefix_succ msg 31 (by omega)]
  have hCsumEq : msgChecksumPrefix msg 32 = WotsPlusSpec.checksum msg := by
    unfold msgChecksumPrefix WotsPlusSpec.checksum WotsPlusSpec.msgDigits
    rw [show msg.toList.take 32 = msg.toList by
          rw [← hMsg, ← toList_length, List.take_length]]
  rw [hCsumEq]

/-! ## Stage 4: Checksum extraction & 3 checksum chains (`checksumChain 0..2`) -/

theorem runOps_checksumChain
    (hSha32 : ∀ b, (sha256 b).size = 32)
    (pubSeed otsPrefix : ByteArray) (c digit : Nat) (hDigit : digit ≤ 15)
    (endpts sig : ByteArray) (hSig : 32 ≤ sig.size)
    (tail altRest : List Value) :
    let Z := WotsPlusSpec.toByte32 0
    let P := WotsPlusSpec.toByte32 3 ++ pubSeed ++ otsPrefix
    let endpoint := WotsPlusSpec.chainFrom sha256 pubSeed otsPrefix (64 + c) digit (15 - digit)
                      (sig.extract 0 32)
    runOps (WotsPlus.checksumChain c)
      { stack := .vBytes endpts :: .vBytes sig :: .vBytes P :: .vBytes Z :: tail
      , altstack := .vBigint digit :: altRest } =
      .ok { stack := .vBytes (endpts ++ endpoint)
                      :: .vBytes (sig.extract 32 sig.size)
                      :: .vBytes P :: .vBytes Z :: tail
          , altstack := altRest } := by
  intro Z P endpoint
  unfold WotsPlus.checksumChain
  have hPre :
      runOps [op "OP_TOALTSTACK", int 0, op "OP_FROMALTSTACK", op "OP_FROMALTSTACK"]
        { stack := .vBytes endpts :: .vBytes sig :: .vBytes P :: .vBytes Z :: tail
        , altstack := .vBigint digit :: altRest } =
      .ok { stack := .vBigint digit :: .vBytes endpts :: .vBigint 0
                      :: .vBytes sig :: .vBytes P :: .vBytes Z :: tail
          , altstack := altRest } := by
    simp only [op, int]; rw [step_toalt, step_push_int, step_fromalt, step_fromalt]; exact runOps_nil _
  rw [List.append_assoc, runOps_append_ok hPre]
  have hC := runOps_chain hSha32 pubSeed otsPrefix (64 + c) digit 0 hDigit sig hSig
    (.vBytes endpts) endpts rfl tail altRest
  rw [show (0 : Int) = ((0 : Nat) : Int) from rfl, show WotsPlus.LEN1 = 64 from rfl, runOps_append_ok hC]
  rw [step_swap, step_drop]
  exact runOps_nil _

/-- After all 64 message chains + 3 checksum chains, the accumulated buffer is
`concatBytes (WotsPlusSpec.pkFromSig sha256 msg sig pubSeed otsPrefix)`. -/
private theorem concatBytes_pkFromSig_split
    (pubSeed otsPrefix msg sig : ByteArray) (hMsg : msg.size = 32) :
    let c := WotsPlusSpec.checksum msg
    let d64 := (c / 256) % 16
    let d65 := (c / 16) % 16
    let d66 := c % 16
    concatBytes (WotsPlusSpec.pkFromSig sha256 msg sig pubSeed otsPrefix) =
      concatBytes (msgEndpointsPrefix pubSeed otsPrefix msg sig 32) ++
      WotsPlusSpec.chainFrom sha256 pubSeed otsPrefix 64 d64 (15 - d64) (sig.extract 2048 2080) ++
      WotsPlusSpec.chainFrom sha256 pubSeed otsPrefix 65 d65 (15 - d65) (sig.extract 2080 2112) ++
      WotsPlusSpec.chainFrom sha256 pubSeed otsPrefix 66 d66 (15 - d66) (sig.extract 2112 2144) := by
  intro c d64 d65 d66
  have hLen64 : (WotsPlusSpec.msgDigits msg).length = 64 := by
    rw [WotsPlusSpec.msgDigits_length, hMsg]
  have hPrefixEq :
      (List.range 64).map (fun i =>
        let d := (WotsPlusSpec.allDigits msg)[i]!
        WotsPlusSpec.chainFrom sha256 pubSeed otsPrefix i d (15 - d)
          (sig.extract (i * 32) ((i + 1) * 32))) =
      msgEndpointsPrefix pubSeed otsPrefix msg sig 32 := by
    unfold msgEndpointsPrefix
    apply List.map_congr_left
    intro i hi
    rw [List.mem_range] at hi
    have hget : (WotsPlusSpec.allDigits msg)[i]! = (WotsPlusSpec.msgDigits msg)[i]! := by
      simp only [WotsPlusSpec.allDigits, List.getElem!_eq_getElem?_getD,
        List.getElem?_append_left (by omega : i < (WotsPlusSpec.msgDigits msg).length)]
    rw [hget]
  have h64 : (WotsPlusSpec.allDigits msg)[64]! = d64 := by
    simp only [WotsPlusSpec.allDigits, WotsPlusSpec.csumDigits, List.getElem!_eq_getElem?_getD,
      List.getElem?_append_right (by omega : (WotsPlusSpec.msgDigits msg).length ≤ 64), hLen64]
    rfl
  have h65 : (WotsPlusSpec.allDigits msg)[65]! = d65 := by
    simp only [WotsPlusSpec.allDigits, WotsPlusSpec.csumDigits, List.getElem!_eq_getElem?_getD,
      List.getElem?_append_right (by omega : (WotsPlusSpec.msgDigits msg).length ≤ 65), hLen64]
    rfl
  have h66 : (WotsPlusSpec.allDigits msg)[66]! = d66 := by
    simp only [WotsPlusSpec.allDigits, WotsPlusSpec.csumDigits, List.getElem!_eq_getElem?_getD,
      List.getElem?_append_right (by omega : (WotsPlusSpec.msgDigits msg).length ≤ 66), hLen64]
    rfl
  unfold WotsPlusSpec.pkFromSig
  have hr67 : List.range WotsPlusSpec.LEN = List.range 64 ++ [64] ++ [65] ++ [66] := by
    change List.range 67 = List.range 64 ++ [64] ++ [65] ++ [66]
    rw [List.range_succ, List.range_succ, List.range_succ]
  rw [hr67, List.map_append, List.map_append, List.map_append,
      List.map_singleton, List.map_singleton, List.map_singleton,
      concatBytes_append, concatBytes_append, concatBytes_append,
      concatBytes_singleton, concatBytes_singleton, concatBytes_singleton]
  simp only [WotsPlusSpec.N, hPrefixEq, h64, h65, h66]

/-! ## Stage 5: XMSS L-tree (`ltreeNode`, `ltreeLevel`, `ltree`) -/

theorem runOps_ltreeNode
    (hSha32 : ∀ b, (sha256 b).size = 32)
    (pubSeed ltreePrefix : ByteArray) (height idx : Nat)
    (left right restBuf : ByteArray)
    (hLeft : left.size = 32) (hRight : right.size = 32)
    (accVal : Value) (acc : ByteArray) (hAcc : asBytesNum? accVal = some acc)
    (tail alt : List Value) :
    let PL := WotsPlusSpec.toByte32 3 ++ pubSeed ++ ltreePrefix
    let node := WotsPlusSpec.tweakH sha256 pubSeed ltreePrefix height idx left right
    runOps (WotsPlus.ltreeNode height idx)
      { stack := .vBytes (left ++ right ++ restBuf) :: accVal :: .vBytes PL :: tail
      , altstack := alt } =
      .ok { stack := .vBytes restBuf :: .vBytes (acc ++ node) :: .vBytes PL :: tail
          , altstack := alt } := by
  intro PL node
  have hPair64 : (left ++ right).size = 64 := by rw [size_append_ba, hLeft, hRight]
  have hGe64 : 64 ≤ (left ++ right ++ restBuf).size := by
    rw [size_append_ba, hPair64]; omega
  have hSplitL : (left ++ right ++ restBuf).extract 0 64 = left ++ right := by
    rw [← hPair64]; exact extract_append_left (left ++ right) restBuf
  have hSplitR :
      (left ++ right ++ restBuf).extract 64 (left ++ right ++ restBuf).size = restBuf := by
    rw [← hPair64]; exact extract_append_right (left ++ right) restBuf
  have hAdrs :
      PL ++ ByteArray.mk (WotsPlus.be4 height ++ WotsPlus.be4 idx ++ [0, 0, 0]).toArray =
        WotsPlusSpec.toByte32 3 ++ pubSeed ++ WotsPlusSpec.ltreeAdrsBase ltreePrefix height idx := by
    simp only [PL, WotsPlusSpec.ltreeAdrsBase, byteArray_mk_append, wotsBe4_eq_spec, append_assoc_ba]
  have hBm0 :
      sha256 (PL ++ ByteArray.mk (WotsPlus.be4 height ++ WotsPlus.be4 idx ++ [0, 0, 0]).toArray ++ ByteArray.mk #[1]) =
        WotsPlusSpec.prf sha256 pubSeed
          (WotsPlusSpec.ltreeAdrsBase ltreePrefix height idx ++ ByteArray.mk #[1]) := by
    rw [hAdrs]; simp [WotsPlusSpec.prf, append_assoc_ba]
  have hBm1 :
      sha256 (PL ++ ByteArray.mk (WotsPlus.be4 height ++ WotsPlus.be4 idx ++ [0, 0, 0]).toArray ++ ByteArray.mk #[2]) =
        WotsPlusSpec.prf sha256 pubSeed
          (WotsPlusSpec.ltreeAdrsBase ltreePrefix height idx ++ ByteArray.mk #[2]) := by
    rw [hAdrs]; simp [WotsPlusSpec.prf, append_assoc_ba]
  have hKey :
      sha256 (PL ++ ByteArray.mk (WotsPlus.be4 height ++ WotsPlus.be4 idx ++ [0, 0, 0]).toArray ++ ByteArray.mk #[0]) =
        WotsPlusSpec.prf sha256 pubSeed
          (WotsPlusSpec.ltreeAdrsBase ltreePrefix height idx ++ ByteArray.mk #[0]) := by
    rw [hAdrs]; simp [WotsPlusSpec.prf, append_assoc_ba]
  have hMasks64 :
      (sha256 (PL ++ ByteArray.mk (WotsPlus.be4 height ++ WotsPlus.be4 idx ++ [0, 0, 0]).toArray ++ ByteArray.mk #[1]) ++
       sha256 (PL ++ ByteArray.mk (WotsPlus.be4 height ++ WotsPlus.be4 idx ++ [0, 0, 0]).toArray ++ ByteArray.mk #[2])).size = 64 := by
    rw [size_append_ba, hSha32, hSha32]
  have hTag1 :
      ByteArray.mk (Array.replicate 31 (0 : UInt8)) ++ ByteArray.mk #[1] =
        WotsPlusSpec.toByte32 1 := by
    rw [WotsPlusSpec.toByte32_eq_zero31_append]; rfl
  unfold WotsPlus.ltreeNode
  simp only [op, int, bytes]
  rw [step_split (left ++ right ++ restBuf) 64 64 rfl hGe64, hSplitL, hSplitR, step_toalt,
      step_pick2, step_push_bytes, step_cat rfl rfl,
      step_dup, step_push_bytes, step_cat rfl rfl, step_sha256,
      step_swap, step_dup, step_push_bytes, step_cat rfl rfl, step_sha256,
      step_swap, step_push_bytes, step_cat rfl rfl, step_sha256,
      step_toalt, step_cat rfl rfl, step_xor _ _ (by omega),
      step_fromalt, step_swap, step_cat rfl rfl,
      step_num2bin_zero 31 31 rfl, step_push_int,
      step_cat rfl asBytesNum?_vBigint_one, hTag1,
      step_swap, step_cat rfl rfl, step_sha256,
      step_cat hAcc rfl, step_fromalt]
  rw [hBm0, hBm1, hKey]
  simp only [node, WotsPlusSpec.tweakH, append_assoc_ba]
  exact runOps_nil _

/-- Running `(List.range k).flatMap (ltreeNode height)` starting at index `idx`
compresses the first `k` pairs of `nodes` into `acc ++ concatBytes (ltreeLevelGo ...)`. -/
private theorem runOps_ltreeNodes_go
    (hSha32 : ∀ b, (sha256 b).size = 32)
    (pubSeed ltreePrefix : ByteArray) (height idx : Nat)
    (nodes : List ByteArray) (hNodes : ∀ x ∈ nodes, x.size = 32)
    (accVal : Value) (acc : ByteArray) (hAcc : asBytesNum? accVal = some acc)
    (tail alt : List Value) :
    let PL := WotsPlusSpec.toByte32 3 ++ pubSeed ++ ltreePrefix
    let pairs := nodes.length / 2
    let remNodes := nodes.drop (2 * pairs)
    let outPairs := (WotsPlusSpec.ltreeLevelGo sha256 pubSeed ltreePrefix height idx nodes).take pairs
    runOps ((List.range pairs).flatMap (fun j => WotsPlus.ltreeNode height (idx + j)))
      { stack := .vBytes (concatBytes nodes) :: accVal :: .vBytes PL :: tail
      , altstack := alt } =
      .ok { stack := .vBytes (concatBytes remNodes)
                      :: (if pairs = 0 then accVal else .vBytes (acc ++ concatBytes outPairs))
                      :: .vBytes PL :: tail
          , altstack := alt } := by
  match nodes with
  | [] => simp [runOps]
  | [single] => simp [runOps]
  | left :: right :: rest =>
      intro PL
      dsimp only
      have hLeft : left.size = 32 := hNodes left (by simp)
      have hRight : right.size = 32 := hNodes right (by simp)
      have hRest : ∀ x ∈ rest, x.size = 32 := fun x hx => hNodes x (by simp [hx])
      have hPairs : (left :: right :: rest).length / 2 = rest.length / 2 + 1 := by
        simp; omega
      have hRange :
          (List.range (rest.length / 2 + 1)).flatMap (fun j => WotsPlus.ltreeNode height (idx + j)) =
          WotsPlus.ltreeNode height idx ++
          (List.range (rest.length / 2)).flatMap (fun j => WotsPlus.ltreeNode height ((idx + 1) + j)) := by
        rw [List.range_succ_eq_map, List.flatMap_cons, List.flatMap_map]
        simp only [Nat.add_zero]
        congr 1
        have hfun : (fun x => WotsPlus.ltreeNode height (idx + (x + 1))) =
                    (fun j => WotsPlus.ltreeNode height (idx + 1 + j)) := by
          funext j; congr 1; omega
        exact congrArg (List.flatMap · (List.range (rest.length / 2))) hfun
      rw [hPairs, hRange]
      have hCat : concatBytes (left :: right :: rest) = left ++ right ++ concatBytes rest := by
        rw [concatBytes_cons, concatBytes_cons, append_assoc_ba]
      rw [hCat]
      have hFirst := runOps_ltreeNode hSha32 pubSeed ltreePrefix height idx left right
        (concatBytes rest) hLeft hRight accVal acc hAcc tail alt
      rw [runOps_append_ok hFirst]
      have hRec := runOps_ltreeNodes_go hSha32 pubSeed ltreePrefix height (idx + 1) rest hRest
        (.vBytes (acc ++ WotsPlusSpec.tweakH sha256 pubSeed ltreePrefix height idx left right))
        (acc ++ WotsPlusSpec.tweakH sha256 pubSeed ltreePrefix height idx left right)
        rfl tail alt
      rw [hRec]
      have hDropEq :
          (left :: right :: rest).drop (2 * (rest.length / 2 + 1)) = rest.drop (2 * (rest.length / 2)) := by
        have h : 2 * (rest.length / 2 + 1) = (2 * (rest.length / 2)) + 2 := by omega
        rw [h]; rfl
      have hOutEq :
          (WotsPlusSpec.ltreeLevelGo sha256 pubSeed ltreePrefix height idx (left :: right :: rest)).take
            (rest.length / 2 + 1) =
          WotsPlusSpec.tweakH sha256 pubSeed ltreePrefix height idx left right ::
            (WotsPlusSpec.ltreeLevelGo sha256 pubSeed ltreePrefix height (idx + 1) rest).take
              (rest.length / 2) := by
        simp [WotsPlusSpec.ltreeLevelGo]
      rw [hDropEq, hOutEq, concatBytes_cons]
      by_cases h0 : rest.length / 2 = 0
      · simp [h0, concatBytes_nil, PL]
      · simp [h0, append_assoc_ba, PL]

/-- Split `ltreeLevelGo` into the `xs.length / 2` compressed pairs plus the optional
trailing odd node `xs.drop (2 * (xs.length / 2))`. -/
private theorem ltreeLevelGo_eq_take_append_drop
    (pubSeed ltreePrefix : ByteArray) (height idx : Nat) (xs : List ByteArray) :
    WotsPlusSpec.ltreeLevelGo sha256 pubSeed ltreePrefix height idx xs =
      (WotsPlusSpec.ltreeLevelGo sha256 pubSeed ltreePrefix height idx xs).take (xs.length / 2) ++
      xs.drop (2 * (xs.length / 2)) := by
  match xs with
  | [] => simp [WotsPlusSpec.ltreeLevelGo]
  | [_] => simp [WotsPlusSpec.ltreeLevelGo]
  | a :: b :: bs =>
      have hdiv : (a :: b :: bs).length / 2 = bs.length / 2 + 1 := by simp; omega
      have hdrop : (a :: b :: bs).drop (2 * (bs.length / 2 + 1)) = bs.drop (2 * (bs.length / 2)) := by
        have h : 2 * (bs.length / 2 + 1) = 2 * (bs.length / 2) + 2 := by omega
        rw [h]; rfl
      rw [hdiv, hdrop]
      simp only [WotsPlusSpec.ltreeLevelGo, List.take_succ_cons, List.cons_append]
      congr 1
      exact ltreeLevelGo_eq_take_append_drop pubSeed ltreePrefix height (idx + 1) bs

/-- Exact operational semantics of one full L-tree level (`WotsPlus.ltreeLevel`). -/
theorem runOps_ltreeLevel
    (hSha32 : ∀ b, (sha256 b).size = 32)
    (pubSeed ltreePrefix : ByteArray) (height : Nat)
    (nodes : List ByteArray) (hLenGe2 : 2 ≤ nodes.length)
    (hNodes : ∀ x ∈ nodes, x.size = 32) (tail alt : List Value) :
    let PL := WotsPlusSpec.toByte32 3 ++ pubSeed ++ ltreePrefix
    runOps (WotsPlus.ltreeLevel height nodes.length)
      { stack := .vBytes (concatBytes nodes) :: .vBigint 0 :: .vBytes PL :: tail
      , altstack := alt } =
      .ok { stack := .vBytes (concatBytes (WotsPlusSpec.ltreeLevel sha256 pubSeed ltreePrefix height nodes))
                      :: .vBigint 0 :: .vBytes PL :: tail
          , altstack := alt } := by
  intro PL
  unfold WotsPlus.ltreeLevel
  have hMain := runOps_ltreeNodes_go hSha32 pubSeed ltreePrefix height 0 nodes hNodes
    (.vBigint 0) ByteArray.empty (by simp [encodeMinimalLE_zero_ba]) tail alt
  have hPairsPos : nodes.length / 2 ≠ 0 := by omega
  simp only [Nat.zero_add, hPairsPos, ↓reduceIte, empty_append_ba] at hMain
  rw [List.append_assoc, runOps_append_ok hMain]
  have hRel := ltreeLevelGo_eq_take_append_drop pubSeed ltreePrefix height 0 nodes
  by_cases hOdd : nodes.length % 2 = 1
  · simp only [hOdd, ↓reduceIte, List.cons_append, List.nil_append, op]
    rw [step_cat rfl rfl, step_op0, step_swap, ← concatBytes_append, ← hRel]
    exact runOps_nil _
  · simp only [hOdd, ↓reduceIte, List.cons_append, List.nil_append, op]
    rw [step_drop, step_op0, step_swap]
    have hDropNil : nodes.drop (2 * (nodes.length / 2)) = [] := by
      apply List.drop_eq_nil_of_le
      omega
    have hTakeAll :
        (WotsPlusSpec.ltreeLevelGo sha256 pubSeed ltreePrefix height 0 nodes).take (nodes.length / 2) =
        WotsPlusSpec.ltreeLevel sha256 pubSeed ltreePrefix height nodes := by
      rw [hDropNil, List.append_nil] at hRel
      exact hRel.symm
    rw [hTakeAll]
    exact runOps_nil _

/-- Exact operational semantics of `WotsPlus.ltree` on any 67-element list of 32-byte nodes. -/
theorem runOps_ltree
    (hSha32 : ∀ b, (sha256 b).size = 32)
    (pubSeed ltreePrefix : ByteArray)
    (nodes : List ByteArray) (hLen : nodes.length = 67)
    (hNodes : ∀ x ∈ nodes, x.size = 32) (tail alt : List Value) :
    let PL := WotsPlusSpec.toByte32 3 ++ pubSeed ++ ltreePrefix
    runOps WotsPlus.ltree
      { stack := .vBytes (concatBytes nodes) :: .vBigint 0 :: .vBytes PL :: tail
      , altstack := alt } =
      .ok { stack := .vBytes (WotsPlusSpec.ltree sha256 pubSeed ltreePrefix nodes)
                      :: .vBigint 0 :: .vBytes PL :: tail
          , altstack := alt } := by
  intro PL
  have hGo :
      ∀ (fuel height : Nat) (ns : List ByteArray),
        (∀ x ∈ ns, x.size = 32) →
        runOps (WotsPlus.ltree.go height ns.length fuel)
          { stack := .vBytes (concatBytes ns) :: .vBigint 0 :: .vBytes PL :: tail
          , altstack := alt } =
        .ok { stack := .vBytes (concatBytes (WotsPlusSpec.ltreeGo sha256 pubSeed ltreePrefix height fuel ns))
                        :: .vBigint 0 :: .vBytes PL :: tail
            , altstack := alt } := by
    intro fuel
    induction fuel with
    | zero =>
        intro height ns _
        simp [WotsPlus.ltree.go, WotsPlusSpec.ltreeGo, runOps]
    | succ f ih =>
        intro height ns hns
        unfold WotsPlus.ltree.go WotsPlusSpec.ltreeGo
        by_cases h1 : ns.length ≤ 1
        · simp [h1, runOps]
        · simp only [h1, ↓reduceIte]
          have hStep := runOps_ltreeLevel hSha32 pubSeed ltreePrefix height ns (by omega) hns tail alt
          rw [runOps_append_ok hStep]
          have hNextLen :
              (WotsPlusSpec.ltreeLevel sha256 pubSeed ltreePrefix height ns).length =
              (ns.length + 1) / 2 := WotsPlusSpec.ltreeLevel_length _ _ _ _ _
          have hNext32 :
              ∀ x ∈ WotsPlusSpec.ltreeLevel sha256 pubSeed ltreePrefix height ns, x.size = 32 :=
            WotsPlusSpec.ltreeLevelGo_all_size32 hSha32 pubSeed ltreePrefix height 0 ns hns
          rw [← hNextLen]
          exact ih (height + 1) (WotsPlusSpec.ltreeLevel sha256 pubSeed ltreePrefix height ns) hNext32
  have h0 := hGo 8 0 nodes hNodes
  rw [hLen] at h0
  change runOps (WotsPlus.ltree.go 0 WotsPlus.LEN 8) _ = _
  rw [show WotsPlus.LEN = 67 from rfl, h0]
  have hResLen := WotsPlusSpec.ltreeGo_length_of_67 sha256 pubSeed ltreePrefix nodes hLen
  unfold WotsPlusSpec.ltree
  cases hres : WotsPlusSpec.ltreeGo sha256 pubSeed ltreePrefix 0 8 nodes with
  | nil => simp [hres] at hResLen
  | cons r rs =>
      cases rs with
      | nil => simp [concatBytes_singleton]
      | cons _ _ => simp [hres] at hResLen

/-! ## Stage 6: Full `wotsPlusBodyOps` — valid-length soundness & all abort paths -/

/-- Exact operational semantics of `WotsPlus.wotsPlusBodyOps` for all valid-length
`msg` (`32B`), `sig` (`2144B`), and `pubkey` (`≥ 72B`, including both `= 104B` and `≠ 104B`).
Preserves arbitrary underlying stack `tail` and altstack `alt`. -/
theorem runOps_wotsPlusBodyOps_valid
    (hSha32 : ∀ b, (sha256 b).size = 32)
    (msg sig pubkey : ByteArray)
    (hMsg : msg.size = 32) (hSig : sig.size = 2144) (hPk : 72 ≤ pubkey.size)
    (tail alt : List Value) :
    runOps WotsPlus.wotsPlusBodyOps
      { stack := .vBytes pubkey :: .vBytes sig :: .vBytes msg :: tail
      , altstack := alt } =
      .ok { stack := .vBool (WotsPlusSpec.verifyWOTSPlus sha256 msg sig pubkey) :: tail
          , altstack := alt } := by
  let pubSeed := pubkey.extract 0 32
  let otsPrefix := pubkey.extract 32 52
  let ltreePrefix := pubkey.extract 52 72
  let expectedLeaf := pubkey.extract 72 pubkey.size
  let Z := WotsPlusSpec.toByte32 0
  let P := WotsPlusSpec.toByte32 3 ++ pubSeed ++ otsPrefix
  let PL := WotsPlusSpec.toByte32 3 ++ pubSeed ++ ltreePrefix
  have hPk1Ge : 32 ≤ pubkey.size := by omega
  have hPk2Ge : 20 ≤ (pubkey.extract 32 pubkey.size).size := by
    rw [ByteArray.size_extract]; omega
  have hOtsEq : (pubkey.extract 32 pubkey.size).extract 0 20 = otsPrefix :=
    extract_extract_left pubkey 32 pubkey.size 20 (by omega)
  have hPkRest2 :
      (pubkey.extract 32 pubkey.size).extract 20 (pubkey.extract 32 pubkey.size).size =
      pubkey.extract 52 pubkey.size :=
    extract_extract_right pubkey 32 pubkey.size 20 (by omega) (Nat.le_refl _)
  have hPk3Ge : 20 ≤ (pubkey.extract 52 pubkey.size).size := by
    rw [ByteArray.size_extract]; omega
  have hLtreeEq : (pubkey.extract 52 pubkey.size).extract 0 20 = ltreePrefix :=
    extract_extract_left pubkey 52 pubkey.size 20 (by omega)
  have hLeafEq :
      (pubkey.extract 52 pubkey.size).extract 20 (pubkey.extract 52 pubkey.size).size =
      expectedLeaf :=
    extract_extract_right pubkey 52 pubkey.size 20 (by omega) (Nat.le_refl _)
  have hTag0 : ByteArray.mk (Array.replicate 32 (0 : UInt8)) = Z :=
    WotsPlusSpec.toByte32_zero_eq_zero32.symm
  have hTag3 :
      ByteArray.mk (Array.replicate 31 (0 : UInt8)) ++ ByteArray.mk #[3] =
        WotsPlusSpec.toByte32 3 := by
    rw [WotsPlusSpec.toByte32_eq_zero31_append]; rfl
  -- Preamble (lines 121-134 of Stack/WotsPlus.lean)
  have hPreamble :
      runOps
        [ .rot, op "OP_SIZE", int N, op "OP_EQUALVERIFY"
        , op "OP_ROT", op "OP_ROT"
        , int N, op "OP_SPLIT"
        , int ADDRESS_BYTES, op "OP_SPLIT"
        , int ADDRESS_BYTES, op "OP_SPLIT"
        , op "OP_TOALTSTACK"
        , int 0, int 32, op "OP_NUM2BIN", int 3, op "OP_ROLL"
        , int 0, int 31, op "OP_NUM2BIN", int 3, op "OP_CAT"
        , .swap, op "OP_CAT"
        , op "OP_ROT", op "OP_OVER", .swap, op "OP_CAT", op "OP_TOALTSTACK"
        , op "OP_ROT", op "OP_CAT"
        , op "OP_2SWAP"
        , op "OP_SIZE", int SIG_BYTES, op "OP_EQUALVERIFY"
        , int 0, op "OP_0", int 3, op "OP_ROLL" ]
        { stack := .vBytes pubkey :: .vBytes sig :: .vBytes msg :: tail
        , altstack := alt } =
      .ok { stack := .vBytes msg :: .vBigint 0 :: .vBigint 0 :: .vBytes sig
                      :: .vBytes P :: .vBytes Z :: tail
          , altstack := .vBytes PL :: .vBytes expectedLeaf :: alt } := by
    simp only [op, int, N, ADDRESS_BYTES, SIG_BYTES]
    rw [step_rot_typed, step_size, step_push_int,
        step_equalverify_int_ok (msg.size : Int) (32 : Nat) (by omega),
        step_rot, step_rot,
        step_split pubkey (32 : Nat) 32 rfl hPk1Ge,
        step_split (pubkey.extract 32 pubkey.size) (20 : Nat) 20 rfl hPk2Ge, hOtsEq, hPkRest2,
        step_split (pubkey.extract 52 pubkey.size) (20 : Nat) 20 rfl hPk3Ge, hLtreeEq, hLeafEq,
        step_toalt,
        step_num2bin_zero 32 32 rfl, hTag0, step_roll3,
        step_num2bin_zero 31 31 rfl, step_push_int,
        step_cat rfl asBytesNum?_vBigint_three, hTag3,
        step_swap, step_cat rfl rfl,
        step_rot, step_over, step_swap, step_cat rfl rfl, step_toalt,
        step_rot, step_cat rfl rfl,
        step_2swap,
        step_size, step_push_int,
        step_equalverify_int_ok (sig.size : Int) ((67 * 32 : Nat) : Int) (by omega),
        step_push_int, step_op0, step_roll3]
    exact runOps_nil _
  unfold WotsPlus.wotsPlusBodyOps
  rw [List.append_assoc, List.append_assoc, List.append_assoc,
      List.append_assoc, List.append_assoc]
  rw [runOps_append_ok hPreamble]
  have hMsgAll := runOps_msgBytes_all hSha32 pubSeed otsPrefix msg sig hMsg hSig
    tail (.vBytes PL :: .vBytes expectedLeaf :: alt)
  dsimp only [N]
  rw [runOps_append_ok hMsgAll]
  -- Checksum digit extraction (lines 136-139)
  let c := WotsPlusSpec.checksum msg
  let d64 := (c / 256) % 16
  let d65 := (c / 16) % 16
  let d66 := c % 16
  have hCsumExtract :
      runOps
        [ .swap
        , op "OP_DUP", int 16, op "OP_MOD", op "OP_TOALTSTACK"
        , op "OP_DUP", int 16, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK"
        , int 256, op "OP_DIV", int 16, op "OP_MOD", op "OP_TOALTSTACK" ]
        { stack := .vBytes (concatBytes (msgEndpointsPrefix pubSeed otsPrefix msg sig 32))
                    :: .vBigint c :: .vBytes (sig.extract 2048 2144) :: .vBytes P :: .vBytes Z :: tail
        , altstack := .vBytes PL :: .vBytes expectedLeaf :: alt } =
      .ok { stack := .vBytes (concatBytes (msgEndpointsPrefix pubSeed otsPrefix msg sig 32))
                      :: .vBytes (sig.extract 2048 2144) :: .vBytes P :: .vBytes Z :: tail
          , altstack := .vBigint d64 :: .vBigint d65 :: .vBigint d66
                        :: .vBytes PL :: .vBytes expectedLeaf :: alt } := by
    have hmod16 : (c : Int) % (16 : Int) = (d66 : Int) := rfl
    have hdiv16 : (c : Int) / (16 : Int) = ((c / 16 : Nat) : Int) := rfl
    have hmod16' : ((c / 16 : Nat) : Int) % (16 : Int) = (d65 : Int) := rfl
    have hdiv256 : (c : Int) / (256 : Int) = ((c / 256 : Nat) : Int) := rfl
    have hmod16'' : ((c / 256 : Nat) : Int) % (16 : Int) = (d64 : Int) := rfl
    simp only [op, int]
    rw [step_swap,
        step_dup, step_push_int, step_mod _ 16 (by omega), hmod16, step_toalt,
        step_dup, step_push_int, step_div _ 16 (by omega), hdiv16,
        step_push_int, step_mod _ 16 (by omega), hmod16', step_toalt,
        step_push_int, step_div _ 256 (by omega), hdiv256,
        step_push_int, step_mod _ 16 (by omega), hmod16'', step_toalt]
    exact runOps_nil _
  rw [runOps_append_ok hCsumExtract]
  -- Run the 3 checksum chains (0, 1, 2)
  have hSig64Ge : 32 ≤ (sig.extract 2048 2144).size := by rw [ByteArray.size_extract, hSig]; omega
  have hSig64L : (sig.extract 2048 2144).extract 0 32 = sig.extract 2048 2080 :=
    extract_extract_left sig 2048 2144 32 (by omega)
  have hSig64R : (sig.extract 2048 2144).extract 32 (sig.extract 2048 2144).size = sig.extract 2080 2144 :=
    extract_extract_right sig 2048 2144 32 (by omega) (by omega)
  have hSig65Ge : 32 ≤ (sig.extract 2080 2144).size := by rw [ByteArray.size_extract, hSig]; omega
  have hSig65L : (sig.extract 2080 2144).extract 0 32 = sig.extract 2080 2112 :=
    extract_extract_left sig 2080 2144 32 (by omega)
  have hSig65R : (sig.extract 2080 2144).extract 32 (sig.extract 2080 2144).size = sig.extract 2112 2144 :=
    extract_extract_right sig 2080 2144 32 (by omega) (by omega)
  have hSig66Ge : 32 ≤ (sig.extract 2112 2144).size := by rw [ByteArray.size_extract, hSig]; omega
  have hSig66L : (sig.extract 2112 2144).extract 0 32 = sig.extract 2112 2144 :=
    extract_extract_left sig 2112 2144 32 (by omega)
  have hSig66R : (sig.extract 2112 2144).extract 32 (sig.extract 2112 2144).size = sig.extract 2144 2144 :=
    extract_extract_right sig 2112 2144 32 (by omega) (by omega)
  have hCsumChains :
      runOps ((List.range 3).flatMap WotsPlus.checksumChain)
        { stack := .vBytes (concatBytes (msgEndpointsPrefix pubSeed otsPrefix msg sig 32))
                    :: .vBytes (sig.extract 2048 2144) :: .vBytes P :: .vBytes Z :: tail
        , altstack := .vBigint d64 :: .vBigint d65 :: .vBigint d66
                      :: .vBytes PL :: .vBytes expectedLeaf :: alt } =
      .ok { stack := .vBytes (concatBytes (WotsPlusSpec.pkFromSig sha256 msg sig pubSeed otsPrefix))
                      :: .vBytes (sig.extract 2144 2144) :: .vBytes P :: .vBytes Z :: tail
          , altstack := .vBytes PL :: .vBytes expectedLeaf :: alt } := by
    have hR3 : (List.range 3).flatMap WotsPlus.checksumChain =
        WotsPlus.checksumChain 0 ++ WotsPlus.checksumChain 1 ++ WotsPlus.checksumChain 2 := by
      simp [List.range_succ]
    rw [hR3, List.append_assoc]
    let e64 := concatBytes (msgEndpointsPrefix pubSeed otsPrefix msg sig 32) ++
               WotsPlusSpec.chainFrom sha256 pubSeed otsPrefix 64 d64 (15 - d64) (sig.extract 2048 2080)
    let e65 := e64 ++
               WotsPlusSpec.chainFrom sha256 pubSeed otsPrefix 65 d65 (15 - d65) (sig.extract 2080 2112)
    have h0 := runOps_checksumChain hSha32 pubSeed otsPrefix 0 d64 (by omega)
      (concatBytes (msgEndpointsPrefix pubSeed otsPrefix msg sig 32))
      (sig.extract 2048 2144) hSig64Ge tail
      (.vBigint d65 :: .vBigint d66 :: .vBytes PL :: .vBytes expectedLeaf :: alt)
    rw [hSig64L, hSig64R] at h0
    rw [runOps_append_ok h0]
    have h1 := runOps_checksumChain hSha32 pubSeed otsPrefix 1 d65 (by omega) e64
      (sig.extract 2080 2144) hSig65Ge tail
      (.vBigint d66 :: .vBytes PL :: .vBytes expectedLeaf :: alt)
    rw [hSig65L, hSig65R] at h1
    rw [runOps_append_ok h1]
    have h2 := runOps_checksumChain hSha32 pubSeed otsPrefix 2 d66 (by omega) e65
      (sig.extract 2112 2144) hSig66Ge tail
      (.vBytes PL :: .vBytes expectedLeaf :: alt)
    rw [hSig66L, hSig66R] at h2
    rw [h2, concatBytes_pkFromSig_split pubSeed otsPrefix msg sig hMsg]
  rw [runOps_append_ok hCsumChains]
  -- Transition to L-tree (lines 141-143)
  have hToLtree :
      runOps
        [ .swap, .drop
        , op "OP_ROT", op "OP_ROT", op "OP_2DROP"
        , op "OP_FROMALTSTACK", .swap, op "OP_0", .swap ]
        { stack := .vBytes (concatBytes (WotsPlusSpec.pkFromSig sha256 msg sig pubSeed otsPrefix))
                    :: .vBytes (sig.extract 2144 2144) :: .vBytes P :: .vBytes Z :: tail
        , altstack := .vBytes PL :: .vBytes expectedLeaf :: alt } =
      .ok { stack := .vBytes (concatBytes (WotsPlusSpec.pkFromSig sha256 msg sig pubSeed otsPrefix))
                      :: .vBigint 0 :: .vBytes PL :: tail
          , altstack := .vBytes expectedLeaf :: alt } := by
    simp only [op]
    rw [step_swap, step_drop, step_rot, step_rot, step_2drop, step_fromalt, step_swap, step_op0, step_swap]
    exact runOps_nil _
  rw [runOps_append_ok hToLtree]
  -- Run L-tree (line 144)
  have hLtree := runOps_ltree hSha32 pubSeed ltreePrefix
    (WotsPlusSpec.pkFromSig sha256 msg sig pubSeed otsPrefix)
    (WotsPlusSpec.pkFromSig_length sha256 msg sig pubSeed otsPrefix)
    (WotsPlusSpec.pkFromSig_all_size32 hSha32 msg sig pubSeed otsPrefix hSig)
    tail (.vBytes expectedLeaf :: alt)
  rw [runOps_append_ok hLtree]
  -- Final leaf comparison (line 145)
  simp only [op]
  rw [step_fromalt, step_equal_bytes, step_nip, step_nip]
  rw [WotsPlusSpec.verifyWOTSPlus_eq_of_ge72 hSha32 msg sig pubkey hMsg hSig hPk]
  exact runOps_nil _

/-! ## Abort-path theorems (malformed `msg`, `pubkey`, `sig`, and stack underflow) -/

/-- If `msg.size ≠ 32`, `wotsPlusBodyOps` immediately aborts with `.error .assertFailed`
at the leading `OP_SIZE 32 OP_EQUALVERIFY` gate. -/
theorem runOps_wotsPlusBodyOps_abort_bad_msg
    (msg sig pubkey : ByteArray) (hBad : msg.size ≠ 32) (tail alt : List Value) :
    runOps WotsPlus.wotsPlusBodyOps
      { stack := .vBytes pubkey :: .vBytes sig :: .vBytes msg :: tail
      , altstack := alt } = .error .assertFailed := by
  unfold WotsPlus.wotsPlusBodyOps
  simp only [List.cons_append, op, int, N]
  rw [step_rot_typed, step_size, step_push_int,
      step_equalverify_int_fail (msg.size : Int) (32 : Nat) (by omega)]

/-- If `msg.size = 32` and `pubkey.size < 72`, `wotsPlusBodyOps` aborts with an `OP_SPLIT`
out-of-bounds error during pubkey unpacking (`32 / 20 / 20`). -/
theorem runOps_wotsPlusBodyOps_abort_short_pubkey
    (msg sig pubkey : ByteArray) (hMsg : msg.size = 32) (hShort : pubkey.size < 72)
    (tail alt : List Value) :
    runOps WotsPlus.wotsPlusBodyOps
      { stack := .vBytes pubkey :: .vBytes sig :: .vBytes msg :: tail
      , altstack := alt } = .error (.unsupported "OP_SPLIT: index past end") := by
  unfold WotsPlus.wotsPlusBodyOps
  simp only [List.cons_append, op, int, N, ADDRESS_BYTES]
  rw [step_rot_typed, step_size, step_push_int,
      step_equalverify_int_ok (msg.size : Int) (32 : Nat) (by omega),
      step_rot, step_rot]
  by_cases h32 : pubkey.size < 32
  · rw [step_split_oob pubkey (32 : Nat) 32 rfl h32]
  · rw [step_split pubkey (32 : Nat) 32 rfl (by omega)]
    have hsz1 : (pubkey.extract 32 pubkey.size).size = pubkey.size - 32 := by
      rw [ByteArray.size_extract]; omega
    by_cases h52 : pubkey.size < 52
    · rw [step_split_oob (pubkey.extract 32 pubkey.size) (20 : Nat) 20 rfl (by omega)]
    · rw [step_split (pubkey.extract 32 pubkey.size) (20 : Nat) 20 rfl (by omega)]
      have hRest2 :
          (pubkey.extract 32 pubkey.size).extract 20 (pubkey.extract 32 pubkey.size).size =
          pubkey.extract 52 pubkey.size :=
        extract_extract_right pubkey 32 pubkey.size 20 (by omega) (Nat.le_refl _)
      rw [hRest2]
      have hsz2 : (pubkey.extract 52 pubkey.size).size = pubkey.size - 52 := by
        rw [ByteArray.size_extract]; omega
      rw [step_split_oob (pubkey.extract 52 pubkey.size) (20 : Nat) 20 rfl (by omega)]

/-- If `msg.size = 32`, `pubkey.size ≥ 72`, and `sig.size ≠ 2144`, `wotsPlusBodyOps` aborts
with `.error .assertFailed` at the `OP_SIZE 2144 OP_EQUALVERIFY` gate. -/
theorem runOps_wotsPlusBodyOps_abort_bad_sig
    (msg sig pubkey : ByteArray)
    (hMsg : msg.size = 32) (hPk : 72 ≤ pubkey.size) (hBadSig : sig.size ≠ 2144)
    (tail alt : List Value) :
    runOps WotsPlus.wotsPlusBodyOps
      { stack := .vBytes pubkey :: .vBytes sig :: .vBytes msg :: tail
      , altstack := alt } = .error .assertFailed := by
  have hPk2Ge : 20 ≤ (pubkey.extract 32 pubkey.size).size := by
    rw [ByteArray.size_extract]; omega
  have hPkRest2 :
      (pubkey.extract 32 pubkey.size).extract 20 (pubkey.extract 32 pubkey.size).size =
      pubkey.extract 52 pubkey.size :=
    extract_extract_right pubkey 32 pubkey.size 20 (by omega) (Nat.le_refl _)
  have hPk3Ge : 20 ≤ (pubkey.extract 52 pubkey.size).size := by
    rw [ByteArray.size_extract]; omega
  unfold WotsPlus.wotsPlusBodyOps
  simp only [List.cons_append, op, int, N, ADDRESS_BYTES, SIG_BYTES]
  rw [step_rot_typed, step_size, step_push_int,
      step_equalverify_int_ok (msg.size : Int) (32 : Nat) (by omega),
      step_rot, step_rot,
      step_split pubkey (32 : Nat) 32 rfl (by omega),
      step_split (pubkey.extract 32 pubkey.size) (20 : Nat) 20 rfl hPk2Ge, hPkRest2,
      step_split (pubkey.extract 52 pubkey.size) (20 : Nat) 20 rfl hPk3Ge,
      step_toalt,
      step_num2bin_zero 32 32 rfl, step_roll3,
      step_num2bin_zero 31 31 rfl, step_push_int,
      step_cat rfl asBytesNum?_vBigint_three,
      step_swap, step_cat rfl rfl,
      step_rot, step_over, step_swap, step_cat rfl rfl, step_toalt,
      step_rot, step_cat rfl rfl,
      step_2swap,
      step_size, step_push_int,
      step_equalverify_int_fail (sig.size : Int) ((67 * 32 : Nat) : Int) (by omega)]

/-! ## Headline Total Biconditional & Stack Underflow Safety -/

/-- **Unconditional total soundness & completeness of `WotsPlus.wotsPlusBodyOps`:**
For ALL `msg`, `sig`, `pubkey : ByteArray` (valid or malformed!), ALL extra
stack elements `tail`, and ALL initial altstacks `alt`:
the Bitcoin Script consensus acceptance bit of `wotsPlusBodyOps` is **equal** to
`WotsPlusSpec.verifyWOTSPlus Crypto.sha256 msg sig pubkey`. -/
theorem wotsPlusBodyOps_scriptAccepts_eq
    (hSha32 : ∀ b, (sha256 b).size = 32)
    (msg sig pubkey : ByteArray) (tail alt : List Value) :
    scriptAccepts
      (runOps WotsPlus.wotsPlusBodyOps
        { stack := .vBytes pubkey :: .vBytes sig :: .vBytes msg :: tail
        , altstack := alt }) =
      WotsPlusSpec.verifyWOTSPlus sha256 msg sig pubkey := by
  by_cases hMsg : msg.size = 32
  · by_cases hPk : 72 ≤ pubkey.size
    · by_cases hSig : sig.size = 2144
      · rw [runOps_wotsPlusBodyOps_valid hSha32 msg sig pubkey hMsg hSig hPk tail alt]
        simp [scriptAccepts, topTruthy, asBool?]
      · rw [runOps_wotsPlusBodyOps_abort_bad_sig msg sig pubkey hMsg hPk hSig tail alt]
        simp [scriptAccepts, WotsPlusSpec.verifyWOTSPlus, WotsPlusSpec.SIG_BYTES, hSig]
    · have hShort : pubkey.size < 72 := by omega
      rw [runOps_wotsPlusBodyOps_abort_short_pubkey msg sig pubkey hMsg hShort tail alt]
      have hNe104 : pubkey.size ≠ 104 := by omega
      simp [scriptAccepts, WotsPlusSpec.verifyWOTSPlus, WotsPlusSpec.PUBKEY_BYTES, hNe104]
  · rw [runOps_wotsPlusBodyOps_abort_bad_msg msg sig pubkey hMsg tail alt]
    simp [scriptAccepts, WotsPlusSpec.verifyWOTSPlus, WotsPlusSpec.N, hMsg]

/-- If fewer than 3 elements are on the stack, `wotsPlusBodyOps` immediately fails at
the leading `.rot` (`OP_ROT: <3 elements`) and therefore never accepts. -/
theorem wotsPlusBodyOps_underflow_rejects
    (stk alt : List Value) (hSmall : stk.length < 3) :
    scriptAccepts (runOps WotsPlus.wotsPlusBodyOps { stack := stk, altstack := alt }) = false := by
  unfold WotsPlus.wotsPlusBodyOps
  simp only [List.cons_append]
  rw [runOps_cons_nonIf_eq _ _ _ (by intro _ _ h; cases h)]
  have hErr : stepNonIf .rot { stack := stk, altstack := alt } =
      .error (.unsupported "OP_ROT: <3 elements") := by
    cases stk with
    | nil => rfl
    | cons a rest =>
        cases rest with
        | nil => rfl
        | cons b rest' =>
            cases rest' with
            | nil => rfl
            | cons _ _ => exfalso; simp at hSmall; omega
  rw [hErr]
  rfl

end WotsPlusProof
end RunarVerification.Stack
