import RunarVerification.Script.Emit
import RunarVerification.Script.EmitCorrect
import RunarVerification.Script.Parse
import RunarVerification.Stack.Eval
import RunarVerification.Stack.CompSim.EmitParse

/-!
# Compositional Simulation — Extended Emit / Parse / RunOps Round-Trip (`EmitParseExt`)

Extends `CompSim.EmitParse` (without modifying Wave 1a's `EmitParse.lean` or
`Script/Parse.lean`) to handle three Bitcoin Script wire-level canonicalizations
needed by control-flow and real-world contracts:

1. **Boolean pushes** (`.push (.bool true)` → `.push (.bigint 1)`,
   `.push (.bool false)` → `.push (.bigint 0)`): needed by `boolean-logic`.
2. **Multi-byte / non-small integer pushes** (`.push (.bigint i)` for `i ∉ [-1, 16]`
   with `1 ≤ (encodeScriptNumber i).size ≤ 255` → `.push (.bytes (encodeScriptNumber i))`):
   needed by `fixed-array-index` (table values `20, 30, 40`) and arbitrary numeric
   constants flowing into `asNum?` / `asBool?` / `asBytesNum?` opcodes.
3. **Empty byte pushes** (`.push (.bytes #[])` → `.push (.bigint 0)`) and
   non-minimal 1-byte pushes (`bs.size = 1`, `b ∉ [1..16] ∪ {0x81}`).

Soundness is factored cleanly into two theorems:
- `parseScript_emitOpsFast_of_compEmittableExt`: exact byte-level round-trip
  `parseScript (Emit.emitOpsFast ops) = .ok (canonOpsExt ops)`.
- `runOps_canonOpsExt_of_checkCanonOps`: tag-tracked semantic simulation showing
  that `runOps (canonOpsExt ops) s` agrees with `runOps ops s` on both error/ok
  status and final `topTruthy` acceptance on EVERY symbolic entry state `s`.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script
open RunarVerification.Script.Parse

/-! ## Extended Canonicalization (`canonOpExt` / `canonOpsExt`) -/

mutual

/-- Extended canonicalization matching the exact `StackOp` reconstructed by
`Script.Parse.parseScript` on emitted bytes. -/
def canonOpExt : StackOp → StackOp
  | .pickStruct d => .pick d
  | .placeholder _ _ => .push (.bigint 0)
  | .pushCodesepIndex => .push (.bigint 0)
  | .push (.bool b) => .push (.bigint (if b then 1 else 0))
  | .push (.bigint i) =>
      if i = -1 ∨ (0 ≤ i ∧ i ≤ 16) then .push (.bigint i)
      else .push (.bytes (Emit.encodeScriptNumber i))
  | .push (.bytes bs) =>
      if bs.size = 0 then .push (.bigint 0)
      else if bs.size = 1 then
        let b := bs.get! 0
        if 1 ≤ b.toNat ∧ b.toNat ≤ 16 then .push (.bigint (Int.ofNat b.toNat))
        else if b = 0x81 then .push (.bigint (-1))
        else .push (.bytes bs)
      else .push (.bytes bs)
  | .opcode "OP_DUP"  => .dup
  | .opcode "OP_SWAP" => .swap
  | .opcode "OP_NIP"  => .nip
  | .opcode "OP_OVER" => .over
  | .opcode "OP_ROT"  => .rot
  | .opcode "OP_TUCK" => .tuck
  | .opcode "OP_DROP" => .drop
  | .opcode "OP_0"    => .push (.bigint 0)
  | .ifOp thn none => .ifOp (canonOpsExt thn) none
  | .ifOp thn (some []) => .ifOp (canonOpsExt thn) none
  | .ifOp thn (some els) => .ifOp (canonOpsExt thn) (some (canonOpsExt els))
  | op => op

def canonOpsExt : List StackOp → List StackOp
  | [] => []
  | op :: rest => canonOpExt op :: canonOpsExt rest

end

/-! ## Extended Emittability Predicate (`compEmittableOpsExt`) -/

/-- Extended push-value predicate covering small ints, booleans, 1..255-byte
script-number ints, empty bytes, non-minimal 1-byte pushes, and 2..255-byte pushes. -/
def compEmittablePushValExt : PushVal → Bool
  | .bool _ => true
  | .bigint i =>
      decide (i = -1 ∨ (0 ≤ i ∧ i ≤ 16) ∨
        (1 ≤ (Emit.encodeScriptNumber i).size ∧ (Emit.encodeScriptNumber i).size ≤ 255))
  | .bytes bs => decide (bs.size ≤ 255)

mutual

def compEmittableOpExt : StackOp → Bool
  | .dup | .swap | .nip | .over | .rot | .tuck | .drop => true
  | .pick d | .pickStruct d | .roll d => decide (d ≤ 32767)
  | .placeholder _ _ | .pushCodesepIndex => true
  | .push v => compEmittablePushValExt v
  | .opcode name =>
      isEmittableOpcodeName name ||
      name == "OP_DUP" || name == "OP_SWAP" || name == "OP_NIP" ||
      name == "OP_OVER" || name == "OP_ROT" || name == "OP_TUCK" || name == "OP_DROP" ||
      name == "OP_0"
  | .ifOp thn none => compEmittableOpsExt thn
  | .ifOp thn (some []) => compEmittableOpsExt thn
  | .ifOp thn (some els) => compEmittableOpsExt thn && compEmittableOpsExt els
  | .rawBytes _ => false

def compEmittableOpsExt : List StackOp → Bool
  | [] => true
  | op :: rest => compEmittableOpExt op && compEmittableOpsExt rest

end

/-! ## Byte-Level Round-Trip Proof for `compEmittableOpsExt` -/

private theorem takeBytes_append_ext :
    ∀ (xs rest : List UInt8),
      takeBytes xs.length (xs ++ rest) = .ok (xs, rest)
  | [], rest => rfl
  | b :: xs, rest => by
      simp only [List.length_cons, List.cons_append, takeBytes, takeBytes_append_ext xs rest]
      rfl

private theorem byteArray_mk_toList_toArray_ext (bs : ByteArray) :
    ByteArray.mk bs.toList.toArray = bs := by
  cases bs with | mk arr =>
  simp [ByteArray.toList_eq_data_toList]

private theorem byteArray_toList_length_ext (bs : ByteArray) :
    bs.toList.length = bs.size := by
  cases bs with | mk arr =>
  simp [ByteArray.toList_eq_data_toList, ByteArray.size]

private theorem uint8_ofNat_toNat_le255_ext (n : Nat) (h : n ≤ 255) :
    (UInt8.ofNat n).toNat = n := by
  simp only [UInt8.ofNat, UInt8.toNat, BitVec.toNat_ofNat]
  exact Nat.mod_eq_of_lt (by omega)

private theorem emitPushData_toList_1_to_255 (bs : ByteArray) (hGe : 1 ≤ bs.size) (hLe : bs.size ≤ 255) :
    (Emit.encodePushData bs).toList =
      if bs.size ≤ 75 then UInt8.ofNat bs.size :: bs.toList
      else 0x4c :: UInt8.ofNat bs.size :: bs.toList := by
  unfold Emit.encodePushData
  have hNe0 : bs.size ≠ 0 := by omega
  simp only [hNe0, ↓reduceIte]
  by_cases h75 : bs.size ≤ 75
  · simp only [h75, ↓reduceIte, ByteArray.toList_append, ByteArray.toList_mk_singleton, List.singleton_append]
  · simp only [h75, hLe, ↓reduceIte, ByteArray.toList_eq_data_toList]
    simp

private theorem parsePushData_1_to_255 (bs : ByteArray) (hGe : 1 ≤ bs.size) (hLe : bs.size ≤ 255)
    (rest : List UInt8) :
    parsePushVal? ((Emit.encodePushData bs).toList ++ rest) = some (.ok (.bytes bs, rest)) := by
  rw [emitPushData_toList_1_to_255 bs hGe hLe]
  have hLenEq : bs.toList.length = bs.size := byteArray_toList_length_ext bs
  have hMod : (UInt8.ofNat bs.size).toNat = bs.size := uint8_ofNat_toNat_le255_ext bs.size hLe
  by_cases h75 : bs.size ≤ 75
  · simp only [h75, ↓reduceIte, List.cons_append]
    unfold parsePushVal?
    dsimp only
    rw [hMod]
    have hNe0 : bs.size ≠ 0 := by omega
    have hNe4f : bs.size ≠ 0x4f := by omega
    have hNot5160 : ¬(0x51 ≤ bs.size ∧ bs.size ≤ 0x60) := by omega
    have hIn14b : 1 ≤ bs.size ∧ bs.size ≤ 0x4b := by omega
    simp only [hNe0, hNe4f, hNot5160, hIn14b, ↓reduceIte]
    rw [← hLenEq, takeBytes_append_ext]
    simp [Bind.bind, Except.bind, decodeLiteralPush, byteArray_mk_toList_toArray_ext]
  · simp only [h75, ↓reduceIte, List.cons_append]
    unfold parsePushVal? parsePushdata1
    dsimp only
    have hC4c : (0x4c : UInt8).toNat = 0x4c := rfl
    simp only [hC4c, show (0x4c : Nat) ≠ 0 by decide, show (0x4c : Nat) ≠ 0x4f by decide,
      show ¬(0x51 ≤ (0x4c : Nat) ∧ (0x4c : Nat) ≤ 0x60) by decide,
      show ¬(1 ≤ (0x4c : Nat) ∧ (0x4c : Nat) ≤ 0x4b) by decide, ↓reduceIte]
    rw [hMod, ← hLenEq, takeBytes_append_ext]
    simp [Bind.bind, Except.bind, decodeLiteralPush, byteArray_mk_toList_toArray_ext]

private theorem emitPushData_head_not_special (bs : ByteArray) (hGe : 1 ≤ bs.size) (hLe : bs.size ≤ 255) :
    ∃ b tail, (Emit.encodePushData bs).toList = b :: tail ∧
      b ≠ 0x67 ∧ b ≠ 0x68 ∧ b ≠ 0x79 ∧ b ≠ 0x7a := by
  have hToL := emitPushData_toList_1_to_255 bs hGe hLe
  by_cases h75 : bs.size ≤ 75
  · simp only [h75, ↓reduceIte] at hToL
    have hMod : (UInt8.ofNat bs.size).toNat = bs.size := uint8_ofNat_toNat_le255_ext bs.size hLe
    refine ⟨UInt8.ofNat bs.size, bs.toList, hToL, ?_, ?_, ?_, ?_⟩
    · intro h; have hN := congrArg UInt8.toNat h; rw [hMod] at hN; change bs.size = 103 at hN; omega
    · intro h; have hN := congrArg UInt8.toNat h; rw [hMod] at hN; change bs.size = 104 at hN; omega
    · intro h; have hN := congrArg UInt8.toNat h; rw [hMod] at hN; change bs.size = 121 at hN; omega
    · intro h; have hN := congrArg UInt8.toNat h; rw [hMod] at hN; change bs.size = 122 at hN; omega
  · simp only [h75, ↓reduceIte] at hToL
    exact ⟨0x4c, UInt8.ofNat bs.size :: bs.toList, hToL, by decide, by decide, by decide, by decide⟩

private theorem emitPushBigInt_small_toList_ext (i : Int) (hi : i = -1 ∨ (0 ≤ i ∧ i ≤ 16)) :
    (Emit.encodePushBigInt i).toList = encodePushBigIntL i := by
  have hCases :
      i = -1 ∨ i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
      i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨ i = 16 := by omega
  rcases hCases with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    simp [Emit.encodePushBigInt, encodePushBigIntL, ByteArray.toList_mk_singleton]

private theorem emitPushBigInt_large_eq (i : Int) (hNotSmall : ¬(i = -1 ∨ (0 ≤ i ∧ i ≤ 16))) :
    Emit.encodePushBigInt i = Emit.encodePushData (Emit.encodeScriptNumber i) := by
  unfold Emit.encodePushBigInt
  have hNe0 : i ≠ 0 := by omega
  have hNeM1 : i ≠ -1 := by omega
  have hNot116 : ¬(1 ≤ i ∧ i ≤ 16) := by omega
  simp [hNe0, hNeM1, hNot116]

private theorem uint8_and_0x80_eq_zero_of_lt128 (n : Nat) (h : n < 128) :
    (UInt8.ofNat n &&& 0x80) = 0 := by
  apply UInt8.eq_of_toBitVec_eq
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [UInt8.toBitVec_and, BitVec.getLsbD_and]
  have h0 : ((0 : UInt8).toBitVec).getLsbD i = false := by simp
  rw [h0]
  have h1 : (UInt8.ofNat n).toBitVec.toNat = n := uint8_ofNat_toNat_le255_ext n (by omega)
  by_cases h7 : i = 7
  · subst h7
    have hTest : ((UInt8.ofNat n).toBitVec).getLsbD 7 = (UInt8.ofNat n).toBitVec.toNat.testBit 7 := rfl
    rw [hTest, h1, Nat.testBit_eq_decide_div_mod_eq]
    have : n / 2 ^ 7 = 0 := Nat.div_eq_of_lt (by omega)
    simp [this]
  · have h80 : ((0x80 : UInt8).toBitVec).getLsbD i = false := by
      have : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 := by omega
      rcases this with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide
    rw [h80, Bool.and_false]

private theorem uint8_and_0x80_ne_zero_of_ge128 (n : Nat) (h1 : 128 ≤ n) (h2 : n < 256) :
    (UInt8.ofNat n &&& 0x80) ≠ 0 := by
  intro hEq
  have hBit := congrArg (fun x : UInt8 => x.toBitVec.getLsbD 7) hEq
  simp only [UInt8.toBitVec_and, BitVec.getLsbD_and] at hBit
  have h0 : ((0 : UInt8).toBitVec).getLsbD 7 = false := by decide
  have h80 : ((0x80 : UInt8).toBitVec).getLsbD 7 = true := by decide
  rw [h0, h80, Bool.and_true] at hBit
  change (UInt8.ofNat n).toBitVec.toNat.testBit 7 = false at hBit
  have hTo : (UInt8.ofNat n).toBitVec.toNat = n := uint8_ofNat_toNat_le255_ext n (by omega)
  rw [hTo, Nat.testBit_eq_decide_div_mod_eq] at hBit
  have : n / 2 ^ 7 = 1 := by omega
  simp [this] at hBit

private theorem uint8_and_0x7f_of_lt128 (n : Nat) (h : n < 128) :
    (UInt8.ofNat n &&& 0x7f) = UInt8.ofNat n := by
  apply UInt8.eq_of_toBitVec_eq
  apply BitVec.eq_of_toNat_eq
  have h1 : (UInt8.ofNat n).toNat = n := uint8_ofNat_toNat_le255_ext n (by omega)
  change (UInt8.ofNat n).toNat &&& 127 = (UInt8.ofNat n).toNat
  rw [h1]
  have : (127 : Nat) = 2 ^ 7 - 1 := rfl
  rw [this, Nat.and_two_pow_sub_one_eq_mod]
  exact Nat.mod_eq_of_lt h

private theorem absToBytesLE_lt256_ext (n : Nat) (hPos : 0 < n) (hLt : n < 256) :
    Emit.absToBytesLE n = [UInt8.ofNat n] := by
  unfold Emit.absToBytesLE
  have hNe : n ≠ 0 := by omega
  have hShr : n >>> 8 = 0 := by rw [Nat.shiftRight_eq_div_pow]; omega
  have hAnd : n &&& 0xff = n := by
    have : (0xff : Nat) = 2 ^ 8 - 1 := rfl
    rw [this, Nat.and_two_pow_sub_one_eq_mod]; exact Nat.mod_eq_of_lt hLt
  simp only [hNe, ↓reduceDIte, hShr, hAnd]
  unfold Emit.absToBytesLE; simp

private theorem absToBytesLE_256_32767_ext (n : Nat) (hLo : 256 ≤ n) (hHi : n ≤ 32767) :
    Emit.absToBytesLE n = [UInt8.ofNat (n % 256), UInt8.ofNat (n / 256)] := by
  unfold Emit.absToBytesLE
  have hNe : n ≠ 0 := by omega
  have hShr : n >>> 8 = n / 256 := by rw [Nat.shiftRight_eq_div_pow]
  have hAnd : n &&& 0xff = n % 256 := by
    have : (0xff : Nat) = 2 ^ 8 - 1 := rfl
    rw [this, Nat.and_two_pow_sub_one_eq_mod]
  simp only [hNe, ↓reduceDIte, hShr, hAnd]
  exact congrArg (UInt8.ofNat (n % 256) :: ·) (absToBytesLE_lt256_ext (n / 256) (by omega) (by omega))

private theorem byteArray_toList_mk_pair_ext (a b : UInt8) :
    (ByteArray.mk #[a, b]).toList = [a, b] := by
  have h : ByteArray.mk #[a, b] = ByteArray.mk #[a] ++ ByteArray.mk #[b] := by
    apply ByteArray.ext
    change #[a, b] = #[a] ++ #[b]
    rfl
  rw [h, ByteArray.toList_append, ByteArray.toList_mk_singleton, ByteArray.toList_mk_singleton]
  rfl

private theorem decodeScriptNumberL_1_pos (b : UInt8) (hZ : (b &&& 0x80) = 0) (h7f : (b &&& 0x7f) = b) :
    decodeScriptNumberL [b] = Int.ofNat b.toNat := by
  unfold decodeScriptNumberL
  have hL : ([b] : List UInt8).getLast! = b := rfl
  have hD : ([b] : List UInt8).dropLast = [] := rfl
  simp only [hL, hD, hZ, h7f, ne_eq, not_true_eq_false, decide_false, Bool.false_eq_true, ↓reduceIte,
    List.nil_append]
  change Int.ofNat (b.toNat + 256 * 0) = Int.ofNat b.toNat
  simp

private theorem decodeScriptNumberL_2_pos (b0 b1 : UInt8) (hZ : (b1 &&& 0x80) = 0) (h7f : (b1 &&& 0x7f) = b1) :
    decodeScriptNumberL [b0, b1] = Int.ofNat (b0.toNat + 256 * b1.toNat) := by
  unfold decodeScriptNumberL
  have hL : ([b0, b1] : List UInt8).getLast! = b1 := rfl
  have hD : ([b0, b1] : List UInt8).dropLast = [b0] := rfl
  simp only [hL, hD, hZ, h7f, ne_eq, not_true_eq_false, decide_false, Bool.false_eq_true, ↓reduceIte,
    List.cons_append, List.nil_append]
  change Int.ofNat (b0.toNat + 256 * (b1.toNat + 256 * 0)) = Int.ofNat (b0.toNat + 256 * b1.toNat)
  simp

private theorem encodeScriptNumber_nat_17_32767 (d : Nat) (hLo : 17 ≤ d) (hHi : d ≤ 32767) :
    1 ≤ (Emit.encodeScriptNumber (Int.ofNat d)).size ∧
    (Emit.encodeScriptNumber (Int.ofNat d)).size ≤ 255 ∧
    decodeScriptNumberL (Emit.encodeScriptNumber (Int.ofNat d)).toList = Int.ofNat d := by
  have hNe0 : Int.ofNat d ≠ 0 := by rw [Int.ofNat_eq_natCast]; omega
  have hNotNeg : ¬(Int.ofNat d < 0) := by rw [Int.ofNat_eq_natCast]; omega
  have hAbs : Emit.absNat (Int.ofNat d) = d := rfl
  unfold Emit.encodeScriptNumber
  simp only [hNe0, ↓reduceIte, hNotNeg, hAbs]
  by_cases h128 : d < 128
  · rw [absToBytesLE_lt256_ext d (by omega) (by omega)]
    have hZ : (UInt8.ofNat d &&& 0x80) = 0 := uint8_and_0x80_eq_zero_of_lt128 d h128
    have h7f : (UInt8.ofNat d &&& 0x7f) = UInt8.ofNat d := uint8_and_0x7f_of_lt128 d h128
    have hTo : (UInt8.ofNat d).toNat = d := uint8_ofNat_toNat_le255_ext d (by omega)
    have hLast : ([UInt8.ofNat d] : List UInt8).getLast! = UInt8.ofNat d := rfl
    simp only [hLast, hZ, ne_eq, not_true_eq_false, ↓reduceIte]
    have hEqBA : ByteArray.mk [UInt8.ofNat d].toArray = ByteArray.mk #[UInt8.ofNat d] := rfl
    rw [hEqBA]
    refine ⟨by change 1 ≤ 1; omega, by change 1 ≤ 255; omega, ?_⟩
    rw [ByteArray.toList_mk_singleton, decodeScriptNumberL_1_pos _ hZ h7f, hTo]
  · by_cases h256 : d < 256
    · rw [absToBytesLE_lt256_ext d (by omega) h256]
      have hNZ : (UInt8.ofNat d &&& 0x80) ≠ 0 := uint8_and_0x80_ne_zero_of_ge128 d (by omega) h256
      have hTo : (UInt8.ofNat d).toNat = d := uint8_ofNat_toNat_le255_ext d (by omega)
      have hLast : ([UInt8.ofNat d] : List UInt8).getLast! = UInt8.ofNat d := rfl
      have hDrop : ([UInt8.ofNat d] : List UInt8).dropLast = [] := rfl
      simp only [hLast, hDrop, List.nil_append]
      rw [if_pos hNZ]
      have hEqBA : ByteArray.mk [UInt8.ofNat d, 0x00].toArray = ByteArray.mk #[UInt8.ofNat d, 0x00] := rfl
      rw [hEqBA]
      refine ⟨by change 1 ≤ 2; omega, by change 2 ≤ 255; omega, ?_⟩
      rw [byteArray_toList_mk_pair_ext, decodeScriptNumberL_2_pos _ 0x00 (by decide) (by decide), hTo]
      simp
    · rw [absToBytesLE_256_32767_ext d (by omega) hHi]
      have hQ : d / 256 < 128 := by omega
      have hZ : (UInt8.ofNat (d / 256) &&& 0x80) = 0 := uint8_and_0x80_eq_zero_of_lt128 (d / 256) hQ
      have h7f : (UInt8.ofNat (d / 256) &&& 0x7f) = UInt8.ofNat (d / 256) := uint8_and_0x7f_of_lt128 (d / 256) hQ
      have hToR : (UInt8.ofNat (d % 256)).toNat = d % 256 := uint8_ofNat_toNat_le255_ext (d % 256) (by omega)
      have hToQ : (UInt8.ofNat (d / 256)).toNat = d / 256 := uint8_ofNat_toNat_le255_ext (d / 256) (by omega)
      have hLast2 : ([UInt8.ofNat (d % 256), UInt8.ofNat (d / 256)] : List UInt8).getLast! = UInt8.ofNat (d / 256) := rfl
      simp only [hLast2, hZ, ne_eq, not_true_eq_false, ↓reduceIte]
      have hEqBA : ByteArray.mk [UInt8.ofNat (d % 256), UInt8.ofNat (d / 256)].toArray =
          ByteArray.mk #[UInt8.ofNat (d % 256), UInt8.ofNat (d / 256)] := rfl
      rw [hEqBA]
      refine ⟨by change 1 ≤ 2; omega, by change 2 ≤ 255; omega, ?_⟩
      rw [byteArray_toList_mk_pair_ext, decodeScriptNumberL_2_pos _ _ hZ h7f, hToR, hToQ]
      congr 1; omega

private theorem parsePushBigInt_small_ext (i : Int) (hi : i = -1 ∨ (0 ≤ i ∧ i ≤ 16)) (rest : List UInt8) :
    parsePushVal? (encodePushBigIntL i ++ rest) = some (.ok (.bigint i, rest)) := by
  have hCases :
      i = -1 ∨ i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
      i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨ i = 16 := by omega
  rcases hCases with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    simp [encodePushBigIntL, parsePushVal?]

private theorem encodePushBigIntL_small_head_ext (i : Int) (hi : i = -1 ∨ (0 ≤ i ∧ i ≤ 16)) :
    ∃ b tail, encodePushBigIntL i = b :: tail ∧
      b ≠ 0x67 ∧ b ≠ 0x68 ∧ b ≠ 0x79 ∧ b ≠ 0x7a := by
  have hCases :
      i = -1 ∨ i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
      i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨ i = 16 := by omega
  rcases hCases with
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact ⟨0x4f, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x00, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x51, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x52, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x53, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x54, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x55, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x56, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x57, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x58, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x59, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x5a, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x5b, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x5c, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x5d, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x5e, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x5f, [], rfl, by decide, by decide, by decide, by decide⟩
  · exact ⟨0x60, [], rfl, by decide, by decide, by decide, by decide⟩

private theorem head_byte_properties_opcode_ext (name : String)
    (hName : compEmittableOpExt (.opcode name) = true) :
    ∃ b, opcodeByName? name = some b ∧
      (Emit.emitStackOp (.opcode name)).toList = [b] ∧
      b ≠ 0x67 ∧ b ≠ 0x68 ∧ b ≠ 0x79 ∧ b ≠ 0x7a ∧
      ∀ fuel rest, restNotPickOrRoll rest →
        parseStackOpFuel (fuel + 1) (b :: rest) = .ok (canonOpExt (.opcode name), rest) := by
  simp only [compEmittableOpExt, Bool.or_eq_true, beq_iff_eq] at hName
  rcases hName with (((((((hEm | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl
  · unfold isEmittableOpcodeName at hEm
    cases hBy : opcodeByName? name with
    | none => simp [hBy] at hEm
    | some b =>
        simp only [hBy, Bool.and_eq_true, Bool.not_eq_true', Bool.or_eq_false_iff,
          Bool.and_eq_false_iff, bne_iff_ne, beq_iff_eq, decide_eq_false_iff_not] at hEm
        obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hPush, h63⟩, h64⟩, h67⟩, h68⟩, h79⟩, h7a⟩, h76⟩, h7c⟩, h77⟩, h78⟩, h7b⟩, h7d⟩, h75⟩, hRev⟩ := hEm
        obtain ⟨⟨⟨hNe0, hNe4f⟩, hNot5160⟩, hNot14e⟩ := hPush
        have hNe0' : b.toNat ≠ 0 := by simpa using hNe0
        have hNe4f' : b.toNat ≠ 0x4f := by simpa using hNe4f
        have hNot5160' : ¬(0x51 ≤ b.toNat ∧ b.toNat ≤ 0x60) := by omega
        have hNot14b : ¬(1 ≤ b.toNat ∧ b.toNat ≤ 0x4b) := by omega
        have hNe4c : b.toNat ≠ 0x4c := by omega
        have hNe4d : b.toNat ≠ 0x4d := by omega
        have hNe4e : b.toNat ≠ 0x4e := by omega
        have hCanonSelf : canonOpExt (.opcode name) = .opcode name := by
          have h0 : name ≠ "OP_0" := fun h => by subst h; simp [opcodeByName?] at hBy; exact hNe0' (by subst hBy; rfl)
          have h1 : name ≠ "OP_DUP" := fun h => by subst h; simp [opcodeByName?] at hBy; exact h76 hBy.symm
          have h2 : name ≠ "OP_SWAP" := fun h => by subst h; simp [opcodeByName?] at hBy; exact h7c hBy.symm
          have h3 : name ≠ "OP_NIP" := fun h => by subst h; simp [opcodeByName?] at hBy; exact h77 hBy.symm
          have h4 : name ≠ "OP_OVER" := fun h => by subst h; simp [opcodeByName?] at hBy; exact h78 hBy.symm
          have h5 : name ≠ "OP_ROT" := fun h => by subst h; simp [opcodeByName?] at hBy; exact h7b hBy.symm
          have h6 : name ≠ "OP_TUCK" := fun h => by subst h; simp [opcodeByName?] at hBy; exact h7d hBy.symm
          have h7 : name ≠ "OP_DROP" := fun h => by subst h; simp [opcodeByName?] at hBy; exact h75 hBy.symm
          unfold canonOpExt; split <;> simp_all
        refine ⟨b, rfl, ?_, h67, h68, h79, h7a, fun fuel rest _ => ?_⟩
        · simp [Emit.emitStackOp, hBy, ByteArray.toList_mk_singleton]
        · have hNoPush : parsePushVal? (b :: rest) = none := by
            unfold parsePushVal?
            dsimp only
            simp only [hNe0', hNe4f', hNot5160', hNot14b, hNe4c, hNe4d, hNe4e, ↓reduceIte]
          have hParse1 : parseStackOp1? b = some (.opcode name) := by
            unfold parseStackOp1?
            split
            · exact absurd rfl h76
            · exact absurd rfl h7c
            · exact absurd rfl h77
            · exact absurd rfl h78
            · exact absurd rfl h7b
            · exact absurd rfl h7d
            · exact absurd rfl h75
            · simp [hRev, h63, h64, h67, h68, h79, h7a]
          rw [hCanonSelf]
          unfold parseStackOpFuel
          simp only [hNoPush, h63, h64, ↓reduceIte, hParse1]
  · refine ⟨0x76, by decide, by have h : opcodeByName? "OP_DUP" = some 0x76 := (by decide); simp [Emit.emitStackOp, h, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide, fun fuel rest _ => by simp [canonOpExt, parseStackOpFuel, parsePushVal?, parseStackOp1?]⟩
  · refine ⟨0x7c, by decide, by have h : opcodeByName? "OP_SWAP" = some 0x7c := (by decide); simp [Emit.emitStackOp, h, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide, fun fuel rest _ => by simp [canonOpExt, parseStackOpFuel, parsePushVal?, parseStackOp1?]⟩
  · refine ⟨0x77, by decide, by have h : opcodeByName? "OP_NIP" = some 0x77 := (by decide); simp [Emit.emitStackOp, h, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide, fun fuel rest _ => by simp [canonOpExt, parseStackOpFuel, parsePushVal?, parseStackOp1?]⟩
  · refine ⟨0x78, by decide, by have h : opcodeByName? "OP_OVER" = some 0x78 := (by decide); simp [Emit.emitStackOp, h, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide, fun fuel rest _ => by simp [canonOpExt, parseStackOpFuel, parsePushVal?, parseStackOp1?]⟩
  · refine ⟨0x7b, by decide, by have h : opcodeByName? "OP_ROT" = some 0x7b := (by decide); simp [Emit.emitStackOp, h, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide, fun fuel rest _ => by simp [canonOpExt, parseStackOpFuel, parsePushVal?, parseStackOp1?]⟩
  · refine ⟨0x7d, by decide, by have h : opcodeByName? "OP_TUCK" = some 0x7d := (by decide); simp [Emit.emitStackOp, h, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide, fun fuel rest _ => by simp [canonOpExt, parseStackOpFuel, parsePushVal?, parseStackOp1?]⟩
  · refine ⟨0x75, by decide, by have h : opcodeByName? "OP_DROP" = some 0x75 := (by decide); simp [Emit.emitStackOp, h, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide, fun fuel rest _ => by simp [canonOpExt, parseStackOpFuel, parsePushVal?, parseStackOp1?]⟩
  · refine ⟨0x00, by decide, by have h : opcodeByName? "OP_0" = some 0x00 := (by decide); simp [Emit.emitStackOp, h, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide, fun fuel rest hR => by cases rest with | nil => simp [canonOpExt, parseStackOpFuel, parsePushVal?] | cons c cs => simp [canonOpExt, parseStackOpFuel, parsePushVal?, hR.1, hR.2]⟩

private theorem head_byte_not_special_op_ext :
    ∀ (op : StackOp), compEmittableOpExt op = true →
      ∃ b tail, (Emit.emitStackOp op).toList = b :: tail ∧
        b ≠ 0x67 ∧ b ≠ 0x68 ∧ b ≠ 0x79 ∧ b ≠ 0x7a := by
  intro op hOp
  cases op with
  | dup => exact ⟨0x76, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | swap => exact ⟨0x7c, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | nip => exact ⟨0x77, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | over => exact ⟨0x78, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | rot => exact ⟨0x7b, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | tuck => exact ⟨0x7d, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | drop => exact ⟨0x75, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | placeholder _ _ => exact ⟨0x00, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | pushCodesepIndex => exact ⟨0x00, [], by simp [Emit.emitStackOp, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
  | rawBytes _ => simp [compEmittableOpExt] at hOp
  | pick d =>
      simp only [compEmittableOpExt, decide_eq_true_eq] at hOp
      by_cases hSmall : d ≤ 16
      · obtain ⟨b, tail, hEnc, h67, h68, h79, h7a⟩ :=
          encodePushBigIntL_small_head_ext (Int.ofNat d) (Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hSmall⟩)
        refine ⟨b, tail ++ [0x79], ?_, h67, h68, h79, h7a⟩
        change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x79]).toList = _
        rw [ByteArray.toList_append, ByteArray.toList_mk_singleton,
          emitPushBigInt_small_toList_ext (Int.ofNat d) (Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hSmall⟩), hEnc]
        rfl
      · have hNotS : ¬(Int.ofNat d = -1 ∨ (0 ≤ Int.ofNat d ∧ Int.ofNat d ≤ 16)) := by rw [Int.ofNat_eq_natCast]; omega
        obtain ⟨hGe, hLe, _⟩ := encodeScriptNumber_nat_17_32767 d (by omega) hOp
        obtain ⟨b, tail, hEnc, h67, h68, h79, h7a⟩ := emitPushData_head_not_special _ hGe hLe
        refine ⟨b, tail ++ [0x79], ?_, h67, h68, h79, h7a⟩
        change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x79]).toList = _
        rw [ByteArray.toList_append, ByteArray.toList_mk_singleton, emitPushBigInt_large_eq _ hNotS, hEnc]
        rfl
  | pickStruct d =>
      simp only [compEmittableOpExt, decide_eq_true_eq] at hOp
      by_cases hSmall : d ≤ 16
      · obtain ⟨b, tail, hEnc, h67, h68, h79, h7a⟩ :=
          encodePushBigIntL_small_head_ext (Int.ofNat d) (Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hSmall⟩)
        refine ⟨b, tail ++ [0x79], ?_, h67, h68, h79, h7a⟩
        change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x79]).toList = _
        rw [ByteArray.toList_append, ByteArray.toList_mk_singleton,
          emitPushBigInt_small_toList_ext (Int.ofNat d) (Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hSmall⟩), hEnc]
        rfl
      · have hNotS : ¬(Int.ofNat d = -1 ∨ (0 ≤ Int.ofNat d ∧ Int.ofNat d ≤ 16)) := by rw [Int.ofNat_eq_natCast]; omega
        obtain ⟨hGe, hLe, _⟩ := encodeScriptNumber_nat_17_32767 d (by omega) hOp
        obtain ⟨b, tail, hEnc, h67, h68, h79, h7a⟩ := emitPushData_head_not_special _ hGe hLe
        refine ⟨b, tail ++ [0x79], ?_, h67, h68, h79, h7a⟩
        change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x79]).toList = _
        rw [ByteArray.toList_append, ByteArray.toList_mk_singleton, emitPushBigInt_large_eq _ hNotS, hEnc]
        rfl
  | roll d =>
      simp only [compEmittableOpExt, decide_eq_true_eq] at hOp
      by_cases hSmall : d ≤ 16
      · obtain ⟨b, tail, hEnc, h67, h68, h79, h7a⟩ :=
          encodePushBigIntL_small_head_ext (Int.ofNat d) (Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hSmall⟩)
        refine ⟨b, tail ++ [0x7a], ?_, h67, h68, h79, h7a⟩
        change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x7a]).toList = _
        rw [ByteArray.toList_append, ByteArray.toList_mk_singleton,
          emitPushBigInt_small_toList_ext (Int.ofNat d) (Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hSmall⟩), hEnc]
        rfl
      · have hNotS : ¬(Int.ofNat d = -1 ∨ (0 ≤ Int.ofNat d ∧ Int.ofNat d ≤ 16)) := by rw [Int.ofNat_eq_natCast]; omega
        obtain ⟨hGe, hLe, _⟩ := encodeScriptNumber_nat_17_32767 d (by omega) hOp
        obtain ⟨b, tail, hEnc, h67, h68, h79, h7a⟩ := emitPushData_head_not_special _ hGe hLe
        refine ⟨b, tail ++ [0x7a], ?_, h67, h68, h79, h7a⟩
        change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x7a]).toList = _
        rw [ByteArray.toList_append, ByteArray.toList_mk_singleton, emitPushBigInt_large_eq _ hNotS, hEnc]
        rfl
  | push pv =>
      cases pv with
      | bool b =>
          cases b
          · exact ⟨0x00, [], by simp [Emit.emitStackOp, Emit.encodePushVal, Emit.encodePushBool, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
          · exact ⟨0x51, [], by simp [Emit.emitStackOp, Emit.encodePushVal, Emit.encodePushBool, ByteArray.toList_mk_singleton], by decide, by decide, by decide, by decide⟩
      | bigint i =>
          simp only [compEmittableOpExt, compEmittablePushValExt, decide_eq_true_eq] at hOp
          by_cases hSmall : i = -1 ∨ (0 ≤ i ∧ i ≤ 16)
          · obtain ⟨b, tail, hEnc, h67, h68, h79, h7a⟩ := encodePushBigIntL_small_head_ext i hSmall
            refine ⟨b, tail, ?_, h67, h68, h79, h7a⟩
            change (Emit.encodePushBigInt i).toList = _
            rw [emitPushBigInt_small_toList_ext i hSmall, hEnc]
          · have hSz : 1 ≤ (Emit.encodeScriptNumber i).size ∧ (Emit.encodeScriptNumber i).size ≤ 255 := by
              rcases hOp with h1 | h2 | h3
              · exact absurd (Or.inl h1) hSmall
              · exact absurd (Or.inr h2) hSmall
              · exact h3
            change ∃ b tail, (Emit.encodePushBigInt i).toList = b :: tail ∧ _
            rw [emitPushBigInt_large_eq i hSmall]
            exact emitPushData_head_not_special (Emit.encodeScriptNumber i) hSz.1 hSz.2
      | bytes bs =>
          simp only [compEmittableOpExt, compEmittablePushValExt, decide_eq_true_eq] at hOp
          by_cases h0 : bs.size = 0
          · refine ⟨0x00, [], ?_, by decide, by decide, by decide, by decide⟩
            change (Emit.encodePushBytes bs).toList = _
            simp [Emit.encodePushBytes, h0, ByteArray.toList_mk_singleton]
          · by_cases h1 : bs.size = 1
            · by_cases h116 : 1 ≤ (bs.get! 0).toNat ∧ (bs.get! 0).toNat ≤ 16
              · have hSmall : Int.ofNat (bs.get! 0).toNat = -1 ∨ (0 ≤ Int.ofNat (bs.get! 0).toNat ∧ Int.ofNat (bs.get! 0).toNat ≤ 16) :=
                  Or.inr ⟨Int.natCast_nonneg _, Int.ofNat_le.mpr h116.2⟩
                obtain ⟨b, tail, hEnc, h67, h68, h79, h7a⟩ := encodePushBigIntL_small_head_ext (Int.ofNat (bs.get! 0).toNat) hSmall
                refine ⟨b, tail, ?_, h67, h68, h79, h7a⟩
                change (Emit.encodePushBytes bs).toList = _
                have hE : Emit.encodePushBytes bs = Emit.encodePushBigInt (Int.ofNat (bs.get! 0).toNat) := by
                  unfold Emit.encodePushBytes Emit.encodePushBigInt
                  have hNe0 : (bs.get! 0).toNat ≠ 0 := by omega
                  have h1L : 1 ≤ ((bs.get! 0).toNat : Int) ∧ ((bs.get! 0).toNat : Int) ≤ 16 := by omega
                  simp [h1, h116, hNe0, h1L]
                rw [hE, emitPushBigInt_small_toList_ext _ hSmall, hEnc]
              · by_cases h81 : bs.get! 0 = 0x81
                · refine ⟨0x4f, [], ?_, by decide, by decide, by decide, by decide⟩
                  change (Emit.encodePushBytes bs).toList = _
                  simp [Emit.encodePushBytes, h1, h81, ByteArray.toList_mk_singleton]
                · change ∃ b tail, (Emit.encodePushBytes bs).toList = b :: tail ∧ _
                  have hE : Emit.encodePushBytes bs = Emit.encodePushData bs := by
                    unfold Emit.encodePushBytes
                    simp [h1, h116, h81]
                  rw [hE]
                  exact emitPushData_head_not_special bs (by omega) hOp
            · change ∃ b tail, (Emit.encodePushBytes bs).toList = b :: tail ∧ _
              have hE : Emit.encodePushBytes bs = Emit.encodePushData bs := by
                unfold Emit.encodePushBytes
                simp [h0, h1]
              rw [hE]
              exact emitPushData_head_not_special bs (by omega) hOp
  | opcode name =>
      obtain ⟨b, _, hToL, h67, h68, h79, h7a, _⟩ := head_byte_properties_opcode_ext name hOp
      exact ⟨b, [], hToL, h67, h68, h79, h7a⟩
  | ifOp thn els =>
      refine ⟨0x63, (Emit.emitOps thn).toList ++
        (match els with | none => [] | some [] => [] | some elsB => 0x67 :: (Emit.emitOps elsB).toList) ++ [0x68],
        ?_, by decide, by decide, by decide, by decide⟩
      cases els with
      | none =>
          simp [Emit.emitStackOp, ByteArray.toList_append, ByteArray.toList_mk_singleton]
      | some elsB =>
          cases elsB with
          | nil => simp [Emit.emitStackOp, ByteArray.toList_append, ByteArray.toList_mk_singleton]
          | cons e0 es => simp [Emit.emitStackOp, ByteArray.toList_append, ByteArray.toList_mk_singleton]

private theorem restNotPickOrRoll_of_compEmittableOpsExt :
    ∀ (ops : List StackOp), compEmittableOpsExt ops = true →
      restNotPickOrRoll (Emit.emitOps ops).toList
  | [], _ => by simp [Emit.emitOps, ByteArray.toList_empty, restNotPickOrRoll]
  | op :: rest, hOps => by
      simp only [compEmittableOpsExt, Bool.and_eq_true] at hOps
      obtain ⟨b, tail, hToL, _, _, h79, h7a⟩ := head_byte_not_special_op_ext op hOps.1
      change restNotPickOrRoll ((Emit.emitStackOp op ++ Emit.emitOps rest).toList)
      rw [ByteArray.toList_append, hToL, List.cons_append]
      exact ⟨h7a, h79⟩

private theorem restNotPickOrRoll_append_stop_ext (xs : List UInt8) (hXs : restNotPickOrRoll xs)
    (s : UInt8) (hStop : s = 0x67 ∨ s = 0x68) (rest : List UInt8) :
    restNotPickOrRoll (xs ++ (s :: rest)) := by
  cases xs with
  | nil => rcases hStop with rfl | rfl <;> exact ⟨by decide, by decide⟩
  | cons b bs => exact hXs

private theorem parseOpsFuel_cons_unfold_stop_ext (fuel : Nat) (b : UInt8) (rest : List UInt8)
    (hNotStop : b ≠ 0x67 ∧ b ≠ 0x68) :
    parseOpsFuel (fuel + 1) (b :: rest) true =
      match parseStackOpFuel fuel (b :: rest) with
      | .error e => .error e
      | .ok (op, rest') =>
          match parseOpsFuel fuel rest' true with
          | .error e => .error e
          | .ok (ops, tail) => .ok (op :: ops, tail) := by
  rw [parseOpsFuel.eq_3]
  simp only [hNotStop.1, hNotStop.2, or_self, and_false, ↓reduceIte]
  rfl

private theorem emitOps_toList_cons_ext (op : StackOp) (rest : List StackOp) :
    (Emit.emitOps (op :: rest)).toList = (Emit.emitStackOp op).toList ++ (Emit.emitOps rest).toList := by
  change (Emit.emitStackOp op ++ Emit.emitOps rest).toList = _
  exact ByteArray.toList_append _ _

private theorem parse_round_trip_ext_aux :
    ∀ (n : Nat) (ops : List StackOp),
      (Emit.emitOps ops).toList.length ≤ n →
      compEmittableOpsExt ops = true →
      (∀ fuel, (Emit.emitOps ops).toList.length + 1 ≤ fuel →
        parseOpsFuel fuel (Emit.emitOps ops).toList false = .ok (canonOpsExt ops, [])) ∧
      ((∀ fuel s rest, (Emit.emitOps ops).toList.length + 1 ≤ fuel →
        (s = 0x67 ∨ s = 0x68) →
        parseOpsFuel fuel ((Emit.emitOps ops).toList ++ (s :: rest)) true = .ok (canonOpsExt ops, s :: rest)) ∧
       (∀ fuel suf ops2,
        (Emit.emitOps ops).toList.length + suf.length + 1 ≤ fuel →
        restNotPickOrRoll suf →
        (∀ f, suf.length + 1 ≤ f → parseOpsFuel f suf false = .ok (ops2, [])) →
        parseOpsFuel fuel ((Emit.emitOps ops).toList ++ suf) false = .ok (canonOpsExt ops ++ ops2, []))) := by
  intro n
  induction n with
  | zero =>
      intro ops hLen hOps
      cases ops with
      | nil =>
          refine ⟨fun fuel hFuel => ?_, fun fuel s rest hFuel hStop => ?_, fun fuel suf ops2 hFuel _ hSufP => ?_⟩
          · simp only [Emit.emitOps, ByteArray.toList_empty, canonOpsExt] at hFuel ⊢
            obtain ⟨f', rfl⟩ : ∃ k, fuel = k + 1 := ⟨fuel - 1, by omega⟩
            rfl
          · simp only [Emit.emitOps, ByteArray.toList_empty, List.nil_append, canonOpsExt] at hFuel ⊢
            obtain ⟨f', rfl⟩ : ∃ k, fuel = k + 1 := ⟨fuel - 1, by omega⟩
            rcases hStop with rfl | rfl <;> rfl
          · simp only [Emit.emitOps, ByteArray.toList_empty, List.nil_append, List.length_nil, Nat.zero_add, canonOpsExt] at hFuel ⊢
            exact hSufP fuel hFuel
      | cons op rest =>
          simp only [compEmittableOpsExt, Bool.and_eq_true] at hOps
          obtain ⟨b, tail, hToL, _⟩ := head_byte_not_special_op_ext op hOps.1
          rw [emitOps_toList_cons_ext, hToL] at hLen
          simp at hLen
  | succ n ih =>
      intro ops hLen hOps
      cases ops with
      | nil =>
          refine ⟨fun fuel hFuel => ?_, fun fuel s rest hFuel hStop => ?_, fun fuel suf ops2 hFuel _ hSufP => ?_⟩
          · simp only [Emit.emitOps, ByteArray.toList_empty, canonOpsExt] at hFuel ⊢
            obtain ⟨f', rfl⟩ : ∃ k, fuel = k + 1 := ⟨fuel - 1, by omega⟩
            rfl
          · simp only [Emit.emitOps, ByteArray.toList_empty, List.nil_append, canonOpsExt] at hFuel ⊢
            obtain ⟨f', rfl⟩ : ∃ k, fuel = k + 1 := ⟨fuel - 1, by omega⟩
            rcases hStop with rfl | rfl <;> rfl
          · simp only [Emit.emitOps, ByteArray.toList_empty, List.nil_append, List.length_nil, Nat.zero_add, canonOpsExt] at hFuel ⊢
            exact hSufP fuel hFuel
      | cons op rest =>
          simp only [compEmittableOpsExt, Bool.and_eq_true] at hOps
          obtain ⟨hOp, hRest⟩ := hOps
          obtain ⟨b, opTail, hOpBytes, h67, h68, _, _⟩ := head_byte_not_special_op_ext op hOp
          have hRestLen : (Emit.emitOps rest).toList.length ≤ n := by
            rw [emitOps_toList_cons_ext, List.length_append, hOpBytes, List.length_cons] at hLen; omega
          have hIHR := ih rest hRestLen hRest
          have hParseOp : ∀ fuel suf, (Emit.emitStackOp op).toList.length ≤ fuel →
              restNotPickOrRoll suf →
              parseStackOpFuel fuel ((Emit.emitStackOp op).toList ++ suf) = .ok (canonOpExt op, suf) := by
            intro fuel suf hOpFuel hSuf
            obtain ⟨f', rfl⟩ : ∃ k, fuel = k + 1 := by
              rw [hOpBytes, List.length_cons] at hOpFuel; exact ⟨fuel - 1, by omega⟩
            cases op with
            | dup => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOpExt, parseStackOpFuel, parsePushVal?, parseStackOp1?]
            | swap => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOpExt, parseStackOpFuel, parsePushVal?, parseStackOp1?]
            | nip => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOpExt, parseStackOpFuel, parsePushVal?, parseStackOp1?]
            | over => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOpExt, parseStackOpFuel, parsePushVal?, parseStackOp1?]
            | rot => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOpExt, parseStackOpFuel, parsePushVal?, parseStackOp1?]
            | tuck => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOpExt, parseStackOpFuel, parsePushVal?, parseStackOp1?]
            | drop => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOpExt, parseStackOpFuel, parsePushVal?, parseStackOp1?]
            | placeholder _ _ =>
                cases suf with
                | nil => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOpExt, parseStackOpFuel, parsePushVal?]
                | cons c cs => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOpExt, parseStackOpFuel, parsePushVal?, hSuf.1, hSuf.2]
            | pushCodesepIndex =>
                cases suf with
                | nil => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOpExt, parseStackOpFuel, parsePushVal?]
                | cons c cs => simp [Emit.emitStackOp, ByteArray.toList_mk_singleton, canonOpExt, parseStackOpFuel, parsePushVal?, hSuf.1, hSuf.2]
            | rawBytes _ => simp [compEmittableOpExt] at hOp
            | opcode name =>
                obtain ⟨b0, _, hToL, _, _, _, _, hP⟩ := head_byte_properties_opcode_ext name hOp
                rw [hToL]; exact hP f' suf hSuf
            | pick d =>
                simp only [compEmittableOpExt, decide_eq_true_eq] at hOp
                by_cases hSmallN : d ≤ 16
                · have hSmall : Int.ofNat d = -1 ∨ (0 ≤ Int.ofNat d ∧ Int.ofNat d ≤ 16) :=
                    Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hSmallN⟩
                  have hE : (Emit.emitStackOp (.pick d)).toList = encodePushBigIntL (Int.ofNat d) ++ [0x79] := by
                    change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x79]).toList = _
                    rw [ByteArray.toList_append, ByteArray.toList_mk_singleton, emitPushBigInt_small_toList_ext _ hSmall]
                  rw [hE, List.append_assoc]
                  have hP := parsePushBigInt_small_ext (Int.ofNat d) hSmall (0x79 :: suf)
                  obtain ⟨c, cs, hEnc, _⟩ := encodePushBigIntL_small_head_ext (Int.ofNat d) hSmall
                  have hEqC : encodePushBigIntL (Int.ofNat d) ++ (0x79 :: suf) = c :: (cs ++ (0x79 :: suf)) := by
                    rw [hEnc]; rfl
                  change parseStackOpFuel (f' + 1) (encodePushBigIntL (Int.ofNat d) ++ (0x79 :: suf)) = _
                  rw [hEqC] at hP ⊢
                  unfold parseStackOpFuel
                  rw [hP]; simp [canonOpExt]
                · have hNotS : ¬(Int.ofNat d = -1 ∨ (0 ≤ Int.ofNat d ∧ Int.ofNat d ≤ 16)) := by rw [Int.ofNat_eq_natCast]; omega
                  obtain ⟨hGe, hLe, hDec⟩ := encodeScriptNumber_nat_17_32767 d (by omega) hOp
                  have hE : (Emit.emitStackOp (.pick d)).toList =
                      (Emit.encodePushData (Emit.encodeScriptNumber (Int.ofNat d))).toList ++ [0x79] := by
                    change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x79]).toList = _
                    rw [ByteArray.toList_append, ByteArray.toList_mk_singleton, emitPushBigInt_large_eq _ hNotS]
                  rw [hE, List.append_assoc]
                  have hP := parsePushData_1_to_255 (Emit.encodeScriptNumber (Int.ofNat d)) hGe hLe (0x79 :: suf)
                  obtain ⟨c, cs, hEnc, _⟩ := emitPushData_head_not_special (Emit.encodeScriptNumber (Int.ofNat d)) hGe hLe
                  have hEqC : (Emit.encodePushData (Emit.encodeScriptNumber (Int.ofNat d))).toList ++ (0x79 :: suf) =
                      c :: (cs ++ (0x79 :: suf)) := by rw [hEnc]; rfl
                  change parseStackOpFuel (f' + 1) ((Emit.encodePushData (Emit.encodeScriptNumber (Int.ofNat d))).toList ++ (0x79 :: suf)) = _
                  rw [hEqC] at hP ⊢
                  unfold parseStackOpFuel
                  rw [hP]; simp only; rw [hDec]; simp [canonOpExt]
            | pickStruct d =>
                simp only [compEmittableOpExt, decide_eq_true_eq] at hOp
                by_cases hSmallN : d ≤ 16
                · have hSmall : Int.ofNat d = -1 ∨ (0 ≤ Int.ofNat d ∧ Int.ofNat d ≤ 16) :=
                    Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hSmallN⟩
                  have hE : (Emit.emitStackOp (.pickStruct d)).toList = encodePushBigIntL (Int.ofNat d) ++ [0x79] := by
                    change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x79]).toList = _
                    rw [ByteArray.toList_append, ByteArray.toList_mk_singleton, emitPushBigInt_small_toList_ext _ hSmall]
                  rw [hE, List.append_assoc]
                  have hP := parsePushBigInt_small_ext (Int.ofNat d) hSmall (0x79 :: suf)
                  obtain ⟨c, cs, hEnc, _⟩ := encodePushBigIntL_small_head_ext (Int.ofNat d) hSmall
                  have hEqC : encodePushBigIntL (Int.ofNat d) ++ (0x79 :: suf) = c :: (cs ++ (0x79 :: suf)) := by
                    rw [hEnc]; rfl
                  change parseStackOpFuel (f' + 1) (encodePushBigIntL (Int.ofNat d) ++ (0x79 :: suf)) = _
                  rw [hEqC] at hP ⊢
                  unfold parseStackOpFuel
                  rw [hP]; simp [canonOpExt]
                · have hNotS : ¬(Int.ofNat d = -1 ∨ (0 ≤ Int.ofNat d ∧ Int.ofNat d ≤ 16)) := by rw [Int.ofNat_eq_natCast]; omega
                  obtain ⟨hGe, hLe, hDec⟩ := encodeScriptNumber_nat_17_32767 d (by omega) hOp
                  have hE : (Emit.emitStackOp (.pickStruct d)).toList =
                      (Emit.encodePushData (Emit.encodeScriptNumber (Int.ofNat d))).toList ++ [0x79] := by
                    change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x79]).toList = _
                    rw [ByteArray.toList_append, ByteArray.toList_mk_singleton, emitPushBigInt_large_eq _ hNotS]
                  rw [hE, List.append_assoc]
                  have hP := parsePushData_1_to_255 (Emit.encodeScriptNumber (Int.ofNat d)) hGe hLe (0x79 :: suf)
                  obtain ⟨c, cs, hEnc, _⟩ := emitPushData_head_not_special (Emit.encodeScriptNumber (Int.ofNat d)) hGe hLe
                  have hEqC : (Emit.encodePushData (Emit.encodeScriptNumber (Int.ofNat d))).toList ++ (0x79 :: suf) =
                      c :: (cs ++ (0x79 :: suf)) := by rw [hEnc]; rfl
                  change parseStackOpFuel (f' + 1) ((Emit.encodePushData (Emit.encodeScriptNumber (Int.ofNat d))).toList ++ (0x79 :: suf)) = _
                  rw [hEqC] at hP ⊢
                  unfold parseStackOpFuel
                  rw [hP]; simp only; rw [hDec]; simp [canonOpExt]
            | roll d =>
                simp only [compEmittableOpExt, decide_eq_true_eq] at hOp
                by_cases hSmallN : d ≤ 16
                · have hSmall : Int.ofNat d = -1 ∨ (0 ≤ Int.ofNat d ∧ Int.ofNat d ≤ 16) :=
                    Or.inr ⟨Int.natCast_nonneg d, Int.ofNat_le.mpr hSmallN⟩
                  have hE : (Emit.emitStackOp (.roll d)).toList = encodePushBigIntL (Int.ofNat d) ++ [0x7a] := by
                    change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x7a]).toList = _
                    rw [ByteArray.toList_append, ByteArray.toList_mk_singleton, emitPushBigInt_small_toList_ext _ hSmall]
                  rw [hE, List.append_assoc]
                  have hP := parsePushBigInt_small_ext (Int.ofNat d) hSmall (0x7a :: suf)
                  obtain ⟨c, cs, hEnc, _⟩ := encodePushBigIntL_small_head_ext (Int.ofNat d) hSmall
                  have hEqC : encodePushBigIntL (Int.ofNat d) ++ (0x7a :: suf) = c :: (cs ++ (0x7a :: suf)) := by
                    rw [hEnc]; rfl
                  change parseStackOpFuel (f' + 1) (encodePushBigIntL (Int.ofNat d) ++ (0x7a :: suf)) = _
                  rw [hEqC] at hP ⊢
                  unfold parseStackOpFuel
                  rw [hP]; simp [canonOpExt]
                · have hNotS : ¬(Int.ofNat d = -1 ∨ (0 ≤ Int.ofNat d ∧ Int.ofNat d ≤ 16)) := by rw [Int.ofNat_eq_natCast]; omega
                  obtain ⟨hGe, hLe, hDec⟩ := encodeScriptNumber_nat_17_32767 d (by omega) hOp
                  have hE : (Emit.emitStackOp (.roll d)).toList =
                      (Emit.encodePushData (Emit.encodeScriptNumber (Int.ofNat d))).toList ++ [0x7a] := by
                    change (Emit.encodePushBigInt (Int.ofNat d) ++ ByteArray.mk #[0x7a]).toList = _
                    rw [ByteArray.toList_append, ByteArray.toList_mk_singleton, emitPushBigInt_large_eq _ hNotS]
                  rw [hE, List.append_assoc]
                  have hP := parsePushData_1_to_255 (Emit.encodeScriptNumber (Int.ofNat d)) hGe hLe (0x7a :: suf)
                  obtain ⟨c, cs, hEnc, _⟩ := emitPushData_head_not_special (Emit.encodeScriptNumber (Int.ofNat d)) hGe hLe
                  have hEqC : (Emit.encodePushData (Emit.encodeScriptNumber (Int.ofNat d))).toList ++ (0x7a :: suf) =
                      c :: (cs ++ (0x7a :: suf)) := by rw [hEnc]; rfl
                  change parseStackOpFuel (f' + 1) ((Emit.encodePushData (Emit.encodeScriptNumber (Int.ofNat d))).toList ++ (0x7a :: suf)) = _
                  rw [hEqC] at hP ⊢
                  unfold parseStackOpFuel
                  rw [hP]; simp only; rw [hDec]; simp [canonOpExt]
            | push pv =>
                cases pv with
                | bool bv =>
                    cases bv with
                    | false =>
                        cases suf with
                        | nil => simp [Emit.emitStackOp, Emit.encodePushVal, Emit.encodePushBool, ByteArray.toList_mk_singleton, canonOpExt, parseStackOpFuel, parsePushVal?]
                        | cons c cs => simp [Emit.emitStackOp, Emit.encodePushVal, Emit.encodePushBool, ByteArray.toList_mk_singleton, canonOpExt, parseStackOpFuel, parsePushVal?, hSuf.1, hSuf.2]
                    | true =>
                        cases suf with
                        | nil => simp [Emit.emitStackOp, Emit.encodePushVal, Emit.encodePushBool, ByteArray.toList_mk_singleton, canonOpExt, parseStackOpFuel, parsePushVal?]
                        | cons c cs => simp [Emit.emitStackOp, Emit.encodePushVal, Emit.encodePushBool, ByteArray.toList_mk_singleton, canonOpExt, parseStackOpFuel, parsePushVal?, hSuf.1, hSuf.2]
                | bigint i =>
                    simp only [compEmittableOpExt, compEmittablePushValExt, decide_eq_true_eq] at hOp
                    by_cases hSmall : i = -1 ∨ (0 ≤ i ∧ i ≤ 16)
                    · have hE : (Emit.emitStackOp (.push (.bigint i))).toList = encodePushBigIntL i :=
                        emitPushBigInt_small_toList_ext i hSmall
                      rw [hE]
                      have hP := parsePushBigInt_small_ext i hSmall suf
                      have hCons : ∃ c cs, encodePushBigIntL i ++ suf = c :: cs := by
                        rw [← hE, hOpBytes]; exact ⟨b, opTail ++ suf, rfl⟩
                      obtain ⟨c, cs, hEqC⟩ := hCons
                      rw [hEqC] at hP ⊢
                      unfold parseStackOpFuel
                      rw [hP]
                      cases suf with
                      | nil => simp [canonOpExt, hSmall]
                      | cons s0 ss => simp [canonOpExt, hSmall, hSuf.1, hSuf.2]
                    · have hSz : 1 ≤ (Emit.encodeScriptNumber i).size ∧ (Emit.encodeScriptNumber i).size ≤ 255 := by
                        rcases hOp with h1 | h2 | h3
                        · exact absurd (Or.inl h1) hSmall
                        · exact absurd (Or.inr h2) hSmall
                        · exact h3
                      have hE : (Emit.emitStackOp (.push (.bigint i))).toList =
                          (Emit.encodePushData (Emit.encodeScriptNumber i)).toList := by
                        change (Emit.encodePushBigInt i).toList = _
                        rw [emitPushBigInt_large_eq i hSmall]
                      rw [hE]
                      have hP := parsePushData_1_to_255 (Emit.encodeScriptNumber i) hSz.1 hSz.2 suf
                      have hCons : ∃ c cs, (Emit.encodePushData (Emit.encodeScriptNumber i)).toList ++ suf = c :: cs := by
                        rw [← hE, hOpBytes]; exact ⟨b, opTail ++ suf, rfl⟩
                      obtain ⟨c, cs, hEqC⟩ := hCons
                      rw [hEqC] at hP ⊢
                      unfold parseStackOpFuel
                      rw [hP]
                      cases suf with
                      | nil => simp [canonOpExt, hSmall]
                      | cons s0 ss => simp [canonOpExt, hSmall, hSuf.1, hSuf.2]
                | bytes bs =>
                    simp only [compEmittableOpExt, compEmittablePushValExt, decide_eq_true_eq] at hOp
                    by_cases h0 : bs.size = 0
                    · have hE : (Emit.emitStackOp (.push (.bytes bs))).toList = [0x00] := by
                        change (Emit.encodePushBytes bs).toList = _
                        simp [Emit.encodePushBytes, h0, ByteArray.toList_mk_singleton]
                      rw [hE]
                      cases suf with
                      | nil => simp [canonOpExt, h0, parseStackOpFuel, parsePushVal?]
                      | cons s0 ss => simp [canonOpExt, h0, parseStackOpFuel, parsePushVal?, hSuf.1, hSuf.2]
                    · by_cases h1 : bs.size = 1
                      · by_cases h116 : 1 ≤ (bs.get! 0).toNat ∧ (bs.get! 0).toNat ≤ 16
                        · have hSmall : Int.ofNat (bs.get! 0).toNat = -1 ∨ (0 ≤ Int.ofNat (bs.get! 0).toNat ∧ Int.ofNat (bs.get! 0).toNat ≤ 16) :=
                            Or.inr ⟨Int.natCast_nonneg _, Int.ofNat_le.mpr h116.2⟩
                          have hE : (Emit.emitStackOp (.push (.bytes bs))).toList = encodePushBigIntL (Int.ofNat (bs.get! 0).toNat) := by
                            change (Emit.encodePushBytes bs).toList = _
                            have hEB : Emit.encodePushBytes bs = Emit.encodePushBigInt (Int.ofNat (bs.get! 0).toNat) := by
                              unfold Emit.encodePushBytes Emit.encodePushBigInt
                              have hNe0 : (bs.get! 0).toNat ≠ 0 := by omega
                              have h1L : 1 ≤ ((bs.get! 0).toNat : Int) ∧ ((bs.get! 0).toNat : Int) ≤ 16 := by omega
                              simp [h1, h116, hNe0, h1L]
                            rw [hEB, emitPushBigInt_small_toList_ext _ hSmall]
                          rw [hE]
                          have hP := parsePushBigInt_small_ext (Int.ofNat (bs.get! 0).toNat) hSmall suf
                          have hCons : ∃ c cs, encodePushBigIntL (Int.ofNat (bs.get! 0).toNat) ++ suf = c :: cs := by
                            rw [← hE, hOpBytes]; exact ⟨b, opTail ++ suf, rfl⟩
                          obtain ⟨c, cs, hEqC⟩ := hCons
                          rw [hEqC] at hP ⊢
                          unfold parseStackOpFuel
                          rw [hP]
                          cases suf with
                          | nil => simp [canonOpExt, h1, h116]
                          | cons s0 ss => simp [canonOpExt, h1, h116, hSuf.1, hSuf.2]
                        · by_cases h81 : bs.get! 0 = 0x81
                          · have hE : (Emit.emitStackOp (.push (.bytes bs))).toList = [0x4f] := by
                              change (Emit.encodePushBytes bs).toList = _
                              simp [Emit.encodePushBytes, h1, h81, ByteArray.toList_mk_singleton]
                            rw [hE]
                            cases suf with
                            | nil => simp [canonOpExt, h1, h81, parseStackOpFuel, parsePushVal?]
                            | cons s0 ss => simp [canonOpExt, h1, h81, parseStackOpFuel, parsePushVal?, hSuf.1, hSuf.2]
                          · have hE : (Emit.emitStackOp (.push (.bytes bs))).toList = (Emit.encodePushData bs).toList := by
                              change (Emit.encodePushBytes bs).toList = _
                              unfold Emit.encodePushBytes
                              simp [h1, h116, h81]
                            rw [hE]
                            have hP := parsePushData_1_to_255 bs (by omega) hOp suf
                            have hCons : ∃ c cs, (Emit.encodePushData bs).toList ++ suf = c :: cs := by
                              rw [← hE, hOpBytes]; exact ⟨b, opTail ++ suf, rfl⟩
                            obtain ⟨c, cs, hEqC⟩ := hCons
                            rw [hEqC] at hP ⊢
                            unfold parseStackOpFuel
                            rw [hP]
                            cases suf with
                            | nil => simp [canonOpExt, h1, h116, h81]
                            | cons s0 ss => simp [canonOpExt, h1, h116, h81, hSuf.1, hSuf.2]
                      · have hE : (Emit.emitStackOp (.push (.bytes bs))).toList = (Emit.encodePushData bs).toList := by
                          change (Emit.encodePushBytes bs).toList = _
                          unfold Emit.encodePushBytes
                          simp [h0, h1]
                        rw [hE]
                        have hP := parsePushData_1_to_255 bs (by omega) hOp suf
                        have hCons : ∃ c cs, (Emit.encodePushData bs).toList ++ suf = c :: cs := by
                          rw [← hE, hOpBytes]; exact ⟨b, opTail ++ suf, rfl⟩
                        obtain ⟨c, cs, hEqC⟩ := hCons
                        rw [hEqC] at hP ⊢
                        unfold parseStackOpFuel
                        rw [hP]
                        cases suf with
                        | nil => simp [canonOpExt, h0, h1]
                        | cons s0 ss => simp [canonOpExt, h0, h1, hSuf.1, hSuf.2]
            | ifOp thn els =>
                cases els with
                | none =>
                    simp only [compEmittableOpExt] at hOp
                    have hE : (Emit.emitStackOp (.ifOp thn none)).toList =
                        0x63 :: ((Emit.emitOps thn).toList ++ (0x68 :: [])) := by
                      simp [Emit.emitStackOp, ByteArray.toList_append, ByteArray.toList_mk_singleton]
                    have hThnLen : (Emit.emitOps thn).toList.length ≤ n := by
                      rw [emitOps_toList_cons_ext, List.length_append, hE] at hLen; simp at hLen; omega
                    have hThnFuel : (Emit.emitOps thn).toList.length + 1 ≤ f' := by
                      rw [hE] at hOpFuel; simp at hOpFuel; omega
                    have hIHThn := (ih thn hThnLen hOp).2.1 f' 0x68 suf hThnFuel (Or.inr rfl)
                    rw [hE, List.cons_append, List.append_assoc]
                    unfold parseStackOpFuel
                    simp only [show parsePushVal? (0x63 :: _) = none from rfl, ↓reduceIte,
                      List.singleton_append, hIHThn, canonOpExt]
                | some elsB =>
                    cases elsB with
                    | nil =>
                        simp only [compEmittableOpExt] at hOp
                        have hE : (Emit.emitStackOp (.ifOp thn (some []))).toList =
                            0x63 :: ((Emit.emitOps thn).toList ++ (0x68 :: [])) := by
                          simp [Emit.emitStackOp, ByteArray.toList_append, ByteArray.toList_mk_singleton]
                        have hThnLen : (Emit.emitOps thn).toList.length ≤ n := by
                          rw [emitOps_toList_cons_ext, List.length_append, hE] at hLen; simp at hLen; omega
                        have hThnFuel : (Emit.emitOps thn).toList.length + 1 ≤ f' := by
                          rw [hE] at hOpFuel; simp at hOpFuel; omega
                        have hIHThn := (ih thn hThnLen hOp).2.1 f' 0x68 suf hThnFuel (Or.inr rfl)
                        rw [hE, List.cons_append, List.append_assoc]
                        unfold parseStackOpFuel
                        simp only [show parsePushVal? (0x63 :: _) = none from rfl, ↓reduceIte,
                          List.singleton_append, hIHThn, canonOpExt]
                    | cons e0 es =>
                        simp only [compEmittableOpExt, Bool.and_eq_true] at hOp
                        have hE : (Emit.emitStackOp (.ifOp thn (some (e0 :: es)))).toList =
                            0x63 :: ((Emit.emitOps thn).toList ++ (0x67 :: ((Emit.emitOps (e0 :: es)).toList ++ [0x68]))) := by
                          simp [Emit.emitStackOp, ByteArray.toList_append, ByteArray.toList_mk_singleton,
                            List.append_assoc]
                        have hThnLen : (Emit.emitOps thn).toList.length ≤ n := by
                          rw [emitOps_toList_cons_ext, List.length_append, hE] at hLen; simp at hLen; omega
                        have hElsLen : (Emit.emitOps (e0 :: es)).toList.length ≤ n := by
                          rw [emitOps_toList_cons_ext, List.length_append, hE] at hLen; simp at hLen; omega
                        have hThnFuel : (Emit.emitOps thn).toList.length + 1 ≤ f' := by
                          rw [hE] at hOpFuel; simp at hOpFuel; omega
                        have hElsFuel : (Emit.emitOps (e0 :: es)).toList.length + 1 ≤ f' := by
                          rw [hE] at hOpFuel; simp at hOpFuel; omega
                        have hIHThn := (ih thn hThnLen hOp.1).2.1 f' 0x67
                          ((Emit.emitOps (e0 :: es)).toList ++ (0x68 :: suf)) hThnFuel (Or.inl rfl)
                        have hIHEls := (ih (e0 :: es) hElsLen hOp.2).2.1 f' 0x68 suf hElsFuel (Or.inr rfl)
                        rw [hE]
                        simp only [List.cons_append, List.append_assoc, List.nil_append]
                        unfold parseStackOpFuel
                        simp only [show parsePushVal? (0x63 :: _) = none from rfl, ↓reduceIte, hIHThn, hIHEls, canonOpExt]
          refine ⟨?_, ?_, ?_⟩
          · intro fuel hFuel
            rw [emitOps_toList_cons_ext] at hFuel ⊢
            have hFuelPos : 1 ≤ fuel := by omega
            obtain ⟨f', rfl⟩ : ∃ k, fuel = k + 1 := ⟨fuel - 1, by omega⟩
            have hOpFuel : (Emit.emitStackOp op).toList.length ≤ f' := by
              rw [List.length_append] at hFuel; omega
            have hRestFuel : (Emit.emitOps rest).toList.length + 1 ≤ f' := by
              rw [List.length_append, hOpBytes, List.length_cons] at hFuel; omega
            have hCons : (Emit.emitStackOp op).toList ++ (Emit.emitOps rest).toList =
                b :: (opTail ++ (Emit.emitOps rest).toList) := by rw [hOpBytes, List.cons_append]
            rw [hCons, parseOpsFuel_cons_unfold, ← hCons,
                hParseOp f' (Emit.emitOps rest).toList hOpFuel (restNotPickOrRoll_of_compEmittableOpsExt rest hRest)]
            dsimp only
            rw [hIHR.1 f' hRestFuel]
            rfl
          · intro fuel s suf hFuel hStop
            rw [emitOps_toList_cons_ext] at hFuel ⊢
            have hFuelPos : 1 ≤ fuel := by omega
            obtain ⟨f', rfl⟩ : ∃ k, fuel = k + 1 := ⟨fuel - 1, by omega⟩
            have hOpFuel : (Emit.emitStackOp op).toList.length ≤ f' := by
              rw [List.length_append] at hFuel; omega
            have hRestFuel : (Emit.emitOps rest).toList.length + 1 ≤ f' := by
              rw [List.length_append, hOpBytes, List.length_cons] at hFuel; omega
            have hCons : ((Emit.emitStackOp op).toList ++ (Emit.emitOps rest).toList) ++ (s :: suf) =
                b :: (opTail ++ (Emit.emitOps rest).toList ++ (s :: suf)) := by
              rw [hOpBytes]; simp [List.cons_append, List.append_assoc]
            have hBack : b :: (opTail ++ (Emit.emitOps rest).toList ++ (s :: suf)) =
                (Emit.emitStackOp op).toList ++ ((Emit.emitOps rest).toList ++ (s :: suf)) := by
              rw [hOpBytes]; simp [List.cons_append, List.append_assoc]
            rw [hCons, parseOpsFuel_cons_unfold_stop_ext f' b _ ⟨h67, h68⟩, hBack,
                hParseOp f' ((Emit.emitOps rest).toList ++ (s :: suf)) hOpFuel
                  (restNotPickOrRoll_append_stop_ext _ (restNotPickOrRoll_of_compEmittableOpsExt rest hRest) s hStop suf)]
            dsimp only
            rw [hIHR.2.1 f' s suf hRestFuel hStop]
            rfl
          · intro fuel suf ops2 hFuel hSufPR hSufP
            rw [emitOps_toList_cons_ext] at hFuel ⊢
            have hFuelPos : 1 ≤ fuel := by omega
            obtain ⟨f', rfl⟩ : ∃ k, fuel = k + 1 := ⟨fuel - 1, by omega⟩
            have hOpFuel : (Emit.emitStackOp op).toList.length ≤ f' := by
              rw [List.length_append] at hFuel; omega
            have hRestFuel : (Emit.emitOps rest).toList.length + suf.length + 1 ≤ f' := by
              rw [List.length_append, hOpBytes, List.length_cons] at hFuel; omega
            have hNotPR : restNotPickOrRoll ((Emit.emitOps rest).toList ++ suf) := by
              cases hR : (Emit.emitOps rest).toList with
              | nil => simpa using hSufPR
              | cons c cs =>
                  have hRPR := restNotPickOrRoll_of_compEmittableOpsExt rest hRest
                  rw [hR] at hRPR
                  simpa [List.cons_append] using hRPR
            have hCons : ((Emit.emitStackOp op).toList ++ (Emit.emitOps rest).toList) ++ suf =
                b :: (opTail ++ ((Emit.emitOps rest).toList ++ suf)) := by
              rw [hOpBytes]; simp [List.cons_append, List.append_assoc]
            have hBack : b :: (opTail ++ ((Emit.emitOps rest).toList ++ suf)) =
                (Emit.emitStackOp op).toList ++ ((Emit.emitOps rest).toList ++ suf) := by
              rw [hOpBytes]; simp [List.cons_append]
            rw [hCons, parseOpsFuel_cons_unfold, hBack,
                hParseOp f' ((Emit.emitOps rest).toList ++ suf) hOpFuel hNotPR]
            dsimp only
            rw [hIHR.2.2 f' suf ops2 hRestFuel hSufPR hSufP]
            rfl

private theorem parseFuel_mono_both :
    ∀ (f1 f2 : Nat), f1 ≤ f2 →
      (∀ (bs : List UInt8) (res : StackOp × List UInt8),
        parseStackOpFuel f1 bs = .ok res → parseStackOpFuel f2 bs = .ok res) ∧
      (∀ (bs : List UInt8) (stop : Bool) (res : List StackOp × List UInt8),
        parseOpsFuel f1 bs stop = .ok res → parseOpsFuel f2 bs stop = .ok res)
  | 0, _, _ => ⟨fun _ _ h => by simp [parseStackOpFuel] at h, fun _ _ _ h => by simp [parseOpsFuel] at h⟩
  | f1' + 1, 0, hLe => by omega
  | f1' + 1, f2' + 1, hLe => by
      have ⟨ihOp, ihOps⟩ := parseFuel_mono_both f1' f2' (by omega)
      refine ⟨?_, ?_⟩
      · intro bs res hOk
        cases bs with
        | nil => simp [parseStackOpFuel] at hOk
        | cons b rest =>
            unfold parseStackOpFuel at hOk ⊢
            cases hPush : parsePushVal? (b :: rest) with
            | some r => simp only [hPush] at hOk ⊢; exact hOk
            | none =>
                simp only [hPush] at hOk ⊢
                by_cases hIf : b = 0x63
                · simp only [hIf, ↓reduceIte] at hOk ⊢
                  cases hThn : parseOpsFuel f1' rest true with
                  | error e => simp [hThn] at hOk
                  | ok pThn =>
                      rw [ihOps rest true pThn hThn]
                      rcases pThn with ⟨thn, afterThn⟩
                      simp only [hThn] at hOk
                      dsimp only at hOk ⊢
                      cases afterThn with
                      | nil => simp at hOk
                      | cons c cs =>
                          by_cases hc67 : c = 0x67
                          · subst hc67
                            simp only at hOk ⊢
                            cases hEls : parseOpsFuel f1' cs true with
                            | error e => simp [hEls] at hOk
                            | ok pEls =>
                                rw [ihOps cs true pEls hEls]
                                simp only [hEls] at hOk
                                exact hOk
                          · by_cases hc68 : c = 0x68
                            · subst hc68; exact hOk
                            · have hne1 : c ≠ 103 := hc67
                              have hne2 : c ≠ 104 := hc68
                              simp [hne1, hne2] at hOk
                · simp only [hIf, ↓reduceIte] at hOk ⊢
                  by_cases hNotIf : b = 0x64
                  · simp only [hNotIf, ↓reduceIte] at hOk ⊢
                    cases hThn : parseOpsFuel f1' rest true with
                    | error e => simp [hThn] at hOk
                    | ok pThn =>
                        rw [ihOps rest true pThn hThn]
                        rcases pThn with ⟨thn, afterThn⟩
                        simp only [hThn] at hOk
                        dsimp only at hOk ⊢
                        cases afterThn with
                        | nil => simp at hOk
                        | cons c cs =>
                            by_cases hc67 : c = 0x67
                            · subst hc67
                              simp only at hOk ⊢
                              cases hEls : parseOpsFuel f1' cs true with
                              | error e => simp [hEls] at hOk
                              | ok pEls =>
                                  rw [ihOps cs true pEls hEls]
                                  simp only [hEls] at hOk
                                  exact hOk
                            · by_cases hc68 : c = 0x68
                              · subst hc68; exact hOk
                              · have hne1 : c ≠ 103 := hc67
                                have hne2 : c ≠ 104 := hc68
                                simp [hne1, hne2] at hOk
                  · simp only [hNotIf, ↓reduceIte] at hOk ⊢; exact hOk
      · intro bs stop res hOk
        cases bs with
        | nil => exact hOk
        | cons b rest =>
            unfold parseOpsFuel at hOk ⊢
            by_cases hStop : stop = true ∧ (b = 0x67 ∨ b = 0x68)
            · simp only [hStop] at hOk ⊢; exact hOk
            · simp only [hStop, ↓reduceIte] at hOk ⊢
              cases hOp : parseStackOpFuel f1' (b :: rest) with
              | error e => simp [hOp] at hOk
              | ok pOp =>
                  rw [ihOp (b :: rest) pOp hOp]
                  rcases pOp with ⟨op, restOp⟩
                  simp only [hOp] at hOk
                  dsimp only at hOk ⊢
                  cases hRest : parseOpsFuel f1' restOp stop with
                  | error e => simp [hRest] at hOk
                  | ok pRest =>
                      rw [ihOps restOp stop pRest hRest]
                      simp only [hRest] at hOk
                      exact hOk

private theorem emitOps_toList_append_ext (xs ys : List StackOp) :
    (Emit.emitOps (xs ++ ys)).toList = (Emit.emitOps xs).toList ++ (Emit.emitOps ys).toList := by
  induction xs with
  | nil => simp [Emit.emitOps, ByteArray.toList_empty]
  | cons x xs ih =>
      simp only [List.cons_append, emitOps_toList_cons_ext, ih, List.append_assoc]

/-- Extended byte-array parser round-trip for `ops1 ++ ops2` where `ops1` satisfies
`compEmittableOpsExt` and `ops2` already parses cleanly without starting with `OP_PICK`/`OP_ROLL`. -/
theorem parseScript_emitOpsFast_append_of_compEmittableExt
    (ops1 ops2 ops2Parsed : List StackOp)
    (h1 : compEmittableOpsExt ops1 = true)
    (h2NotPR : ∀ b bs', (Emit.emitOpsFast ops2).toList = b :: bs' → b ≠ 0x79 ∧ b ≠ 0x7a)
    (h2Parse : parseScript (Emit.emitOpsFast ops2) = .ok ops2Parsed) :
    parseScript (Emit.emitOpsFast (ops1 ++ ops2)) = .ok (canonOpsExt ops1 ++ ops2Parsed) := by
  rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast (ops1 ++ ops2)]
  rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast ops2] at h2NotPR h2Parse
  have h2PR : restNotPickOrRoll (Emit.emitOps ops2).toList := by
    cases h : (Emit.emitOps ops2).toList with
    | nil => trivial
    | cons b bs' =>
        have hp := h2NotPR b bs' h
        exact ⟨hp.2, hp.1⟩
  have h2Fuel : ∀ f, (Emit.emitOps ops2).toList.length + 1 ≤ f →
      parseOpsFuel f (Emit.emitOps ops2).toList false = .ok (ops2Parsed, []) := by
    intro f hf
    unfold parseScript parseOps at h2Parse
    cases hP : parseOpsFuel ((Emit.emitOps ops2).toList.length + 1) (Emit.emitOps ops2).toList false with
    | error e => simp [hP] at h2Parse
    | ok pair =>
        simp only [hP] at h2Parse
        cases hTail : pair.2 with
        | cons _ _ => simp [hTail] at h2Parse
        | nil =>
            simp only [hTail, Except.ok.injEq] at h2Parse
            have hPairEq : pair = (ops2Parsed, []) := by
              cases pair; simp only at h2Parse hTail; subst h2Parse; subst hTail; rfl
            rw [hPairEq] at hP
            exact (parseFuel_mono_both _ _ hf).2 _ false _ hP
  unfold parseScript parseOps
  rw [emitOps_toList_append_ext, List.length_append]
  rw [(parse_round_trip_ext_aux (Emit.emitOps ops1).toList.length ops1 (Nat.le_refl _) h1).2.2
    ((Emit.emitOps ops1).toList.length + (Emit.emitOps ops2).toList.length + 1)
    (Emit.emitOps ops2).toList ops2Parsed (Nat.le_refl _) h2PR h2Fuel]

/-- Extended byte-array parser round-trip for any op list satisfying `compEmittableOpsExt`. -/
theorem parseScript_emitOpsFast_of_compEmittableExt (ops : List StackOp)
    (hOps : compEmittableOpsExt ops = true) :
    parseScript (Emit.emitOpsFast ops) = .ok (canonOpsExt ops) := by
  rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast ops]
  unfold parseScript parseOps
  rw [(parse_round_trip_ext_aux (Emit.emitOps ops).toList.length ops (Nat.le_refl _) hOps).1
    ((Emit.emitOps ops).toList.length + 1) (Nat.le_refl _)]

/-! ## Tag-Tracked Semantic Equivalence (`CanonTag`, `checkCanonOps`) -/

/-- Abstract per-slot equivalence tag between parsed-bytecode execution (`vP`)
and original IR execution (`vO`). -/
inductive CanonTag where
  | exact        -- `vP = vO`
  | boolAsInt    -- `vP = vO ∨ ∃ b, vO = .vBool b ∧ vP = .vBigint (if b then 1 else 0)`
  | intAsBytes   -- `vP = vO ∨ ∃ i bs, vO = .vBigint i ∧ vP = .vBytes bs ∧ decodeMinimalLE bs = i ∧ (i ≠ 0 → bs.size > 0)`
  | bytes0AsInt  -- `vP = vO ∨ (vO = .vBytes ByteArray.empty ∧ vP = .vBigint 0)`
  | bytes1AsInt  -- `vP = vO ∨ ∃ i bs, vO = .vBytes bs ∧ vP = .vBigint i ∧ decodeMinimalLE bs = i ∧ (i ≠ 0 → bs.size > 0) ∧ (i = 0 → bs.size = 0) ∧ bs.toList = (encodeMinimalLE i).toList`
  deriving DecidableEq, Repr, Inhabited

/-- Value-level relation indexed by `CanonTag`. -/
def CanonValRel (t : CanonTag) (vP vO : ANF.Eval.Value) : Prop :=
  match t with
  | .exact => vP = vO
  | .boolAsInt =>
      vP = vO ∨ ∃ b : Bool, vO = .vBool b ∧ vP = .vBigint (if b then 1 else 0)
  | .intAsBytes =>
      vP = vO ∨ ∃ (i : Int) (bs : ByteArray),
        vO = .vBigint i ∧ vP = .vBytes bs ∧
        decodeMinimalLE bs = i ∧ (i ≠ 0 → bs.size > 0) ∧ (i = 0 → bs.size = 0) ∧
        bs.toList = (encodeMinimalLE i).toList
  | .bytes0AsInt =>
      vP = vO ∨ (vO = .vBytes ByteArray.empty ∧ vP = .vBigint 0)
  | .bytes1AsInt =>
      vP = vO ∨ ∃ (i : Int) (bs : ByteArray),
        vO = .vBytes bs ∧ vP = .vBigint i ∧
        decodeMinimalLE bs = i ∧ (i ≠ 0 → bs.size > 0) ∧ (i = 0 → bs.size = 0) ∧
        bs.toList = (encodeMinimalLE i).toList

def CanonTag.join : CanonTag → CanonTag → Option CanonTag
  | .exact, t => some t
  | t, .exact => some t
  | .boolAsInt, .boolAsInt => some .boolAsInt
  | .intAsBytes, .intAsBytes => some .intAsBytes
  | .bytes0AsInt, .bytes0AsInt => some .bytes0AsInt
  | .bytes1AsInt, .bytes1AsInt => some .bytes1AsInt
  | .bytes0AsInt, .bytes1AsInt => some .bytes1AsInt
  | .bytes1AsInt, .bytes0AsInt => some .bytes1AsInt
  | _, _ => none

def joinCanonTags : List CanonTag → List CanonTag → Option (List CanonTag)
  | [], [] => some []
  | t1 :: r1, t2 :: r2 => do
      let t ← t1.join t2
      let r ← joinCanonTags r1 r2
      some (t :: r)
  | _, _ => none

private theorem canonValRel_bytes0_to_bytes1 {vP vO : ANF.Eval.Value}
    (hR : CanonValRel .bytes0AsInt vP vO) : CanonValRel .bytes1AsInt vP vO := by
  rcases hR with hEq | ⟨hO, hP⟩
  · exact Or.inl hEq
  · exact Or.inr ⟨0, ByteArray.empty, hO, hP, decodeMinimalLE_empty, fun h => absurd rfl h, fun _ => rfl,
      by simp [encodeMinimalLE]⟩

private theorem canonValRel_of_join_left {t1 t2 t : CanonTag} {vP vO : ANF.Eval.Value}
    (hJ : t1.join t2 = some t) (hR : CanonValRel t1 vP vO) : CanonValRel t vP vO := by
  cases t1 <;> cases t2 <;> simp only [CanonTag.join, Option.some.injEq, reduceCtorEq] at hJ <;> subst hJ
  all_goals first | exact hR | exact Or.inl hR | exact canonValRel_bytes0_to_bytes1 hR

private theorem canonValRel_of_join_right {t1 t2 t : CanonTag} {vP vO : ANF.Eval.Value}
    (hJ : t1.join t2 = some t) (hR : CanonValRel t2 vP vO) : CanonValRel t vP vO := by
  cases t1 <;> cases t2 <;> simp only [CanonTag.join, Option.some.injEq, reduceCtorEq] at hJ <;> subst hJ
  all_goals first | exact hR | exact Or.inl hR | exact canonValRel_bytes0_to_bytes1 hR

/-- Stack-list relation matching `CanonTag` element-by-element. -/
def CanonListRel : List CanonTag → List ANF.Eval.Value → List ANF.Eval.Value → Prop
  | [], [], [] => True
  | t :: ts, vP :: sP, vO :: sO => CanonValRel t vP vO ∧ CanonListRel ts sP sO
  | _, _, _ => False

/-- Full `StackState` relation: main stack and altstack match `tags` and `altTags`,
all auxiliary fields (`outputs`, `props`, `preimage`) are identical. -/
def CanonStateRel (tags altTags : List CanonTag) (sP sO : StackState) : Prop :=
  CanonListRel tags sP.stack sO.stack ∧
  CanonListRel altTags sP.altstack sO.altstack ∧
  sP.outputs = sO.outputs ∧
  sP.props = sO.props ∧
  sP.preimage = sO.preimage

private theorem canonListRel_of_join_left :
    ∀ {ts1 ts2 ts : List CanonTag} {sP sO : List ANF.Eval.Value},
      joinCanonTags ts1 ts2 = some ts → CanonListRel ts1 sP sO → CanonListRel ts sP sO
  | [], [], _, [], [], hJ, _ => by simp [joinCanonTags] at hJ; subst hJ; trivial
  | t1 :: r1, t2 :: r2, ts, vP :: sP, vO :: sO, hJ, ⟨hH, hT⟩ => by
      simp only [joinCanonTags, Bind.bind, Option.bind] at hJ
      cases hTJ : t1.join t2 with
      | none => simp [hTJ] at hJ
      | some t =>
          simp only [hTJ] at hJ
          cases hRJ : joinCanonTags r1 r2 with
          | none => simp [hRJ] at hJ
          | some r =>
              simp only [hRJ, Option.some.injEq] at hJ
              subst hJ
              exact ⟨canonValRel_of_join_left hTJ hH, canonListRel_of_join_left hRJ hT⟩
  | [], [], _, _ :: _, _, _, hR => False.elim hR
  | [], [], _, [], _ :: _, _, hR => False.elim hR
  | [], _ :: _, _, _, _, hJ, _ => by simp [joinCanonTags] at hJ
  | _ :: _, [], _, _, _, hJ, _ => by simp [joinCanonTags] at hJ
  | _ :: _, _ :: _, _, [], _, _, hR => False.elim hR
  | _ :: _, _ :: _, _, _ :: _, [], _, hR => False.elim hR

private theorem canonListRel_of_join_right :
    ∀ {ts1 ts2 ts : List CanonTag} {sP sO : List ANF.Eval.Value},
      joinCanonTags ts1 ts2 = some ts → CanonListRel ts2 sP sO → CanonListRel ts sP sO
  | [], [], _, [], [], hJ, _ => by simp [joinCanonTags] at hJ; subst hJ; trivial
  | t1 :: r1, t2 :: r2, ts, vP :: sP, vO :: sO, hJ, ⟨hH, hT⟩ => by
      simp only [joinCanonTags, Bind.bind, Option.bind] at hJ
      cases hTJ : t1.join t2 with
      | none => simp [hTJ] at hJ
      | some t =>
          simp only [hTJ] at hJ
          cases hRJ : joinCanonTags r1 r2 with
          | none => simp [hRJ] at hJ
          | some r =>
              simp only [hRJ, Option.some.injEq] at hJ
              subst hJ
              exact ⟨canonValRel_of_join_right hTJ hH, canonListRel_of_join_right hRJ hT⟩
  | [], [], _, _ :: _, _, _, hR => False.elim hR
  | [], [], _, [], _ :: _, _, hR => False.elim hR
  | [], _ :: _, _, _, _, hJ, _ => by simp [joinCanonTags] at hJ
  | _ :: _, [], _, _, _, hJ, _ => by simp [joinCanonTags] at hJ
  | _ :: _, _ :: _, _, [], _, _, hR => False.elim hR
  | _ :: _, _ :: _, _, _ :: _, [], _, hR => False.elim hR

private theorem canonListRel_replicate_exact :
    ∀ (s : List ANF.Eval.Value), CanonListRel (List.replicate s.length .exact) s s
  | [] => trivial
  | _ :: r => ⟨rfl, canonListRel_replicate_exact r⟩

private theorem canonListRel_length :
    ∀ {ts : List CanonTag} {sP sO : List ANF.Eval.Value},
      CanonListRel ts sP sO → sP.length = ts.length ∧ sO.length = ts.length
  | [], [], [], _ => ⟨rfl, rfl⟩
  | _ :: ts, _ :: sP, _ :: sO, ⟨_, hT⟩ => by
      have ⟨h1, h2⟩ := canonListRel_length hT
      exact ⟨by simp [h1], by simp [h2]⟩
  | [], _ :: _, _, hR => False.elim hR
  | [], [], _ :: _, hR => False.elim hR
  | _ :: _, [], _, hR => False.elim hR
  | _ :: _, _ :: _, [], hR => False.elim hR

private theorem canonListRel_getElem! :
    ∀ {ts : List CanonTag} {sP sO : List ANF.Eval.Value} {d : Nat},
      d < ts.length → CanonListRel ts sP sO → CanonValRel ts[d]! sP[d]! sO[d]!
  | _ :: _, _ :: _, _ :: _, 0, _, ⟨hH, _⟩ => hH
  | _ :: ts, _ :: sP, _ :: sO, d + 1, hd, ⟨_, hT⟩ => by
      simp only [List.getElem!_cons_succ]
      exact canonListRel_getElem! (by simp at hd; omega) hT
  | [], _, _, _, hd, _ => by simp at hd
  | _ :: _, [], _, _, _, hR => False.elim hR
  | _ :: _, _ :: _, [], _, _, hR => False.elim hR

private theorem canonListRel_eraseIdx :
    ∀ {ts : List CanonTag} {sP sO : List ANF.Eval.Value} {d : Nat},
      CanonListRel ts sP sO → CanonListRel (ts.eraseIdx d) (sP.eraseIdx d) (sO.eraseIdx d)
  | [], [], [], _, _ => trivial
  | _ :: _, _ :: _, _ :: _, 0, ⟨_, hT⟩ => hT
  | _ :: _, _ :: _, _ :: _, _ + 1, ⟨hH, hT⟩ => ⟨hH, canonListRel_eraseIdx hT⟩
  | [], _ :: _, _, _, hR => False.elim hR
  | [], [], _ :: _, _, hR => False.elim hR
  | _ :: _, [], _, _, hR => False.elim hR
  | _ :: _, _ :: _, [], _, hR => False.elim hR

private theorem canonListRel_cons_elim {t : CanonTag} {ts : List CanonTag}
    {sP sO : List ANF.Eval.Value} (h : CanonListRel (t :: ts) sP sO) :
    ∃ vP rP vO rO, sP = vP :: rP ∧ sO = vO :: rO ∧ CanonValRel t vP vO ∧ CanonListRel ts rP rO := by
  cases sP <;> cases sO <;> simp [CanonListRel] at h
  exact ⟨_, _, _, _, rfl, rfl, h.1, h.2⟩

/-! ## Coercion Agreement Lemmas for `CanonValRel` -/

private theorem uint8_bne_eq_decide_toNat (x y : UInt8) :
    (x != y) = decide (x.toNat ≠ y.toNat) := by
  cases h : (x == y) with
  | true =>
      have hEq : x = y := beq_iff_eq.mp h
      subst hEq
      simp [bne]
  | false =>
      have hNe : x ≠ y := fun hEq => by subst hEq; simp at h
      have hNat : x.toNat ≠ y.toNat := fun hNat => hNe (UInt8.toNat_inj.mp hNat)
      simp [bne, h, hNat]

private theorem castToBoolList_singleton_eq_and7f (last : UInt8) :
    (last != 0 && last != 0x80) = decide ((last &&& 0x7f).toNat ≠ 0) := by
  have hMod : (last &&& 0x7f).toNat = last.toNat % 128 := by
    rw [UInt8.toNat_and]
    change last.toNat &&& (2 ^ 7 - 1) = last.toNat % 2 ^ 7
    exact Nat.and_two_pow_sub_one_eq_mod last.toNat 7
  have hLt : last.toNat < 256 := last.toNat_lt
  rw [hMod, uint8_bne_eq_decide_toNat last 0, uint8_bne_eq_decide_toNat last 0x80]
  change (decide (last.toNat ≠ 0) && decide (last.toNat ≠ 128)) = decide (last.toNat % 128 ≠ 0)
  by_cases h0 : last.toNat = 0
  · simp [h0]
  · by_cases h128 : last.toNat = 128
    · simp [h128]
    · have hRem : last.toNat % 128 ≠ 0 := by omega
      simp [h0, h128, hRem]

private theorem castToBoolList_append_singleton :
    ∀ (body : List UInt8) (last : UInt8),
      castToBoolList (body ++ [last]) = decide (decodeMagnitudeLE (body ++ [last &&& 0x7f]) ≠ 0)
  | [], last => by
      simp only [List.nil_append, castToBoolList, decodeMagnitudeLE, Nat.mul_zero, Nat.add_zero]
      exact castToBoolList_singleton_eq_and7f last
  | b :: rest, last => by
      have hB : (b != 0) = decide (b.toNat ≠ 0) := by
        simpa using uint8_bne_eq_decide_toNat b 0
      cases rest with
      | nil =>
          simp only [List.cons_append, List.nil_append, castToBoolList, decodeMagnitudeLE, Nat.mul_zero, Nat.add_zero]
          rw [castToBoolList_singleton_eq_and7f last, hB]
          by_cases hb : b.toNat = 0 <;> by_cases hl : (last &&& 0x7f).toNat = 0 <;> simp [hb, hl] <;> omega
      | cons r rs =>
          simp only [List.cons_append, castToBoolList]
          have ih := castToBoolList_append_singleton (r :: rs) last
          simp only [List.cons_append] at ih
          rw [ih, hB]
          change ((decide (b.toNat ≠ 0)) || decide (decodeMagnitudeLE (r :: (rs ++ [last &&& 0x7f])) ≠ 0)) =
            decide (b.toNat + 256 * decodeMagnitudeLE (r :: (rs ++ [last &&& 0x7f])) ≠ 0)
          by_cases hb : b.toNat = 0 <;> by_cases hm : decodeMagnitudeLE (r :: (rs ++ [last &&& 0x7f])) = 0 <;>
            simp [hb, hm] <;> omega

private theorem castToBoolBytes_eq_decide_decodeMinimalLE (bs : ByteArray) :
    castToBoolBytes bs = decide (decodeMinimalLE bs ≠ 0) := by
  unfold castToBoolBytes decodeMinimalLE
  cases hRev : bs.toList.reverse with
  | nil =>
      have hNil : bs.toList = [] := List.reverse_eq_nil_iff.mp hRev
      simp [hNil, castToBoolList]
  | cons last rest =>
      have hOrig : bs.toList = rest.reverse ++ [last] := by
        have h := congrArg List.reverse hRev
        simp only [List.reverse_reverse, List.reverse_cons] at h
        exact h
      rw [hOrig, castToBoolList_append_singleton]
      dsimp only
      by_cases hSign : (last &&& 0x80) ≠ 0
      · simp [hSign, Int.neg_eq_zero]
      · simp [hSign]

theorem asBool?_eq_of_canonValRel {t : CanonTag} {vP vO : ANF.Eval.Value}
    (h : CanonValRel t vP vO) : asBool? vP = asBool? vO := by
  cases t with
  | exact => rw [h]
  | boolAsInt =>
      rcases h with rfl | ⟨b, rfl, rfl⟩
      · rfl
      · cases b <;> rfl
  | intAsBytes =>
      rcases h with rfl | ⟨i, bs, rfl, rfl, hDec, _, _, _⟩
      · rfl
      · simp only [asBool?, castToBoolBytes_eq_decide_decodeMinimalLE, hDec]
  | bytes0AsInt =>
      rcases h with rfl | ⟨rfl, rfl⟩
      · rfl
      · simp [asBool?, castToBoolBytes, ByteArray.toList_empty, castToBoolList]
  | bytes1AsInt =>
      rcases h with rfl | ⟨i, bs, rfl, rfl, hDec, _, _, _⟩
      · rfl
      · simp only [asBool?, castToBoolBytes_eq_decide_decodeMinimalLE, hDec]

private theorem asNum?_eq_of_canonValRel {t : CanonTag} {vP vO : ANF.Eval.Value}
    (h : CanonValRel t vP vO) : asNum? vP = asNum? vO := by
  cases t with
  | exact => rw [h]
  | boolAsInt =>
      rcases h with rfl | ⟨b, rfl, rfl⟩
      · rfl
      · cases b <;> rfl
  | intAsBytes =>
      rcases h with rfl | ⟨i, bs, rfl, rfl, hDec, _, _, _⟩
      · rfl
      · simp [asNum?, asInt?, hDec]
  | bytes0AsInt =>
      rcases h with rfl | ⟨rfl, rfl⟩
      · rfl
      · simp [asNum?, asInt?, decodeMinimalLE_empty]
  | bytes1AsInt =>
      rcases h with rfl | ⟨i, bs, rfl, rfl, hDec, _, _, _⟩
      · rfl
      · simp [asNum?, asInt?, hDec]

private theorem asInt?_eq_of_canonValRel_int {t : CanonTag} {vP vO : ANF.Eval.Value}
    (hTag : t = .exact ∨ t = .boolAsInt)
    (h : CanonValRel t vP vO) : asInt? vP = asInt? vO := by
  rcases hTag with rfl | rfl
  · rw [h]
  · rcases h with rfl | ⟨b, rfl, rfl⟩
    · rfl
    · cases b <;> rfl

private theorem asBytes?_eq_of_canonValRel_bytes {t : CanonTag} {vP vO : ANF.Eval.Value}
    (hTag : t = .exact ∨ t = .bytes0AsInt)
    (h : CanonValRel t vP vO) : asBytes? vP = asBytes? vO := by
  rcases hTag with rfl | rfl
  · rw [h]
  · rcases h with rfl | ⟨rfl, rfl⟩
    · rfl
    · rfl

private theorem asBytesNum?_eq_of_canonValRel_bytes {t : CanonTag} {vP vO : ANF.Eval.Value}
    (hTag : t = .exact ∨ t = .bytes0AsInt)
    (h : CanonValRel t vP vO) : asBytesNum? vP = asBytesNum? vO := by
  rcases hTag with rfl | rfl
  · rw [h]
  · rcases h with rfl | ⟨rfl, rfl⟩
    · rfl
    · simp [asBytesNum?, asBytes?]

private theorem asBytesNum?_eq_of_canonValRel_bytesOrInt {t : CanonTag} {vP vO : ANF.Eval.Value}
    (hTag : t = .exact ∨ t = .bytes0AsInt ∨ t = .intAsBytes ∨ t = .bytes1AsInt)
    (h : CanonValRel t vP vO) : asBytesNum? vP = asBytesNum? vO := by
  rcases hTag with rfl | rfl | rfl | rfl
  · rw [h]
  · exact asBytesNum?_eq_of_canonValRel_bytes (Or.inr rfl) h
  · rcases h with rfl | ⟨i, bs, rfl, rfl, _, _, _, hList⟩
    · rfl
    · have hBA : bs = encodeMinimalLE i := by
        cases bs with | mk d1 => cases hEnc : encodeMinimalLE i with | mk d2 =>
        rw [hEnc] at hList
        have hArr : d1 = d2 := Array.ext' (by simpa [ByteArray.toList_eq_data_toList] using hList)
        rw [hArr]
      rw [asBytesNum?_vBigint]
      simp [asBytesNum?, asBytes?, hBA]
  · rcases h with rfl | ⟨i, bs, rfl, rfl, _, _, _, hList⟩
    · rfl
    · have hBA : bs = encodeMinimalLE i := by
        cases bs with | mk d1 => cases hEnc : encodeMinimalLE i with | mk d2 =>
        rw [hEnc] at hList
        have hArr : d1 = d2 := Array.ext' (by simpa [ByteArray.toList_eq_data_toList] using hList)
        rw [hArr]
      rw [asBytesNum?_vBigint]
      simp [asBytesNum?, asBytes?, hBA]

private theorem asNonNegativeNatNum?_eq_of_canonValRel {t : CanonTag} {vP vO : ANF.Eval.Value}
    (h : CanonValRel t vP vO) : asNonNegativeNatNum? vP = asNonNegativeNatNum? vO := by
  unfold asNonNegativeNatNum?
  rw [asNum?_eq_of_canonValRel h]

private theorem absToBytesLE_ne_nil_of_ne_zero (n : Nat) (hn : n ≠ 0) :
    RunarVerification.Stack.absToBytesLE n ≠ [] := by
  unfold RunarVerification.Stack.absToBytesLE
  simp [hn]

private theorem encodeMinimalLE_toList_ne_nil_of_ne_zero (i : Int) (hi : i ≠ 0) :
    (encodeMinimalLE i).toList ≠ [] := by
  unfold encodeMinimalLE
  simp only [hi, ↓reduceIte]
  have hNe : RunarVerification.Stack.absToBytesLE i.natAbs ≠ [] :=
    absToBytesLE_ne_nil_of_ne_zero i.natAbs (Int.natAbs_ne_zero.mpr hi)
  cases hRev : (RunarVerification.Stack.absToBytesLE i.natAbs).reverse with
  | nil =>
      have : RunarVerification.Stack.absToBytesLE i.natAbs = [] := List.reverse_eq_nil_iff.mp hRev
      exact absurd this hNe
  | cons last revBody =>
      dsimp only
      split
      · simp [ByteArray.toList_eq_data_toList]
      · split
        · simp [ByteArray.toList_eq_data_toList]
        · simpa [ByteArray.toList_eq_data_toList] using hNe

private def evalEqualHelper (a b : ANF.Eval.Value) : Bool :=
  match asBytes? a, asBytes? b with
  | some ab, some bb => decide (ab.toList = bb.toList)
  | _, _ =>
      match asInt? a, asInt? b with
      | some ai, some bi => decide (ai = bi)
      | _, _ =>
          match asInt? a, asBytes? b with
          | some ai, some bb => decide ((encodeMinimalLE ai).toList = bb.toList)
          | _, _ =>
              match asBytes? a, asInt? b with
              | some ab, some bi => decide (ab.toList = (encodeMinimalLE bi).toList)
              | _, _ => false

private theorem decodeMagnitudeLE_append_ext (xs ys : List UInt8) :
    decodeMagnitudeLE (xs ++ ys) = decodeMagnitudeLE xs + 256 ^ xs.length * decodeMagnitudeLE ys := by
  induction xs with
  | nil => simp [decodeMagnitudeLE]
  | cons x xs ih =>
      simp only [List.cons_append, decodeMagnitudeLE, List.length_cons, ih]
      rw [Nat.mul_add, ← Nat.mul_assoc, Nat.pow_succ, Nat.mul_comm (256 ^ xs.length) 256]
      omega

private theorem decodeMagnitudeLE_absToBytesLE_ext (n : Nat) :
    decodeMagnitudeLE (RunarVerification.Stack.absToBytesLE n) = n := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
      by_cases h0 : n = 0
      · subst h0; unfold RunarVerification.Stack.absToBytesLE; simp [decodeMagnitudeLE]
      · unfold RunarVerification.Stack.absToBytesLE
        simp only [h0, ↓reduceDIte, decodeMagnitudeLE]
        have hlt : n >>> 8 < n := by
          rw [Nat.shiftRight_eq_div_pow]; exact Nat.div_lt_self (Nat.pos_of_ne_zero h0) (by decide)
        rw [ih (n >>> 8) hlt]
        have hlow : (UInt8.ofNat (n &&& 0xff)).toNat = n % 256 := by
          have h1 : n &&& 0xff = n % 256 := by
            have : (0xff : Nat) = 2 ^ 8 - 1 := rfl
            rw [this, Nat.and_two_pow_sub_one_eq_mod]
          rw [h1]
          exact uint8_ofNat_toNat_le255_ext (n % 256) (by omega)
        have hhi : n >>> 8 = n / 256 := by rw [Nat.shiftRight_eq_div_pow]
        rw [hlow, hhi]; omega

private theorem uint8_and7f_of_and80_zero_ext (b : UInt8) (h : b &&& 0x80 = 0) : b &&& 0x7f = b := by
  apply UInt8.eq_of_toBitVec_eq
  have hbv : b.toBitVec &&& (0x80 : UInt8).toBitVec = (0 : UInt8).toBitVec := by
    rw [← UInt8.toBitVec_and]; exact congrArg UInt8.toBitVec h
  have h7 : b.toBitVec.getLsbD 7 = false := by
    have h7' := congrArg (fun v : BitVec 8 => v.getLsbD 7) hbv
    simpa using h7'
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [UInt8.toBitVec_and, BitVec.getLsbD_and]
  by_cases hhi : i = 7
  · subst hhi; rw [h7]; rfl
  · have hmask : ((0x7f : UInt8).toBitVec).getLsbD i = true := by
      have : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 := by omega
      rcases this with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide
    rw [hmask, Bool.and_true]

private theorem uint8_or80_and80_ne_zero_ext (b : UInt8) : (b ||| 0x80) &&& 0x80 ≠ 0 := by
  intro hEq
  have h7 := congrArg (fun x : UInt8 => x.toBitVec.getLsbD 7) hEq
  simp only [UInt8.toBitVec_and, UInt8.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or] at h7
  have h80 : ((0x80 : UInt8).toBitVec).getLsbD 7 = true := by decide
  have h0 : ((0 : UInt8).toBitVec).getLsbD 7 = false := by decide
  rw [h80, h0] at h7; simp at h7

private theorem uint8_or80_and7f_of_and80_zero_ext (b : UInt8) (h : b &&& 0x80 = 0) :
    (b ||| 0x80) &&& 0x7f = b := by
  apply UInt8.eq_of_toBitVec_eq
  have hbv : b.toBitVec &&& (0x80 : UInt8).toBitVec = (0 : UInt8).toBitVec := by
    rw [← UInt8.toBitVec_and]; exact congrArg UInt8.toBitVec h
  have h7 : b.toBitVec.getLsbD 7 = false := by
    have h7' := congrArg (fun v : BitVec 8 => v.getLsbD 7) hbv
    simpa using h7'
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [UInt8.toBitVec_and, UInt8.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
  by_cases hhi : i = 7
  · subst hhi; rw [h7]; decide
  · have h80 : ((0x80 : UInt8).toBitVec).getLsbD i = false := by
      have : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 := by omega
      rcases this with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide
    have h7f : ((0x7f : UInt8).toBitVec).getLsbD i = true := by
      have : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 := by omega
      rcases this with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide
    rw [h80, h7f, Bool.or_false, Bool.and_true]

private theorem decodeMinimalLE_encodeMinimalLE_ext (n : Int) :
    decodeMinimalLE (encodeMinimalLE n) = n := by
  by_cases h0 : n = 0
  · subst h0; rw [encodeMinimalLE_zero, decodeMinimalLE_empty]
  · unfold encodeMinimalLE
    simp only [h0, ↓reduceIte]
    have hNe : RunarVerification.Stack.absToBytesLE n.natAbs ≠ [] :=
      absToBytesLE_ne_nil_of_ne_zero n.natAbs (Int.natAbs_ne_zero.mpr h0)
    have hRevNe : (RunarVerification.Stack.absToBytesLE n.natAbs).reverse ≠ [] := by simp [hNe]
    cases hrev : (RunarVerification.Stack.absToBytesLE n.natAbs).reverse with
    | nil => exact absurd hrev hRevNe
    | cons last revBody =>
        have hbytes : RunarVerification.Stack.absToBytesLE n.natAbs = revBody.reverse ++ [last] := by
          have := congrArg List.reverse hrev; simpa using this
        dsimp only
        split
        · rename_i hhi
          by_cases hneg : n < 0
          · simp only [hneg, ↓reduceIte]
            unfold decodeMinimalLE
            rw [ByteArray.toList_eq_data_toList]
            change (match (revBody.reverse ++ [last, (0x80 : UInt8)]).reverse with
              | [] => 0
              | last' :: rest' =>
                let body := rest'.reverse
                let sign := decide ((last' &&& 0x80) ≠ 0)
                let topMag := last' &&& 0x7f
                let mag := decodeMagnitudeLE (body ++ [topMag])
                if sign then -(Int.ofNat mag) else Int.ofNat mag) = n
            simp only [List.reverse_append, List.reverse_cons, List.reverse_nil,
              List.nil_append, List.cons_append, List.reverse_reverse]
            have hsign : ((0x80 : UInt8) &&& 0x80 ≠ 0) := by decide
            have htop : (0x80 : UInt8) &&& 0x7f = 0 := by decide
            simp only [decide_eq_true hsign, htop, ↓reduceIte]
            have hmag : decodeMagnitudeLE ((revBody.reverse ++ [last]) ++ [0]) = n.natAbs := by
              rw [decodeMagnitudeLE_append_ext, ← hbytes, decodeMagnitudeLE_absToBytesLE_ext]
              simp [decodeMagnitudeLE]
            rw [hmag, Int.ofNat_eq_natCast]; omega
          · simp only [hneg, ↓reduceIte]
            unfold decodeMinimalLE
            rw [ByteArray.toList_eq_data_toList]
            change (match (revBody.reverse ++ [last, (0x00 : UInt8)]).reverse with
              | [] => 0
              | last' :: rest' =>
                let body := rest'.reverse
                let sign := decide ((last' &&& 0x80) ≠ 0)
                let topMag := last' &&& 0x7f
                let mag := decodeMagnitudeLE (body ++ [topMag])
                if sign then -(Int.ofNat mag) else Int.ofNat mag) = n
            simp only [List.reverse_append, List.reverse_cons, List.reverse_nil,
              List.nil_append, List.cons_append, List.reverse_reverse]
            have hsign : ¬((0x00 : UInt8) &&& 0x80 ≠ 0) := by decide
            have htop : (0x00 : UInt8) &&& 0x7f = 0 := by decide
            simp only [decide_eq_false hsign, htop, Bool.false_eq_true, ↓reduceIte]
            have hmag : decodeMagnitudeLE ((revBody.reverse ++ [last]) ++ [0]) = n.natAbs := by
              rw [decodeMagnitudeLE_append_ext, ← hbytes, decodeMagnitudeLE_absToBytesLE_ext]
              simp [decodeMagnitudeLE]
            rw [hmag, Int.ofNat_eq_natCast]; omega
        · rename_i hhi
          have hlo : last &&& 0x80 = 0 := by simpa using hhi
          by_cases hneg : n < 0
          · simp only [hneg, ↓reduceIte]
            unfold decodeMinimalLE
            rw [ByteArray.toList_eq_data_toList]
            change (match (revBody.reverse ++ [last ||| 0x80]).reverse with
              | [] => 0
              | last' :: rest' =>
                let body := rest'.reverse
                let sign := decide ((last' &&& 0x80) ≠ 0)
                let topMag := last' &&& 0x7f
                let mag := decodeMagnitudeLE (body ++ [topMag])
                if sign then -(Int.ofNat mag) else Int.ofNat mag) = n
            simp only [List.reverse_append, List.reverse_cons, List.reverse_nil,
              List.nil_append, List.cons_append, List.reverse_reverse]
            have hsign := uint8_or80_and80_ne_zero_ext last
            have htop := uint8_or80_and7f_of_and80_zero_ext last hlo
            simp only [decide_eq_true hsign, htop, ↓reduceIte]
            rw [← hbytes, decodeMagnitudeLE_absToBytesLE_ext, Int.ofNat_eq_natCast]; omega
          · simp only [hneg, ↓reduceIte]
            unfold decodeMinimalLE
            rw [ByteArray.toList_eq_data_toList]
            change (match (RunarVerification.Stack.absToBytesLE n.natAbs).reverse with
              | [] => 0
              | last' :: rest' =>
                let body := rest'.reverse
                let sign := decide ((last' &&& 0x80) ≠ 0)
                let topMag := last' &&& 0x7f
                let mag := decodeMagnitudeLE (body ++ [topMag])
                if sign then -(Int.ofNat mag) else Int.ofNat mag) = n
            rw [hrev]
            have htop := uint8_and7f_of_and80_zero_ext last hlo
            simp only [hlo, ne_eq, not_true_eq_false, htop, decide_false, Bool.false_eq_true, ↓reduceIte]
            rw [← hbytes, decodeMagnitudeLE_absToBytesLE_ext, Int.ofNat_eq_natCast]; omega

private theorem encodeMinimalLE_toList_inj (a b : Int)
    (h : (encodeMinimalLE a).toList = (encodeMinimalLE b).toList) : a = b := by
  have hBA : encodeMinimalLE a = encodeMinimalLE b := by
    apply ByteArray.ext
    rw [ByteArray.toList_eq_data_toList, ByteArray.toList_eq_data_toList] at h
    exact Array.ext' h
  have hDec := congrArg decodeMinimalLE hBA
  rw [decodeMinimalLE_encodeMinimalLE_ext, decodeMinimalLE_encodeMinimalLE_ext] at hDec
  exact hDec

private theorem evalEqualHelper_bytes_eq_bigint (i : Int) (bs : ByteArray) (b : ANF.Eval.Value)
    (hEnc : bs.toList = (encodeMinimalLE i).toList) :
    evalEqualHelper (.vBytes bs) b = evalEqualHelper (.vBigint i) b := by
  unfold evalEqualHelper
  cases b with
  | vBytes bb =>
      by_cases hi : i = 0
      · subst hi; simp [asBytes?, hEnc, encodeMinimalLE_zero, ByteArray.toList_empty]
      · rw [asBytes?_vBigint_ne_zero hi]; simp [asBytes?, asInt?, hEnc]
  | vOpaque bb =>
      by_cases hi : i = 0
      · subst hi; simp [asBytes?, hEnc, encodeMinimalLE_zero, ByteArray.toList_empty]
      · rw [asBytes?_vBigint_ne_zero hi]; simp [asBytes?, asInt?, hEnc]
  | vThis =>
      by_cases hi : i = 0
      · subst hi; simp [asBytes?, asInt?]
      · rw [asBytes?_vBigint_ne_zero hi]; simp [asBytes?, asInt?]
  | vBool b2 =>
      cases b2 with
      | false =>
          by_cases hi : i = 0
          · subst hi; simp [asBytes?, asInt?, hEnc, encodeMinimalLE_zero, ByteArray.toList_empty]
          · rw [asBytes?_vBigint_ne_zero hi]
            have hNe := encodeMinimalLE_toList_ne_nil_of_ne_zero i hi
            simp [asBytes?, asInt?, hEnc, encodeMinimalLE_zero, ByteArray.toList_empty, hNe, hi]
      | true =>
          by_cases hi : i = 0
          · subst hi
            have hNe := encodeMinimalLE_toList_ne_nil_of_ne_zero 1 (by decide)
            simp [asBytes?, asInt?, hEnc, encodeMinimalLE_zero, ByteArray.toList_empty, Ne.symm hNe]
          · rw [asBytes?_vBigint_ne_zero hi]
            simp only [asBytes?, asInt?, hEnc]
            by_cases h1 : i = 1
            · subst h1; simp
            · have hNe : (encodeMinimalLE i).toList ≠ (encodeMinimalLE 1).toList :=
                fun heq => h1 (encodeMinimalLE_toList_inj i 1 heq)
              simp [h1, hNe]
  | vBigint j =>
      by_cases hj : j = 0
      · subst hj
        by_cases hi : i = 0
        · subst hi; simp [asBytes?, hEnc, encodeMinimalLE_zero, ByteArray.toList_empty]
        · rw [asBytes?_vBigint_ne_zero hi]
          have hNe := encodeMinimalLE_toList_ne_nil_of_ne_zero i hi
          simp [asBytes?, asInt?, hEnc, ByteArray.toList_empty, hNe, hi]
      · rw [asBytes?_vBigint_ne_zero hj]
        by_cases hi : i = 0
        · subst hi
          have hNe := encodeMinimalLE_toList_ne_nil_of_ne_zero j hj
          simp [asBytes?, asInt?, hEnc, encodeMinimalLE_zero, ByteArray.toList_empty, Ne.symm hNe, Ne.symm hj]
        · rw [asBytes?_vBigint_ne_zero hi]
          simp only [asBytes?, asInt?, hEnc]
          by_cases hij : i = j
          · subst hij; simp
          · have hNe : (encodeMinimalLE i).toList ≠ (encodeMinimalLE j).toList :=
              fun heq => hij (encodeMinimalLE_toList_inj i j heq)
            simp [hij, hNe]

private theorem evalEqualHelper_left_eq {t : CanonTag} {aP aO b : ANF.Eval.Value}
    (h : CanonValRel t aP aO) :
    evalEqualHelper aP b = evalEqualHelper aO b := by
  cases t with
  | exact => rw [h]
  | boolAsInt =>
      rcases h with rfl | ⟨bv, rfl, rfl⟩
      · rfl
      · cases bv with
        | true =>
            unfold evalEqualHelper
            simp [asBytes?, asInt?]
        | false =>
            unfold evalEqualHelper
            cases b with
            | vBytes bs => simp [asBytes?, asInt?, encodeMinimalLE_zero, ByteArray.toList_empty]
            | vOpaque bs => simp [asBytes?, asInt?, encodeMinimalLE_zero, ByteArray.toList_empty]
            | vBool b2 => cases b2 <;> simp [asBytes?, asInt?]
            | vThis => simp [asBytes?, asInt?]
            | vBigint j =>
                by_cases hj : j = 0
                · subst hj; simp [asBytes?, asInt?, ByteArray.toList_empty]
                · rw [asBytes?_vBigint_ne_zero hj]; simp [asBytes?, asInt?]
  | bytes0AsInt =>
      rcases h with rfl | ⟨rfl, rfl⟩
      · rfl
      · unfold evalEqualHelper
        cases b with
        | vBytes bs => simp [asBytes?, ByteArray.toList_empty]
        | vOpaque bs => simp [asBytes?, ByteArray.toList_empty]
        | vThis => simp [asBytes?, asInt?]
        | vBool b2 =>
            cases b2 with
            | false => simp [asBytes?, asInt?, encodeMinimalLE_zero, ByteArray.toList_empty]
            | true =>
                have hNe := encodeMinimalLE_toList_ne_nil_of_ne_zero 1 (by decide)
                simp [asBytes?, asInt?, ByteArray.toList_empty, Ne.symm hNe]
        | vBigint j =>
            by_cases hj : j = 0
            · subst hj; simp [asBytes?, ByteArray.toList_empty]
            · have hNe := encodeMinimalLE_toList_ne_nil_of_ne_zero j hj
              rw [asBytes?_vBigint_ne_zero hj]
              simp [asBytes?, asInt?, ByteArray.toList_empty, Ne.symm hNe, Ne.symm hj]
  | intAsBytes =>
      rcases h with rfl | ⟨i, bs, rfl, rfl, _, _, _, hEnc⟩
      · rfl
      · exact evalEqualHelper_bytes_eq_bigint i bs b hEnc
  | bytes1AsInt =>
      rcases h with rfl | ⟨i, bs, rfl, rfl, _, _, _, hEnc⟩
      · rfl
      · exact (evalEqualHelper_bytes_eq_bigint i bs b hEnc).symm

private theorem evalEqualHelper_comm (a b : ANF.Eval.Value) :
    evalEqualHelper a b = evalEqualHelper b a := by
  unfold evalEqualHelper
  cases haB : asBytes? a <;> cases hbB : asBytes? b <;>
    cases haI : asInt? a <;> cases hbI : asInt? b <;>
    simp [eq_comm]

private theorem evalEqualHelper_eq {ta tb : CanonTag} {aP aO bP bO : ANF.Eval.Value}
    (ha : CanonValRel ta aP aO) (hb : CanonValRel tb bP bO) :
    evalEqualHelper aP bP = evalEqualHelper aO bO := by
  rw [evalEqualHelper_left_eq ha, evalEqualHelper_comm, evalEqualHelper_left_eq hb, evalEqualHelper_comm]

/-! ## Decidable Canonicalization Compatibility Checker (`checkCanonOps`) -/

private def isIntTag (t : CanonTag) : Bool :=
  t == .exact || t == .boolAsInt

private def isBytesTag (t : CanonTag) : Bool :=
  t == .exact || t == .bytes0AsInt

private def isBytesOrIntTag (t : CanonTag) : Bool :=
  t == .exact || t == .bytes0AsInt || t == .intAsBytes || t == .bytes1AsInt

private theorem isBytesOrIntTag_iff {t : CanonTag} :
    isBytesOrIntTag t = true ↔
      t = .exact ∨ t = .bytes0AsInt ∨ t = .intAsBytes ∨ t = .bytes1AsInt := by
  cases t <;> decide

private def isEqTag (_ : CanonTag) : Bool := true

private def isSafeLargeInt (i : Int) : Bool :=
  let bs := Emit.encodeScriptNumber i
  (decodeMinimalLE bs == i) && ((i == 0) || (bs.size > 0)) && ((i != 0) || (bs.size == 0)) &&
  (bs.toList == (encodeMinimalLE i).toList)

private def isPushExactCode (code : String) : Bool :=
  code == "OP_DEPTH" || code == "OP_0" || code == "OP_1NEGATE" ||
  code == "OP_1" || code == "OP_2" || code == "OP_3" || code == "OP_4" ||
  code == "OP_5" || code == "OP_6" || code == "OP_7" || code == "OP_8" ||
  code == "OP_9" || code == "OP_10" || code == "OP_11" || code == "OP_12" ||
  code == "OP_13" || code == "OP_14" || code == "OP_15" || code == "OP_16"

private def isNumBinCode (code : String) : Bool :=
  code == "OP_LESSTHAN" || code == "OP_GREATERTHAN" || code == "OP_LESSTHANOREQUAL" ||
  code == "OP_GREATERTHANOREQUAL" || code == "OP_NUMEQUAL" || code == "OP_NUMNOTEQUAL" ||
  code == "OP_MIN" || code == "OP_MAX" || code == "OP_ADD" || code == "OP_SUB" ||
  code == "OP_MUL" ||
  code == "OP_LSHIFTNUM" || code == "OP_RSHIFTNUM" ||
  code == "OP_DIV" || code == "OP_MOD" || code == "OP_NUM2BIN"

private def isIntBinCode (code : String) : Bool :=
  code == "OP_BOOLAND" || code == "OP_BOOLOR"

private def isIntUnaryCode (code : String) : Bool :=
  code == "OP_NEGATE" || code == "OP_ABS" || code == "OP_1ADD" ||
  code == "OP_1SUB" || code == "OP_2MUL" || code == "OP_2DIV" || code == "OP_0NOTEQUAL"

private def isBytesNumBinCode (code : String) : Bool :=
  code == "OP_CAT" || code == "OP_AND" || code == "OP_OR" || code == "OP_XOR"

private def isBytesUnaryCode (code : String) : Bool :=
  code == "OP_SHA256" || code == "OP_HASH160" ||
  code == "OP_HASH256" || code == "OP_RIPEMD160"

/-- Abstract step for a named opcode under `CanonTag` tracking. -/
def stepCanonOpcode (code : String) (tags altTags : List CanonTag) :
    Option (List CanonTag × List CanonTag) :=
  if isPushExactCode code then some (.exact :: tags, altTags)
  else if code == "OP_NOP" || code == "OP_CODESEPARATOR" then some (tags, altTags)
  else if isNumBinCode code then
    match tags with | _ :: _ :: rest => some (.exact :: rest, altTags) | _ => none
  else if isIntBinCode code then
    match tags with
    | tb :: ta :: rest => if isIntTag ta && isIntTag tb then some (.exact :: rest, altTags) else none
    | _ => none
  else if isIntUnaryCode code then
    match tags with
    | t :: rest => if isIntTag t then some (.exact :: rest, altTags) else none
    | _ => none
  else if isBytesNumBinCode code then
    match tags with
    | tb :: ta :: rest => if isBytesOrIntTag ta && isBytesOrIntTag tb then some (.exact :: rest, altTags) else none
    | _ => none
  else if isBytesUnaryCode code then
    match tags with
    | t :: rest => if isBytesTag t then some (.exact :: rest, altTags) else none
    | _ => none
  else match code with
  | "OP_DUP" => match tags with | t :: rest => some (t :: t :: rest, altTags) | _ => none
  | "OP_SWAP" => match tags with | a :: b :: rest => some (b :: a :: rest, altTags) | _ => none
  | "OP_DROP" => match tags with | _ :: rest => some (rest, altTags) | _ => none
  | "OP_NIP" => match tags with | a :: _ :: rest => some (a :: rest, altTags) | _ => none
  | "OP_OVER" => match tags with | a :: b :: rest => some (b :: a :: b :: rest, altTags) | _ => none
  | "OP_ROT" => match tags with | a :: b :: c :: rest => some (c :: a :: b :: rest, altTags) | _ => none
  | "OP_TUCK" => match tags with | a :: b :: rest => some (a :: b :: a :: rest, altTags) | _ => none
  | "OP_2DUP" => match tags with | a :: b :: rest => some (a :: b :: a :: b :: rest, altTags) | _ => none
  | "OP_2DROP" => match tags with | _ :: _ :: rest => some (rest, altTags) | _ => none
  | "OP_2SWAP" => match tags with | a :: b :: c :: d :: rest => some (c :: d :: a :: b :: rest, altTags) | _ => none
  | "OP_TOALTSTACK" => match tags with | t :: rest => some (rest, t :: altTags) | _ => none
  | "OP_FROMALTSTACK" => match altTags with | t :: rest => some (t :: tags, rest) | _ => none
  | "OP_VERIFY" => match tags with | _ :: rest => some (rest, altTags) | _ => none
  | "OP_NOT" => match tags with | _ :: rest => some (.exact :: rest, altTags) | _ => none
  | "OP_NUMEQUALVERIFY" =>
      match tags with
      | _ :: _ :: rest => some (rest, altTags)
      | _ => none
  | "OP_WITHIN" =>
      match tags with
      | _ :: _ :: _ :: rest => some (.exact :: rest, altTags)
      | _ => none
  | "OP_EQUAL" =>
      match tags with
      | tb :: ta :: rest => if isEqTag ta && isEqTag tb then some (.exact :: rest, altTags) else none
      | _ => none
  | "OP_EQUALVERIFY" =>
      match tags with
      | tb :: ta :: rest => if isEqTag ta && isEqTag tb then some (rest, altTags) else none
      | _ => none
  | "OP_CHECKSIG" =>
      match tags with
      | tb :: ta :: rest => if isBytesTag ta && isBytesTag tb then some (.exact :: rest, altTags) else none
      | _ => none
  | "OP_CHECKSIGVERIFY" =>
      match tags with
      | tb :: ta :: rest => if isBytesTag ta && isBytesTag tb then some (rest, altTags) else none
      | _ => none
  | "OP_INVERT" =>
      match tags with
      | t :: rest => if isBytesOrIntTag t then some (.exact :: rest, altTags) else none
      | _ => none
  | "OP_SIZE" =>
      match tags with
      | t :: rest => if isBytesOrIntTag t then some (.exact :: t :: rest, altTags) else none
      | _ => none
  | "OP_BIN2NUM" =>
      match tags with
      | t :: rest => if isBytesOrIntTag t then some (.exact :: rest, altTags) else none
      | _ => none
  | "OP_SPLIT" =>
      match tags with
      | _ :: tv :: rest => if isBytesOrIntTag tv then some (.exact :: .exact :: rest, altTags) else none
      | _ => none
  | "OP_LSHIFT" =>
      match tags with
      | _ :: ta :: rest => if isBytesOrIntTag ta then some (.exact :: rest, altTags) else none
      | _ => none
  | "OP_RSHIFT" =>
      match tags with
      | _ :: ta :: rest => if isBytesOrIntTag ta then some (.exact :: rest, altTags) else none
      | _ => none
  | _ => none

mutual

def checkCanonOp (op : StackOp) (tags altTags : List CanonTag) :
    Option (List CanonTag × List CanonTag) :=
  match op with
  | .push (.bool _) => some (.boolAsInt :: tags, altTags)
  | .push (.bigint i) =>
      if i = -1 ∨ (0 ≤ i ∧ i ≤ 16) then some (.exact :: tags, altTags)
      else if isSafeLargeInt i then some (.intAsBytes :: tags, altTags)
      else none
  | .push (.bytes bs) =>
      if bs.size = 0 then some (.bytes0AsInt :: tags, altTags)
      else if bs.size = 1 then
        let b := bs.get! 0
        if (1 ≤ b.toNat ∧ b.toNat ≤ 16) ∨ b = 0x81 then some (.bytes1AsInt :: tags, altTags)
        else some (.exact :: tags, altTags)
      else some (.exact :: tags, altTags)
  | .placeholder _ _ | .pushCodesepIndex => some (.exact :: tags, altTags)
  | .dup => match tags with | t :: rest => some (t :: t :: rest, altTags) | _ => none
  | .swap => match tags with | a :: b :: rest => some (b :: a :: rest, altTags) | _ => none
  | .drop => match tags with | _ :: rest => some (rest, altTags) | _ => none
  | .nip => match tags with | a :: _ :: rest => some (a :: rest, altTags) | _ => none
  | .over => match tags with | a :: b :: rest => some (b :: a :: b :: rest, altTags) | _ => none
  | .rot => match tags with | a :: b :: c :: rest => some (c :: a :: b :: rest, altTags) | _ => none
  | .tuck => match tags with | a :: b :: rest => some (a :: b :: a :: rest, altTags) | _ => none
  | .pick d | .pickStruct d =>
      if d < tags.length then some (tags[d]! :: tags, altTags) else none
  | .roll d =>
      if d < tags.length then some (tags[d]! :: tags.eraseIdx d, altTags) else none
  | .opcode code => stepCanonOpcode code tags altTags
  | .ifOp thn els =>
      match tags with
      | [] => none
      | _ :: rest =>
          match checkCanonOps thn rest altTags with
          | none => none
          | some (tThn, aThn) =>
              match els with
              | none =>
                  match joinCanonTags tThn rest, joinCanonTags aThn altTags with
                  | some tOut, some aOut => some (tOut, aOut)
                  | _, _ => none
              | some [] =>
                  match joinCanonTags tThn rest, joinCanonTags aThn altTags with
                  | some tOut, some aOut => some (tOut, aOut)
                  | _, _ => none
              | some (e0 :: es) =>
                  match checkCanonOps (e0 :: es) rest altTags with
                  | none => none
                  | some (tEls, aEls) =>
                      match joinCanonTags tThn tEls, joinCanonTags aThn aEls with
                      | some tOut, some aOut => some (tOut, aOut)
                      | _, _ => none
  | .rawBytes _ => none
termination_by sizeOf op

def checkCanonOps : List StackOp → List CanonTag → List CanonTag → Option (List CanonTag × List CanonTag)
  | [], tags, altTags => some (tags, altTags)
  | op :: rest, tags, altTags =>
      match checkCanonOp op tags altTags with
      | none => none
      | some (tags', altTags') => checkCanonOps rest tags' altTags'
termination_by ops _ _ => sizeOf ops

end

/-- Result equivalence indexed by output tags: both fail, or both succeed with
`CanonStateRel tags' altTags' sP' sO'`. -/
def CanonResultRel (tags altTags : List CanonTag)
    (rP rO : Except ANF.Eval.EvalError StackState) : Prop :=
  match rP, rO with
  | .ok sP, .ok sO => CanonStateRel tags altTags sP sO
  | .error _, .error _ => True
  | _, _ => False

private def stackTopTruthy (s : StackState) : Bool :=
  match s.stack with
  | [] => false
  | v :: _ => asBool? v == some true

theorem stackTopTruthy_eq_of_canonStateRel {tags altTags : List CanonTag} {sP sO : StackState}
    (h : CanonStateRel tags altTags sP sO) :
    stackTopTruthy sP = stackTopTruthy sO := by
  obtain ⟨hStk, _⟩ := h
  cases tags with
  | nil =>
      cases hP : sP.stack <;> cases hO : sO.stack <;> simp [CanonListRel, hP, hO] at hStk
      simp [stackTopTruthy, hP, hO]
  | cons t rest =>
      cases hP : sP.stack <;> cases hO : sO.stack <;> simp [CanonListRel, hP, hO] at hStk
      simp [stackTopTruthy, hP, hO, asBool?_eq_of_canonValRel hStk.1]

private theorem liftIntBinNum_sound {ta tb : CanonTag} {rest altTags : List CanonTag}
    {sP sO : StackState} (f : Int → Int → ANF.Eval.Value)
    (hRel : CanonStateRel (tb :: ta :: rest) altTags sP sO) :
    CanonResultRel (.exact :: rest) altTags (liftIntBinNum sP f) (liftIntBinNum sO f) := by
  obtain ⟨hStk, hAlt, hOut, hProps, hPre⟩ := hRel
  obtain ⟨vpB, rP1, voB, rO1, hP, hO, hVB, hR1⟩ := canonListRel_cons_elim hStk
  obtain ⟨vpA, rP2, voA, rO2, rfl, rfl, hVA, hR2⟩ := canonListRel_cons_elim hR1
  have hNumA := asNum?_eq_of_canonValRel hVA
  have hNumB := asNum?_eq_of_canonValRel hVB
  simp only [liftIntBinNum, popN, StackState.pop?, hP, hO, hNumA, hNumB]
  cases asNum? voA with
  | none => trivial
  | some ai =>
      cases asNum? voB with
      | none => trivial
      | some bi => exact ⟨⟨rfl, hR2⟩, hAlt, hOut, hProps, hPre⟩

private theorem liftIntBin_sound {ta tb : CanonTag} {rest altTags : List CanonTag}
    {sP sO : StackState} (f : Int → Int → ANF.Eval.Value)
    (hTa : ta = .exact ∨ ta = .boolAsInt) (hTb : tb = .exact ∨ tb = .boolAsInt)
    (hRel : CanonStateRel (tb :: ta :: rest) altTags sP sO) :
    CanonResultRel (.exact :: rest) altTags (liftIntBin sP f) (liftIntBin sO f) := by
  obtain ⟨hStk, hAlt, hOut, hProps, hPre⟩ := hRel
  obtain ⟨vpB, rP1, voB, rO1, hP, hO, hVB, hR1⟩ := canonListRel_cons_elim hStk
  obtain ⟨vpA, rP2, voA, rO2, rfl, rfl, hVA, hR2⟩ := canonListRel_cons_elim hR1
  have hIntA := asInt?_eq_of_canonValRel_int hTa hVA
  have hIntB := asInt?_eq_of_canonValRel_int hTb hVB
  simp only [liftIntBin, popN, StackState.pop?, hP, hO, hIntA, hIntB]
  cases asInt? voA with
  | none => trivial
  | some ai =>
      cases asInt? voB with
      | none => trivial
      | some bi => exact ⟨⟨rfl, hR2⟩, hAlt, hOut, hProps, hPre⟩

private theorem liftIntUnary_sound {t : CanonTag} {rest altTags : List CanonTag}
    {sP sO : StackState} (f : Int → ANF.Eval.Value)
    (_hT : t = .exact ∨ t = .boolAsInt)
    (hRel : CanonStateRel (t :: rest) altTags sP sO) :
    CanonResultRel (.exact :: rest) altTags (liftIntUnary sP f) (liftIntUnary sO f) := by
  obtain ⟨hStk, hAlt, hOut, hProps, hPre⟩ := hRel
  obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hStk
  have hNum := asNum?_eq_of_canonValRel hV1
  simp only [liftIntUnary, StackState.pop?, hP, hO, hNum]
  cases asNum? vo1 with
  | none => trivial
  | some _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩

private theorem liftBytesUnary_sound {t : CanonTag} {rest altTags : List CanonTag}
    {sP sO : StackState} (f : ByteArray → ANF.Eval.Value)
    (hT : t = .exact ∨ t = .bytes0AsInt)
    (hRel : CanonStateRel (t :: rest) altTags sP sO) :
    CanonResultRel (.exact :: rest) altTags (liftBytesUnary sP f) (liftBytesUnary sO f) := by
  obtain ⟨hStk, hAlt, hOut, hProps, hPre⟩ := hRel
  obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hStk
  have hB := asBytes?_eq_of_canonValRel_bytes hT hV1
  simp only [liftBytesUnary, StackState.pop?, hP, hO, hB]
  cases asBytes? vo1 with
  | none => trivial
  | some _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩

private theorem liftBytesBinChecked_sound {ta tb : CanonTag} {rest altTags : List CanonTag}
    {sP sO : StackState} (f : ByteArray → ByteArray → ANF.Eval.EvalResult ANF.Eval.Value)
    (hTa : ta = .exact ∨ ta = .bytes0AsInt) (hTb : tb = .exact ∨ tb = .bytes0AsInt)
    (hRel : CanonStateRel (tb :: ta :: rest) altTags sP sO) :
    CanonResultRel (.exact :: rest) altTags (liftBytesBinChecked sP f) (liftBytesBinChecked sO f) := by
  obtain ⟨hStk, hAlt, hOut, hProps, hPre⟩ := hRel
  obtain ⟨vpB, rP1, voB, rO1, hP, hO, hVB, hR1⟩ := canonListRel_cons_elim hStk
  obtain ⟨vpA, rP2, voA, rO2, rfl, rfl, hVA, hR2⟩ := canonListRel_cons_elim hR1
  have hBA := asBytes?_eq_of_canonValRel_bytes hTa hVA
  have hBB := asBytes?_eq_of_canonValRel_bytes hTb hVB
  simp only [liftBytesBinChecked, popN, StackState.pop?, hP, hO, hBA, hBB]
  cases asBytes? voA with
  | none => trivial
  | some ab => cases asBytes? voB with
    | none => trivial
    | some bb =>
        dsimp only
        cases f ab bb with
        | error _ => trivial
        | ok _ => exact ⟨⟨rfl, hR2⟩, hAlt, hOut, hProps, hPre⟩

private theorem liftBytesNumUnary_sound {t : CanonTag} {rest altTags : List CanonTag}
    {sP sO : StackState} (f : ByteArray → ANF.Eval.Value)
    (hT : t = .exact ∨ t = .bytes0AsInt ∨ t = .intAsBytes ∨ t = .bytes1AsInt)
    (hRel : CanonStateRel (t :: rest) altTags sP sO) :
    CanonResultRel (.exact :: rest) altTags (liftBytesNumUnary sP f) (liftBytesNumUnary sO f) := by
  obtain ⟨hStk, hAlt, hOut, hProps, hPre⟩ := hRel
  obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hStk
  have hB := asBytesNum?_eq_of_canonValRel_bytesOrInt hT hV1
  simp only [liftBytesNumUnary, StackState.pop?, hP, hO, hB]
  cases asBytesNum? vo1 with
  | none => trivial
  | some _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩

private theorem liftBytesNumBinChecked_sound {ta tb : CanonTag} {rest altTags : List CanonTag}
    {sP sO : StackState} (f : ByteArray → ByteArray → ANF.Eval.EvalResult ANF.Eval.Value)
    (hTa : ta = .exact ∨ ta = .bytes0AsInt ∨ ta = .intAsBytes ∨ ta = .bytes1AsInt)
    (hTb : tb = .exact ∨ tb = .bytes0AsInt ∨ tb = .intAsBytes ∨ tb = .bytes1AsInt)
    (hRel : CanonStateRel (tb :: ta :: rest) altTags sP sO) :
    CanonResultRel (.exact :: rest) altTags (liftBytesNumBinChecked sP f) (liftBytesNumBinChecked sO f) := by
  obtain ⟨hStk, hAlt, hOut, hProps, hPre⟩ := hRel
  obtain ⟨vpB, rP1, voB, rO1, hP, hO, hVB, hR1⟩ := canonListRel_cons_elim hStk
  obtain ⟨vpA, rP2, voA, rO2, rfl, rfl, hVA, hR2⟩ := canonListRel_cons_elim hR1
  have hBA := asBytesNum?_eq_of_canonValRel_bytesOrInt hTa hVA
  have hBB := asBytesNum?_eq_of_canonValRel_bytesOrInt hTb hVB
  simp only [liftBytesNumBinChecked, popN, StackState.pop?, hP, hO, hBA, hBB]
  cases asBytesNum? voA with
  | none => trivial
  | some ab => cases asBytesNum? voB with
    | none => trivial
    | some bb =>
        dsimp only
        cases f ab bb with
        | error _ => trivial
        | ok _ => exact ⟨⟨rfl, hR2⟩, hAlt, hOut, hProps, hPre⟩

private theorem runOpcode_div_two (s : StackState) (a b : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = b :: a :: r) :
    runOpcode "OP_DIV" s =
      match asNum? a, asNum? b with
      | some ai, some bi =>
          if bi == 0 then .error .divByZero else .ok ({ s with stack := r }.push (.vBigint (Int.tdiv ai bi)))
      | _, _ => .error (.typeError "OP_DIV expects ints") := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_lshiftnum_two (s : StackState) (a b : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = b :: a :: r) :
    runOpcode "OP_LSHIFTNUM" s =
      match asNum? a, asNum? b with
      | some ai, some bi =>
          if bi < 0 then .error (.typeError "OP_LSHIFTNUM negative shift")
          else .ok ({ s with stack := r }.push (.vBigint (ai * (2 ^ bi.toNat))))
      | _, _ => .error (.typeError "OP_LSHIFTNUM expects ints") := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_rshiftnum_two (s : StackState) (a b : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = b :: a :: r) :
    runOpcode "OP_RSHIFTNUM" s =
      match asNum? a, asNum? b with
      | some ai, some bi =>
          if bi < 0 then .error (.typeError "OP_RSHIFTNUM negative shift")
          else .ok ({ s with stack := r }.push (.vBigint (Int.tdiv ai (2 ^ bi.toNat))))
      | _, _ => .error (.typeError "OP_RSHIFTNUM expects ints") := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_num2bin_two (s : StackState) (val sz : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = sz :: val :: r) :
    runOpcode "OP_NUM2BIN" s =
      match asNum? val, asNum? sz with
      | some n, some target =>
          if target < 0 then .error (.typeError "OP_NUM2BIN expects non-negative size")
          else match num2binEncode? n target.toNat with
            | some encoded => .ok ({ s with stack := r }.push (.vBytes encoded))
            | none => .error (.unsupported "OP_NUM2BIN: value does not fit target size")
      | _, _ => .error (.typeError "OP_NUM2BIN expects int value and size") := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_mod_two (s : StackState) (a b : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = b :: a :: r) :
    runOpcode "OP_MOD" s =
      match asNum? a, asNum? b with
      | some ai, some bi =>
          if bi == 0 then .error .divByZero else .ok ({ s with stack := r }.push (.vBigint (Int.tmod ai bi)))
      | _, _ => .error (.typeError "OP_MOD expects ints") := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_0notequal_one (s : StackState) (v : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = v :: r) :
    runOpcode "OP_0NOTEQUAL" s =
      match asNum? v with
      | some i => .ok ({ s with stack := r }.push (.vBool (decide (i ≠ 0))))
      | none => .error (.typeError "OP_0NOTEQUAL: not int") := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_checksig_two (s : StackState) (sig pk : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = pk :: sig :: r) :
    runOpcode "OP_CHECKSIG" s =
      match asBytes? sig, asBytes? pk with
      | some sigB, some pkB => .ok ({ s with stack := r }.push (.vBool (ANF.Eval.Crypto.checkSigTx s.preimage sigB pkB)))
      | _, _ => .error (.typeError "OP_CHECKSIG expects bytes") := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_verify_one (s : StackState) (v : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = v :: r) :
    runOpcode "OP_VERIFY" s =
      match asBool? v with
      | some true => .ok { s with stack := r }
      | some false => .error .assertFailed
      | none => .error (.typeError "OP_VERIFY: non-bool") := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_not_one (s : StackState) (v : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = v :: r) :
    runOpcode "OP_NOT" s =
      match asBool? v with
      | some b => .ok ({ s with stack := r }.push (.vBool (!b)))
      | none => .error (.typeError "OP_NOT non-bool") := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_numequalverify_two (s : StackState) (a b : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = b :: a :: r) :
    runOpcode "OP_NUMEQUALVERIFY" s =
      match asNum? a, asNum? b with
      | some ai, some bi => if decide (ai = bi) then .ok { s with stack := r } else .error .assertFailed
      | _, _ => .error (.typeError "OP_NUMEQUALVERIFY expects ints") := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_within_three (s : StackState) (x lo hi : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = hi :: lo :: x :: r) :
    runOpcode "OP_WITHIN" s =
      match asNum? x, asNum? lo, asNum? hi with
      | some xi, some li, some hii => .ok ({ s with stack := r }.push (.vBool (decide (li ≤ xi ∧ xi < hii))))
      | _, _, _ => .error (.typeError "OP_WITHIN expects ints") := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_equal_two (s : StackState) (a b : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = b :: a :: r) :
    runOpcode "OP_EQUAL" s = .ok ({ s with stack := r }.push (.vBool (evalEqualHelper a b))) := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_lshift_two (s : StackState) (a b : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = b :: a :: r) :
    runOpcode "OP_LSHIFT" s =
      match asBytesNum? a, asNum? b with
      | some ab, some bi =>
          if bi < 0 then .error (.typeError "OP_LSHIFT negative shift")
          else .ok ({ s with stack := r }.push (.vBytes (lshiftBytes ab bi.toNat)))
      | _, _ => .error (.typeError "OP_LSHIFT expects bytes/int and int") := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_rshift_two (s : StackState) (a b : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = b :: a :: r) :
    runOpcode "OP_RSHIFT" s =
      match asBytesNum? a, asNum? b with
      | some ab, some bi =>
          if bi < 0 then .error (.typeError "OP_RSHIFT negative shift")
          else .ok ({ s with stack := r }.push (.vBytes (rshiftBytes ab bi.toNat)))
      | _, _ => .error (.typeError "OP_RSHIFT expects bytes/int and int") := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_equalverify_two (s : StackState) (a b : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = b :: a :: r) :
    runOpcode "OP_EQUALVERIFY" s =
      if evalEqualHelper a b then .ok { s with stack := r } else .error .assertFailed := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_checksigverify_two (s : StackState) (sig pk : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = pk :: sig :: r) :
    runOpcode "OP_CHECKSIGVERIFY" s =
      match asBytes? sig, asBytes? pk with
      | some sigB, some pkB => if ANF.Eval.Crypto.checkSigTx s.preimage sigB pkB then .ok { s with stack := r } else .error .assertFailed
      | _, _ => .error (.typeError "OP_CHECKSIGVERIFY expects bytes") := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_size_one (s : StackState) (v : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = v :: r) :
    runOpcode "OP_SIZE" s =
      match asBytesNum? v with
      | some b => .ok (s.push (.vBigint b.size))
      | none => .error (.typeError "OP_SIZE: not bytes") := by
  cases s; simp only at h; subst h; rfl

private def bin2numRes (s : StackState) (r : List ANF.Eval.Value) :
    ANF.Eval.Value → ANF.Eval.EvalResult StackState
  | .vBytes b => .ok ({ s with stack := r }.push (.vBigint (decodeMinimalLE b)))
  | .vOpaque b => .ok ({ s with stack := r }.push (.vBigint (decodeMinimalLE b)))
  | .vBigint i => .ok ({ s with stack := r }.push (.vBigint i))
  | .vBool b => .ok ({ s with stack := r }.push (.vBigint (if b then 1 else 0)))
  | _ => .error (.typeError "OP_BIN2NUM: not bytes")

private theorem decodeMinimalLE_empty_eq : decodeMinimalLE ByteArray.empty = 0 := by
  unfold decodeMinimalLE
  have h : ByteArray.empty.toList = [] := by
    change (ByteArray.mk #[]).toList = []
    simp only [ByteArray.toList]
    unfold ByteArray.toList.loop
    simp [ByteArray.size]
  rw [h]; rfl

private theorem runOpcode_bin2num_one (s : StackState) (v : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = v :: r) :
    runOpcode "OP_BIN2NUM" s = bin2numRes s r v := by
  cases s; simp only at h; subst h
  cases v with
  | vBytes b => rfl
  | vOpaque b => rfl
  | vBigint i =>
      cases i with
      | ofNat n =>
          cases n with
          | zero =>
              change Except.ok (({ stack := r, altstack := _, outputs := _, props := _, preimage := _ } : StackState).push
                (.vBigint (decodeMinimalLE ByteArray.empty))) = _
              rw [decodeMinimalLE_empty_eq]; rfl
          | succ _ => rfl
      | negSucc _ => rfl
  | vBool _ => rfl
  | vThis => rfl

private theorem runOpcode_split_two (s : StackState) (v idx : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = idx :: v :: r) :
    runOpcode "OP_SPLIT" s =
      match asBytesNum? v, asNonNegativeNatNum? idx with
      | some bs, some i =>
          if i > bs.size then .error (.unsupported "OP_SPLIT: index past end")
          else .ok (({ s with stack := r }.push (.vBytes (bs.extract 0 i))).push (.vBytes (bs.extract i bs.size)))
      | _, _ => .error (.typeError "OP_SPLIT expects bytes and non-negative index") := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_toaltstack_one (s : StackState) (v : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.stack = v :: r) :
    runOpcode "OP_TOALTSTACK" s = .ok { s with stack := r, altstack := v :: s.altstack } := by
  cases s; simp only at h; subst h; rfl

private theorem runOpcode_fromaltstack_one (s : StackState) (v : ANF.Eval.Value) (r : List ANF.Eval.Value)
    (h : s.altstack = v :: r) :
    runOpcode "OP_FROMALTSTACK" s = .ok ({ s with altstack := r }.push v) := by
  cases s; simp only at h; subst h; rfl

private theorem stepCanonOpcode_sound (code : String) (tags altTags tags' altTags' : List CanonTag)
    (sP sO : StackState)
    (hStep : stepCanonOpcode code tags altTags = some (tags', altTags'))
    (hRel : CanonStateRel tags altTags sP sO) :
    CanonResultRel tags' altTags' (runOpcode code sP) (runOpcode code sO) := by
  obtain ⟨hStk, hAlt, hOut, hProps, hPre⟩ := hRel
  unfold stepCanonOpcode at hStep
  cases hPE : isPushExactCode code with
  | true =>
      simp only [hPE, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
      obtain ⟨rfl, rfl⟩ := hStep
      have ⟨hLenP, hLenO⟩ := canonListRel_length hStk
      unfold isPushExactCode at hPE
      simp only [Bool.or_eq_true, beq_iff_eq] at hPE
      rcases hPE with ((((((((((((((((((rfl | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl)
      · change CanonResultRel (.exact :: tags) altTags (.ok (sP.push (.vBigint sP.stack.length))) (.ok (sO.push (.vBigint sO.stack.length)))
        rw [hLenP, hLenO]; exact ⟨⟨rfl, hStk⟩, hAlt, hOut, hProps, hPre⟩
      all_goals exact ⟨⟨rfl, hStk⟩, hAlt, hOut, hProps, hPre⟩
  | false =>
      simp only [hPE, Bool.false_eq_true, ↓reduceIte] at hStep
      cases hNop : (code == "OP_NOP" || code == "OP_CODESEPARATOR") with
      | true =>
          simp only [hNop, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
          obtain ⟨rfl, rfl⟩ := hStep
          simp only [Bool.or_eq_true, beq_iff_eq] at hNop
          rcases hNop with rfl | rfl <;> exact ⟨hStk, hAlt, hOut, hProps, hPre⟩
      | false =>
          simp only [hNop, Bool.false_eq_true, ↓reduceIte] at hStep
          cases hNB : isNumBinCode code with
          | true =>
              simp only [hNB, ↓reduceIte] at hStep
              rcases tags with _ | ⟨tb, _ | ⟨ta, rest⟩⟩
              · cases hStep
              · cases hStep
              · cases hStep
                unfold isNumBinCode at hNB
                simp only [Bool.or_eq_true, beq_iff_eq] at hNB
                rcases hNB with (((((((((((((((rfl | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl) | rfl)
                · exact liftIntBinNum_sound _ ⟨hStk, hAlt, hOut, hProps, hPre⟩
                · exact liftIntBinNum_sound _ ⟨hStk, hAlt, hOut, hProps, hPre⟩
                · exact liftIntBinNum_sound _ ⟨hStk, hAlt, hOut, hProps, hPre⟩
                · exact liftIntBinNum_sound _ ⟨hStk, hAlt, hOut, hProps, hPre⟩
                · exact liftIntBinNum_sound _ ⟨hStk, hAlt, hOut, hProps, hPre⟩
                · exact liftIntBinNum_sound _ ⟨hStk, hAlt, hOut, hProps, hPre⟩
                · exact liftIntBinNum_sound _ ⟨hStk, hAlt, hOut, hProps, hPre⟩
                · exact liftIntBinNum_sound _ ⟨hStk, hAlt, hOut, hProps, hPre⟩
                · exact liftIntBinNum_sound _ ⟨hStk, hAlt, hOut, hProps, hPre⟩
                · exact liftIntBinNum_sound _ ⟨hStk, hAlt, hOut, hProps, hPre⟩
                · exact liftIntBinNum_sound _ ⟨hStk, hAlt, hOut, hProps, hPre⟩
                · obtain ⟨vpB, rP1, voB, rO1, hP, hO, hVB, hR1⟩ := canonListRel_cons_elim hStk
                  obtain ⟨vpA, rP2, voA, rO2, rfl, rfl, hVA, hR2⟩ := canonListRel_cons_elim hR1
                  rw [runOpcode_lshiftnum_two sP vpA vpB rP2 hP, runOpcode_lshiftnum_two sO voA voB rO2 hO,
                      asNum?_eq_of_canonValRel hVA, asNum?_eq_of_canonValRel hVB]
                  cases asNum? voA with
                  | none => trivial
                  | some ai => cases asNum? voB with
                    | none => trivial
                    | some bi =>
                        by_cases hNeg : bi < 0
                        · simp only [hNeg, ↓reduceIte]; trivial
                        · simp only [hNeg, ↓reduceIte]; exact ⟨⟨rfl, hR2⟩, hAlt, hOut, hProps, hPre⟩
                · obtain ⟨vpB, rP1, voB, rO1, hP, hO, hVB, hR1⟩ := canonListRel_cons_elim hStk
                  obtain ⟨vpA, rP2, voA, rO2, rfl, rfl, hVA, hR2⟩ := canonListRel_cons_elim hR1
                  rw [runOpcode_rshiftnum_two sP vpA vpB rP2 hP, runOpcode_rshiftnum_two sO voA voB rO2 hO,
                      asNum?_eq_of_canonValRel hVA, asNum?_eq_of_canonValRel hVB]
                  cases asNum? voA with
                  | none => trivial
                  | some ai => cases asNum? voB with
                    | none => trivial
                    | some bi =>
                        by_cases hNeg : bi < 0
                        · simp only [hNeg, ↓reduceIte]; trivial
                        · simp only [hNeg, ↓reduceIte]; exact ⟨⟨rfl, hR2⟩, hAlt, hOut, hProps, hPre⟩
                · obtain ⟨vpB, rP1, voB, rO1, hP, hO, hVB, hR1⟩ := canonListRel_cons_elim hStk
                  obtain ⟨vpA, rP2, voA, rO2, rfl, rfl, hVA, hR2⟩ := canonListRel_cons_elim hR1
                  rw [runOpcode_div_two sP vpA vpB rP2 hP, runOpcode_div_two sO voA voB rO2 hO,
                      asNum?_eq_of_canonValRel hVA, asNum?_eq_of_canonValRel hVB]
                  cases asNum? voA with
                  | none => trivial
                  | some ai => cases asNum? voB with
                    | none => trivial
                    | some bi =>
                        by_cases h0 : (bi == 0) = true
                        · simp only [h0, ↓reduceIte]; trivial
                        · simp only [h0]; exact ⟨⟨rfl, hR2⟩, hAlt, hOut, hProps, hPre⟩
                · obtain ⟨vpB, rP1, voB, rO1, hP, hO, hVB, hR1⟩ := canonListRel_cons_elim hStk
                  obtain ⟨vpA, rP2, voA, rO2, rfl, rfl, hVA, hR2⟩ := canonListRel_cons_elim hR1
                  rw [runOpcode_mod_two sP vpA vpB rP2 hP, runOpcode_mod_two sO voA voB rO2 hO,
                      asNum?_eq_of_canonValRel hVA, asNum?_eq_of_canonValRel hVB]
                  cases asNum? voA with
                  | none => trivial
                  | some ai => cases asNum? voB with
                    | none => trivial
                    | some bi =>
                        by_cases h0 : (bi == 0) = true
                        · simp only [h0, ↓reduceIte]; trivial
                        · simp only [h0]; exact ⟨⟨rfl, hR2⟩, hAlt, hOut, hProps, hPre⟩
                · obtain ⟨vpB, rP1, voB, rO1, hP, hO, hVB, hR1⟩ := canonListRel_cons_elim hStk
                  obtain ⟨vpA, rP2, voA, rO2, rfl, rfl, hVA, hR2⟩ := canonListRel_cons_elim hR1
                  rw [runOpcode_num2bin_two sP vpA vpB rP2 hP, runOpcode_num2bin_two sO voA voB rO2 hO,
                      asNum?_eq_of_canonValRel hVA, asNum?_eq_of_canonValRel hVB]
                  cases asNum? voA with
                  | none => trivial
                  | some ai => cases asNum? voB with
                    | none => trivial
                    | some bi =>
                        by_cases hNeg : bi < 0
                        · simp only [hNeg, ↓reduceIte]; trivial
                        · simp only [hNeg, ↓reduceIte]
                          cases num2binEncode? ai bi.toNat with
                          | none => trivial
                          | some _ => exact ⟨⟨rfl, hR2⟩, hAlt, hOut, hProps, hPre⟩
          | false =>
              simp only [hNB, Bool.false_eq_true, ↓reduceIte] at hStep
              cases hIB : isIntBinCode code with
              | true =>
                  simp only [hIB, ↓reduceIte] at hStep
                  rcases tags with _ | ⟨tb, _ | ⟨ta, rest⟩⟩
                  · cases hStep
                  · cases hStep
                  · cases hTagB : (isIntTag ta && isIntTag tb) with
                    | false => simp [hTagB] at hStep
                    | true =>
                        simp only [hTagB, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                        obtain ⟨rfl, rfl⟩ := hStep
                        simp only [isIntTag, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at hTagB
                        unfold isIntBinCode at hIB
                        simp only [Bool.or_eq_true, beq_iff_eq] at hIB
                        rcases hIB with rfl | rfl
                        · exact liftIntBinNum_sound _ ⟨hStk, hAlt, hOut, hProps, hPre⟩
                        · exact liftIntBinNum_sound _ ⟨hStk, hAlt, hOut, hProps, hPre⟩
              | false =>
                  simp only [hIB, Bool.false_eq_true, ↓reduceIte] at hStep
                  cases hIU : isIntUnaryCode code with
                  | true =>
                      simp only [hIU, ↓reduceIte] at hStep
                      rcases tags with _ | ⟨t, rest⟩
                      · cases hStep
                      · cases hTag : isIntTag t with
                        | false => simp [hTag] at hStep
                        | true =>
                            simp only [hTag, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                            obtain ⟨rfl, rfl⟩ := hStep
                            simp only [isIntTag, Bool.or_eq_true, beq_iff_eq] at hTag
                            unfold isIntUnaryCode at hIU
                            simp only [Bool.or_eq_true, beq_iff_eq] at hIU
                            rcases hIU with ((((((rfl | rfl) | rfl) | rfl) | rfl) | rfl) | rfl)
                            · exact liftIntUnary_sound _ hTag ⟨hStk, hAlt, hOut, hProps, hPre⟩
                            · exact liftIntUnary_sound _ hTag ⟨hStk, hAlt, hOut, hProps, hPre⟩
                            · exact liftIntUnary_sound _ hTag ⟨hStk, hAlt, hOut, hProps, hPre⟩
                            · exact liftIntUnary_sound _ hTag ⟨hStk, hAlt, hOut, hProps, hPre⟩
                            · exact liftIntUnary_sound _ hTag ⟨hStk, hAlt, hOut, hProps, hPre⟩
                            · exact liftIntUnary_sound _ hTag ⟨hStk, hAlt, hOut, hProps, hPre⟩
                            · obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hStk
                              rw [runOpcode_0notequal_one sP vp1 rP1 hP, runOpcode_0notequal_one sO vo1 rO1 hO,
                                  asNum?_eq_of_canonValRel hV1]
                              cases asNum? vo1 with
                              | none => trivial
                              | some _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                  | false =>
                      simp only [hIU, Bool.false_eq_true, ↓reduceIte] at hStep
                      cases hBB : isBytesNumBinCode code with
                      | true =>
                          simp only [hBB, ↓reduceIte] at hStep
                          rcases tags with _ | ⟨tb, _ | ⟨ta, rest⟩⟩
                          · cases hStep
                          · cases hStep
                          · cases hTagB : (isBytesOrIntTag ta && isBytesOrIntTag tb) with
                            | false => simp [hTagB] at hStep
                            | true =>
                                simp only [hTagB, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                                obtain ⟨rfl, rfl⟩ := hStep
                                simp only [Bool.and_eq_true] at hTagB
                                have hTa := isBytesOrIntTag_iff.mp hTagB.1
                                have hTb := isBytesOrIntTag_iff.mp hTagB.2
                                unfold isBytesNumBinCode at hBB
                                simp only [Bool.or_eq_true, beq_iff_eq] at hBB
                                rcases hBB with (((rfl | rfl) | rfl) | rfl)
                                · obtain ⟨vpB, rP1, voB, rO1, hP, hO, hVB, hR1⟩ := canonListRel_cons_elim hStk
                                  obtain ⟨vpA, rP2, voA, rO2, rfl, rfl, hVA, hR2⟩ := canonListRel_cons_elim hR1
                                  have hBNA := asBytesNum?_eq_of_canonValRel_bytesOrInt hTa hVA
                                  have hBNB := asBytesNum?_eq_of_canonValRel_bytesOrInt hTb hVB
                                  change CanonResultRel (.exact :: rest) altTags (liftBytesBin sP _) (liftBytesBin sO _)
                                  simp only [liftBytesBin, popN, StackState.pop?, hP, hO, hBNA, hBNB]
                                  cases asBytesNum? voA with
                                  | none => trivial
                                  | some _ => cases asBytesNum? voB with
                                    | none => trivial
                                    | some _ => exact ⟨⟨rfl, hR2⟩, hAlt, hOut, hProps, hPre⟩
                                · exact liftBytesNumBinChecked_sound _ hTa hTb ⟨hStk, hAlt, hOut, hProps, hPre⟩
                                · exact liftBytesNumBinChecked_sound _ hTa hTb ⟨hStk, hAlt, hOut, hProps, hPre⟩
                                · exact liftBytesNumBinChecked_sound _ hTa hTb ⟨hStk, hAlt, hOut, hProps, hPre⟩
                      | false =>
                          simp only [hBB, Bool.false_eq_true, ↓reduceIte] at hStep
                          cases hBU : isBytesUnaryCode code with
                          | true =>
                              simp only [hBU, ↓reduceIte] at hStep
                              rcases tags with _ | ⟨t, rest⟩
                              · cases hStep
                              · cases hTag : isBytesTag t with
                                | false => simp [hTag] at hStep
                                | true =>
                                    simp only [hTag, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                                    obtain ⟨rfl, rfl⟩ := hStep
                                    simp only [isBytesTag, Bool.or_eq_true, beq_iff_eq] at hTag
                                    unfold isBytesUnaryCode at hBU
                                    simp only [Bool.or_eq_true, beq_iff_eq] at hBU
                                    have hTag' : t = .exact ∨ t = .bytes0AsInt ∨ t = .intAsBytes ∨ t = .bytes1AsInt :=
                                      hTag.elim Or.inl (fun h => Or.inr (Or.inl h))
                                    rcases hBU with (((rfl | rfl) | rfl) | rfl)
                                    · exact liftBytesNumUnary_sound _ hTag' ⟨hStk, hAlt, hOut, hProps, hPre⟩
                                    · exact liftBytesNumUnary_sound _ hTag' ⟨hStk, hAlt, hOut, hProps, hPre⟩
                                    · exact liftBytesNumUnary_sound _ hTag' ⟨hStk, hAlt, hOut, hProps, hPre⟩
                                    · exact liftBytesNumUnary_sound _ hTag' ⟨hStk, hAlt, hOut, hProps, hPre⟩
                          | false =>
                              simp only [hBU, Bool.false_eq_true, ↓reduceIte] at hStep
                              split at hStep
                              · -- OP_DUP
                                rcases tags with _ | ⟨t, rest⟩
                                · cases hStep
                                · cases hStep
                                  obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hStk
                                  change CanonResultRel _ _ (applyDup sP) (applyDup sO)
                                  simp only [applyDup, StackState.push, hP, hO]
                                  exact ⟨⟨hV1, hV1, hR1⟩, hAlt, hOut, hProps, hPre⟩
                              · -- OP_SWAP
                                rcases tags with _ | ⟨a, _ | ⟨b, rest⟩⟩
                                · cases hStep
                                · cases hStep
                                · cases hStep
                                  obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hStk
                                  obtain ⟨vp2, rP2, vo2, rO2, rfl, rfl, hV2, hR2⟩ := canonListRel_cons_elim hR1
                                  change CanonResultRel _ _ (applySwap sP) (applySwap sO)
                                  simp only [applySwap, hP, hO]
                                  exact ⟨⟨hV2, hV1, hR2⟩, hAlt, hOut, hProps, hPre⟩
                              · -- OP_DROP
                                rcases tags with _ | ⟨_, rest⟩
                                · cases hStep
                                · cases hStep
                                  obtain ⟨vp1, rP1, vo1, rO1, hP, hO, _, hR1⟩ := canonListRel_cons_elim hStk
                                  change CanonResultRel _ _ (applyDrop sP) (applyDrop sO)
                                  simp only [applyDrop, hP, hO]
                                  exact ⟨hR1, hAlt, hOut, hProps, hPre⟩
                              · -- OP_NIP
                                rcases tags with _ | ⟨a, _ | ⟨b, rest⟩⟩
                                · cases hStep
                                · cases hStep
                                · cases hStep
                                  obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hStk
                                  obtain ⟨vp2, rP2, vo2, rO2, rfl, rfl, _, hR2⟩ := canonListRel_cons_elim hR1
                                  change CanonResultRel _ _ (applyNip sP) (applyNip sO)
                                  simp only [applyNip, hP, hO]
                                  exact ⟨⟨hV1, hR2⟩, hAlt, hOut, hProps, hPre⟩
                              · -- OP_OVER
                                rcases tags with _ | ⟨a, _ | ⟨b, rest⟩⟩
                                · cases hStep
                                · cases hStep
                                · cases hStep
                                  obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hStk
                                  obtain ⟨vp2, rP2, vo2, rO2, rfl, rfl, hV2, hR2⟩ := canonListRel_cons_elim hR1
                                  change CanonResultRel _ _ (applyOver sP) (applyOver sO)
                                  simp only [applyOver, hP, hO]
                                  exact ⟨⟨hV2, hV1, hV2, hR2⟩, hAlt, hOut, hProps, hPre⟩
                              · -- OP_ROT
                                rcases tags with _ | ⟨a, _ | ⟨b, _ | ⟨c, rest⟩⟩⟩
                                · cases hStep
                                · cases hStep
                                · cases hStep
                                · cases hStep
                                  obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hStk
                                  obtain ⟨vp2, rP2, vo2, rO2, rfl, rfl, hV2, hR2⟩ := canonListRel_cons_elim hR1
                                  obtain ⟨vp3, rP3, vo3, rO3, rfl, rfl, hV3, hR3⟩ := canonListRel_cons_elim hR2
                                  change CanonResultRel _ _ (applyRot sP) (applyRot sO)
                                  simp only [applyRot, hP, hO]
                                  exact ⟨⟨hV3, hV1, hV2, hR3⟩, hAlt, hOut, hProps, hPre⟩
                              · -- OP_TUCK
                                rcases tags with _ | ⟨a, _ | ⟨b, rest⟩⟩
                                · cases hStep
                                · cases hStep
                                · cases hStep
                                  obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hStk
                                  obtain ⟨vp2, rP2, vo2, rO2, rfl, rfl, hV2, hR2⟩ := canonListRel_cons_elim hR1
                                  change CanonResultRel _ _ (applyTuck sP) (applyTuck sO)
                                  simp only [applyTuck, hP, hO]
                                  exact ⟨⟨hV1, hV2, hV1, hR2⟩, hAlt, hOut, hProps, hPre⟩
                              · -- OP_2DUP
                                rcases tags with _ | ⟨a, _ | ⟨b, rest⟩⟩
                                · cases hStep
                                · cases hStep
                                · cases hStep
                                  obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hStk
                                  obtain ⟨vp2, rP2, vo2, rO2, rfl, rfl, hV2, hR2⟩ := canonListRel_cons_elim hR1
                                  change CanonResultRel _ _
                                    (match applyOver sP with | .error e => .error e | .ok s1 => applyOver s1)
                                    (match applyOver sO with | .error e => .error e | .ok s1 => applyOver s1)
                                  simp only [applyOver, hP, hO]
                                  exact ⟨⟨hV1, hV2, hV1, hV2, hR2⟩, hAlt, hOut, hProps, hPre⟩
                              · -- OP_2DROP
                                rcases tags with _ | ⟨a, _ | ⟨b, rest⟩⟩
                                · cases hStep
                                · cases hStep
                                · cases hStep
                                  obtain ⟨vp1, rP1, vo1, rO1, hP, hO, _, hR1⟩ := canonListRel_cons_elim hStk
                                  obtain ⟨vp2, rP2, vo2, rO2, rfl, rfl, _, hR2⟩ := canonListRel_cons_elim hR1
                                  change CanonResultRel _ _
                                    (match applyDrop sP with | .error e => .error e | .ok s1 => applyDrop s1)
                                    (match applyDrop sO with | .error e => .error e | .ok s1 => applyDrop s1)
                                  simp only [applyDrop, hP, hO]
                                  exact ⟨hR2, hAlt, hOut, hProps, hPre⟩
                              · -- OP_2SWAP
                                rcases tags with _ | ⟨a, _ | ⟨b, _ | ⟨c, _ | ⟨d, rest⟩⟩⟩⟩
                                · cases hStep
                                · cases hStep
                                · cases hStep
                                · cases hStep
                                · cases hStep
                                  obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hStk
                                  obtain ⟨vp2, rP2, vo2, rO2, rfl, rfl, hV2, hR2⟩ := canonListRel_cons_elim hR1
                                  obtain ⟨vp3, rP3, vo3, rO3, rfl, rfl, hV3, hR3⟩ := canonListRel_cons_elim hR2
                                  obtain ⟨vp4, rP4, vo4, rO4, rfl, rfl, hV4, hR4⟩ := canonListRel_cons_elim hR3
                                  change CanonResultRel _ _ (apply2Swap sP) (apply2Swap sO)
                                  simp only [apply2Swap, hP, hO]
                                  exact ⟨⟨hV3, hV4, hV1, hV2, hR4⟩, hAlt, hOut, hProps, hPre⟩
                              · -- OP_TOALTSTACK
                                rcases tags with _ | ⟨t, rest⟩
                                · cases hStep
                                · cases hStep
                                  obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hStk
                                  rw [runOpcode_toaltstack_one sP vp1 rP1 hP, runOpcode_toaltstack_one sO vo1 rO1 hO]
                                  exact ⟨hR1, ⟨hV1, hAlt⟩, hOut, hProps, hPre⟩
                              · -- OP_FROMALTSTACK
                                rcases altTags with _ | ⟨t, rest⟩
                                · cases hStep
                                · cases hStep
                                  obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hAlt
                                  rw [runOpcode_fromaltstack_one sP vp1 rP1 hP, runOpcode_fromaltstack_one sO vo1 rO1 hO]
                                  exact ⟨⟨hV1, hStk⟩, hR1, hOut, hProps, hPre⟩
                              · -- OP_VERIFY
                                rcases tags with _ | ⟨t, rest⟩
                                · cases hStep
                                · cases hStep
                                  obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hStk
                                  rw [runOpcode_verify_one sP vp1 rP1 hP, runOpcode_verify_one sO vo1 rO1 hO,
                                      asBool?_eq_of_canonValRel hV1]
                                  cases asBool? vo1 with
                                  | none => trivial
                                  | some b =>
                                      cases b with
                                      | false => trivial
                                      | true => exact ⟨hR1, hAlt, hOut, hProps, hPre⟩
                              · -- OP_NOT
                                rcases tags with _ | ⟨t, rest⟩
                                · cases hStep
                                · cases hStep
                                  obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hStk
                                  rw [runOpcode_not_one sP vp1 rP1 hP, runOpcode_not_one sO vo1 rO1 hO,
                                      asBool?_eq_of_canonValRel hV1]
                                  cases asBool? vo1 with
                                  | none => trivial
                                  | some _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                              · -- OP_NUMEQUALVERIFY
                                rcases tags with _ | ⟨tb, _ | ⟨ta, rest⟩⟩
                                · cases hStep
                                · cases hStep
                                · cases hStep
                                  obtain ⟨vpB, rP1, voB, rO1, hP, hO, hVB, hR1⟩ := canonListRel_cons_elim hStk
                                  obtain ⟨vpA, rP2, voA, rO2, rfl, rfl, hVA, hR2⟩ := canonListRel_cons_elim hR1
                                  rw [runOpcode_numequalverify_two sP vpA vpB rP2 hP,
                                      runOpcode_numequalverify_two sO voA voB rO2 hO,
                                      asNum?_eq_of_canonValRel hVA,
                                      asNum?_eq_of_canonValRel hVB]
                                  cases asNum? voA with
                                  | none => trivial
                                  | some ai => cases asNum? voB with
                                    | none => trivial
                                    | some bi =>
                                        by_cases hEq : ai = bi
                                        · simp only [hEq, decide_true, ↓reduceIte]; exact ⟨hR2, hAlt, hOut, hProps, hPre⟩
                                        · simp only [hEq, decide_false, Bool.false_eq_true, ↓reduceIte]; trivial
                              · -- OP_WITHIN
                                rcases tags with _ | ⟨th, _ | ⟨tl, _ | ⟨tx, rest⟩⟩⟩
                                · cases hStep
                                · cases hStep
                                · cases hStep
                                · cases hStep
                                  obtain ⟨vpH, rP1, voH, rO1, hP, hO, hVH, hR1⟩ := canonListRel_cons_elim hStk
                                  obtain ⟨vpL, rP2, voL, rO2, rfl, rfl, hVL, hR2⟩ := canonListRel_cons_elim hR1
                                  obtain ⟨vpX, rP3, voX, rO3, rfl, rfl, hVX, hR3⟩ := canonListRel_cons_elim hR2
                                  rw [runOpcode_within_three sP vpX vpL vpH rP3 hP,
                                      runOpcode_within_three sO voX voL voH rO3 hO,
                                      asNum?_eq_of_canonValRel hVX,
                                      asNum?_eq_of_canonValRel hVL,
                                      asNum?_eq_of_canonValRel hVH]
                                  cases asNum? voX with
                                  | none => trivial
                                  | some _ => cases asNum? voL with
                                    | none => trivial
                                    | some _ => cases asNum? voH with
                                      | none => trivial
                                      | some _ => exact ⟨⟨rfl, hR3⟩, hAlt, hOut, hProps, hPre⟩
                              · -- OP_EQUAL
                                rcases tags with _ | ⟨tb, _ | ⟨ta, rest⟩⟩
                                · cases hStep
                                · cases hStep
                                · simp only [isEqTag, Bool.and_self, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                                  obtain ⟨rfl, rfl⟩ := hStep
                                  obtain ⟨vpB, rP1, voB, rO1, hP, hO, hVB, hR1⟩ := canonListRel_cons_elim hStk
                                  obtain ⟨vpA, rP2, voA, rO2, rfl, rfl, hVA, hR2⟩ := canonListRel_cons_elim hR1
                                  rw [runOpcode_equal_two sP vpA vpB rP2 hP,
                                      runOpcode_equal_two sO voA voB rO2 hO,
                                      evalEqualHelper_eq hVA hVB]
                                  exact ⟨⟨rfl, hR2⟩, hAlt, hOut, hProps, hPre⟩
                              · -- OP_EQUALVERIFY
                                rcases tags with _ | ⟨tb, _ | ⟨ta, rest⟩⟩
                                · cases hStep
                                · cases hStep
                                · simp only [isEqTag, Bool.and_self, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                                  obtain ⟨rfl, rfl⟩ := hStep
                                  obtain ⟨vpB, rP1, voB, rO1, hP, hO, hVB, hR1⟩ := canonListRel_cons_elim hStk
                                  obtain ⟨vpA, rP2, voA, rO2, rfl, rfl, hVA, hR2⟩ := canonListRel_cons_elim hR1
                                  rw [runOpcode_equalverify_two sP vpA vpB rP2 hP,
                                      runOpcode_equalverify_two sO voA voB rO2 hO,
                                      evalEqualHelper_eq hVA hVB]
                                  cases evalEqualHelper voA voB
                                  · trivial
                                  · exact ⟨hR2, hAlt, hOut, hProps, hPre⟩
                              · -- OP_CHECKSIG
                                rcases tags with _ | ⟨tb, _ | ⟨ta, rest⟩⟩
                                · cases hStep
                                · cases hStep
                                · cases hTagB : (isBytesTag ta && isBytesTag tb) with
                                  | false => simp [hTagB] at hStep
                                  | true =>
                                      simp only [hTagB, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                                      obtain ⟨rfl, rfl⟩ := hStep
                                      simp only [isBytesTag, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at hTagB
                                      obtain ⟨vpB, rP1, voB, rO1, hP, hO, hVB, hR1⟩ := canonListRel_cons_elim hStk
                                      obtain ⟨vpA, rP2, voA, rO2, rfl, rfl, hVA, hR2⟩ := canonListRel_cons_elim hR1
                                      rw [runOpcode_checksig_two sP vpA vpB rP2 hP, runOpcode_checksig_two sO voA voB rO2 hO,
                                          asBytes?_eq_of_canonValRel_bytes hTagB.1 hVA,
                                          asBytes?_eq_of_canonValRel_bytes hTagB.2 hVB]
                                      cases asBytes? voA with
                                      | none => trivial
                                      | some _ => cases asBytes? voB with
                                        | none => trivial
                                        | some _ => rw [hPre]; exact ⟨⟨rfl, hR2⟩, hAlt, hOut, hProps, rfl⟩
                              · -- OP_CHECKSIGVERIFY
                                rcases tags with _ | ⟨tb, _ | ⟨ta, rest⟩⟩
                                · cases hStep
                                · cases hStep
                                · cases hTagB : (isBytesTag ta && isBytesTag tb) with
                                  | false => simp [hTagB] at hStep
                                  | true =>
                                      simp only [hTagB, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                                      obtain ⟨rfl, rfl⟩ := hStep
                                      simp only [isBytesTag, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at hTagB
                                      obtain ⟨vpB, rP1, voB, rO1, hP, hO, hVB, hR1⟩ := canonListRel_cons_elim hStk
                                      obtain ⟨vpA, rP2, voA, rO2, rfl, rfl, hVA, hR2⟩ := canonListRel_cons_elim hR1
                                      rw [runOpcode_checksigverify_two sP vpA vpB rP2 hP,
                                          runOpcode_checksigverify_two sO voA voB rO2 hO,
                                          asBytes?_eq_of_canonValRel_bytes hTagB.1 hVA,
                                          asBytes?_eq_of_canonValRel_bytes hTagB.2 hVB]
                                      cases asBytes? voA with
                                      | none => trivial
                                      | some ab => cases asBytes? voB with
                                        | none => trivial
                                        | some bb =>
                                            dsimp only
                                            rw [hPre]
                                            cases ANF.Eval.Crypto.checkSigTx sO.preimage ab bb with
                                            | false => trivial
                                            | true => exact ⟨hR2, hAlt, hOut, hProps, rfl⟩
                              · -- OP_INVERT
                                rcases tags with _ | ⟨t, rest⟩
                                · cases hStep
                                · cases hTag : isBytesOrIntTag t with
                                  | false => simp [hTag] at hStep
                                  | true =>
                                      simp only [hTag, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                                      obtain ⟨rfl, rfl⟩ := hStep
                                      exact liftBytesNumUnary_sound _ (isBytesOrIntTag_iff.mp hTag) ⟨hStk, hAlt, hOut, hProps, hPre⟩
                              · -- OP_SIZE
                                rcases tags with _ | ⟨t, rest⟩
                                · cases hStep
                                · cases hTag : isBytesOrIntTag t with
                                  | false => simp [hTag] at hStep
                                  | true =>
                                      simp only [hTag, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                                      obtain ⟨rfl, rfl⟩ := hStep
                                      obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hStk
                                      rw [runOpcode_size_one sP vp1 rP1 hP, runOpcode_size_one sO vo1 rO1 hO,
                                          asBytesNum?_eq_of_canonValRel_bytesOrInt (isBytesOrIntTag_iff.mp hTag) hV1]
                                      cases asBytesNum? vo1 with
                                      | none => trivial
                                      | some _ => exact ⟨⟨rfl, hStk⟩, hAlt, hOut, hProps, hPre⟩
                              · -- OP_BIN2NUM
                                rcases tags with _ | ⟨t, rest⟩
                                · cases hStep
                                · cases hTag : isBytesOrIntTag t with
                                  | false => simp [hTag] at hStep
                                  | true =>
                                      simp only [hTag, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                                      obtain ⟨rfl, rfl⟩ := hStep
                                      obtain ⟨vp1, rP1, vo1, rO1, hP, hO, hV1, hR1⟩ := canonListRel_cons_elim hStk
                                      rw [runOpcode_bin2num_one sP vp1 rP1 hP, runOpcode_bin2num_one sO vo1 rO1 hO]
                                      rcases isBytesOrIntTag_iff.mp hTag with rfl | rfl | rfl | rfl
                                      · rw [hV1]
                                        cases vo1 with
                                        | vBytes _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                                        | vOpaque _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                                        | vBigint _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                                        | vBool _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                                        | vThis => trivial
                                      · rcases hV1 with rfl | ⟨rfl, rfl⟩
                                        · cases vp1 with
                                          | vBytes _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                                          | vOpaque _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                                          | vBigint _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                                          | vBool _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                                          | vThis => trivial
                                        · exact ⟨⟨by simp [CanonValRel, decodeMinimalLE_empty_eq], hR1⟩, hAlt, hOut, hProps, hPre⟩
                                      · rcases hV1 with rfl | ⟨i, bs, rfl, rfl, hDec, _, _, _⟩
                                        · cases vp1 with
                                          | vBytes _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                                          | vOpaque _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                                          | vBigint _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                                          | vBool _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                                          | vThis => trivial
                                        · exact ⟨⟨by simp [CanonValRel, hDec], hR1⟩, hAlt, hOut, hProps, hPre⟩
                                      · rcases hV1 with rfl | ⟨i, bs, rfl, rfl, hDec, _, _, _⟩
                                        · cases vp1 with
                                          | vBytes _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                                          | vOpaque _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                                          | vBigint _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                                          | vBool _ => exact ⟨⟨rfl, hR1⟩, hAlt, hOut, hProps, hPre⟩
                                          | vThis => trivial
                                        · exact ⟨⟨by simp [CanonValRel, hDec], hR1⟩, hAlt, hOut, hProps, hPre⟩
                              · -- OP_SPLIT
                                rcases tags with _ | ⟨tidx, _ | ⟨tv, rest⟩⟩
                                · cases hStep
                                · cases hStep
                                · cases hTag : isBytesOrIntTag tv with
                                  | false => simp [hTag] at hStep
                                  | true =>
                                      simp only [hTag, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                                      obtain ⟨rfl, rfl⟩ := hStep
                                      obtain ⟨vpI, rP1, voI, rO1, hP, hO, hVI, hR1⟩ := canonListRel_cons_elim hStk
                                      obtain ⟨vpV, rP2, voV, rO2, rfl, rfl, hVV, hR2⟩ := canonListRel_cons_elim hR1
                                      rw [runOpcode_split_two sP vpV vpI rP2 hP,
                                          runOpcode_split_two sO voV voI rO2 hO,
                                          asBytesNum?_eq_of_canonValRel_bytesOrInt (isBytesOrIntTag_iff.mp hTag) hVV,
                                          asNonNegativeNatNum?_eq_of_canonValRel hVI]
                                      cases asBytesNum? voV with
                                      | none => trivial
                                      | some bs => cases asNonNegativeNatNum? voI with
                                        | none => trivial
                                        | some idx =>
                                            by_cases hGt : idx > bs.size
                                            · simp only [hGt, ↓reduceIte]; trivial
                                            · simp only [hGt, ↓reduceIte]; exact ⟨⟨rfl, rfl, hR2⟩, hAlt, hOut, hProps, hPre⟩
                              · -- OP_LSHIFT
                                rcases tags with _ | ⟨tb, _ | ⟨ta, rest⟩⟩
                                · cases hStep
                                · cases hStep
                                · cases hTag : isBytesOrIntTag ta with
                                  | false => simp [hTag] at hStep
                                  | true =>
                                      simp only [hTag, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                                      obtain ⟨rfl, rfl⟩ := hStep
                                      have hTag' := isBytesOrIntTag_iff.mp hTag
                                      obtain ⟨vpB, rP1, voB, rO1, hP, hO, hVB, hR1⟩ := canonListRel_cons_elim hStk
                                      obtain ⟨vpA, rP2, voA, rO2, rfl, rfl, hVA, hR2⟩ := canonListRel_cons_elim hR1
                                      rw [runOpcode_lshift_two sP vpA vpB rP2 hP,
                                          runOpcode_lshift_two sO voA voB rO2 hO,
                                          asBytesNum?_eq_of_canonValRel_bytesOrInt hTag' hVA,
                                          asNum?_eq_of_canonValRel hVB]
                                      cases asBytesNum? voA with
                                      | none => trivial
                                      | some _ => cases asNum? voB with
                                        | none => trivial
                                        | some bi =>
                                            by_cases hNeg : bi < 0
                                            · simp only [hNeg, ↓reduceIte]; trivial
                                            · simp only [hNeg, ↓reduceIte]; exact ⟨⟨rfl, hR2⟩, hAlt, hOut, hProps, hPre⟩
                              · -- OP_RSHIFT
                                rcases tags with _ | ⟨tb, _ | ⟨ta, rest⟩⟩
                                · cases hStep
                                · cases hStep
                                · cases hTag : isBytesOrIntTag ta with
                                  | false => simp [hTag] at hStep
                                  | true =>
                                      simp only [hTag, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hStep
                                      obtain ⟨rfl, rfl⟩ := hStep
                                      have hTag' := isBytesOrIntTag_iff.mp hTag
                                      obtain ⟨vpB, rP1, voB, rO1, hP, hO, hVB, hR1⟩ := canonListRel_cons_elim hStk
                                      obtain ⟨vpA, rP2, voA, rO2, rfl, rfl, hVA, hR2⟩ := canonListRel_cons_elim hR1
                                      rw [runOpcode_rshift_two sP vpA vpB rP2 hP,
                                          runOpcode_rshift_two sO voA voB rO2 hO,
                                          asBytesNum?_eq_of_canonValRel_bytesOrInt hTag' hVA,
                                          asNum?_eq_of_canonValRel hVB]
                                      cases asBytesNum? voA with
                                      | none => trivial
                                      | some _ => cases asNum? voB with
                                        | none => trivial
                                        | some bi =>
                                            by_cases hNeg : bi < 0
                                            · simp only [hNeg, ↓reduceIte]; trivial
                                            · simp only [hNeg, ↓reduceIte]; exact ⟨⟨rfl, hR2⟩, hAlt, hOut, hProps, hPre⟩
                              · cases hStep

private theorem encodeMinimalLE_small_pos (n : Nat) (h : 1 ≤ n ∧ n ≤ 16) :
    encodeMinimalLE (Int.ofNat n) = ByteArray.mk #[UInt8.ofNat n] := by
  have hNe0 : Int.ofNat n ≠ 0 := by rw [Int.ofNat_eq_natCast]; omega
  have hNotNeg : ¬ (Int.ofNat n < 0) := by rw [Int.ofNat_eq_natCast]; omega
  have hAbs : RunarVerification.Stack.absToBytesLE n = [UInt8.ofNat n] := by
    unfold RunarVerification.Stack.absToBytesLE
    have hn0 : n ≠ 0 := by omega
    have hShr : n >>> 8 = 0 := by rw [Nat.shiftRight_eq_div_pow]; omega
    have hAnd : n &&& 0xff = n := by
      have : (0xff : Nat) = 2 ^ 8 - 1 := rfl
      rw [this, Nat.and_two_pow_sub_one_eq_mod]; exact Nat.mod_eq_of_lt (by omega)
    simp only [hn0, ↓reduceDIte, hShr, hAnd]
    unfold RunarVerification.Stack.absToBytesLE; simp
  have hBit7 : (UInt8.ofNat n &&& 0x80) = 0 := uint8_and_0x80_eq_zero_of_lt128 n (by omega)
  have hNatAbs : (Int.ofNat n).natAbs = n := rfl
  unfold encodeMinimalLE
  simp only [hNe0, ↓reduceIte, hNatAbs, hAbs, List.reverse_cons, List.reverse_nil,
    List.nil_append, hBit7, ne_eq, not_true_eq_false, hNotNeg]

private theorem encodeMinimalLE_neg_one :
    encodeMinimalLE (-1) = ByteArray.mk #[0x81] := by
  have hAbs : RunarVerification.Stack.absToBytesLE 1 = [0x01] := by
    unfold RunarVerification.Stack.absToBytesLE
    simp only [Nat.one_ne_zero, ↓reduceDIte]
    have h1 : (1 : Nat) >>> 8 = 0 := by decide
    have h2 : (1 : Nat) &&& 0xff = 1 := by decide
    rw [h1, h2]
    unfold RunarVerification.Stack.absToBytesLE; simp
  unfold encodeMinimalLE
  have hNe0 : (-1 : Int) ≠ 0 := by decide
  have hNeg : (-1 : Int) < 0 := by decide
  have hNatAbs : (-1 : Int).natAbs = 1 := rfl
  simp only [hNe0, ↓reduceIte, hNatAbs, hAbs, List.reverse_cons, List.reverse_nil,
    List.nil_append, hNeg]
  have hBit7 : ¬((0x01 : UInt8) &&& 0x80 ≠ 0) := by decide
  simp only [hBit7, ↓reduceIte]
  rfl

private theorem bytes1_small_props (b : UInt8) (h : 1 ≤ b.toNat ∧ b.toNat ≤ 16) :
    decodeMinimalLE (ByteArray.mk #[b]) = Int.ofNat b.toNat ∧
    (ByteArray.mk #[b]).toList = (encodeMinimalLE (Int.ofNat b.toNat)).toList := by
  have hEnc : encodeMinimalLE (Int.ofNat b.toNat) = ByteArray.mk #[b] := by
    rw [encodeMinimalLE_small_pos b.toNat h, UInt8.ofNat_toNat]
  exact ⟨by rw [← hEnc, decodeMinimalLE_encodeMinimalLE_ext], congrArg ByteArray.toList hEnc.symm⟩

private theorem stepCanonNonIf_sound (op : StackOp) (hNotIf : ∀ t e, op ≠ .ifOp t e)
    (tags altTags tags1 altTags1 : List CanonTag) (sP sO : StackState)
    (hOp : checkCanonOp op tags altTags = some (tags1, altTags1))
    (hRel : CanonStateRel tags altTags sP sO) :
    (∀ t e, canonOpExt op ≠ .ifOp t e) ∧
    CanonResultRel tags1 altTags1 (stepNonIf (canonOpExt op) sP) (stepNonIf op sO) := by
  cases op with
  | ifOp thn els => exact absurd rfl (hNotIf thn els)
  | push pv =>
      have hCNotIf : ∀ t e, canonOpExt (.push pv) ≠ .ifOp t e := by
        cases pv with
        | bool _ => intro _ _ h; cases h
        | bigint i => by_cases hS : i = -1 ∨ (0 ≤ i ∧ i ≤ 16) <;> simp [canonOpExt, hS]
        | bytes bs =>
            by_cases h0 : bs.size = 0
            · simp [canonOpExt, h0]
            · by_cases h1 : bs.size = 1
              · by_cases h116 : 1 ≤ (bs.get! 0).toNat ∧ (bs.get! 0).toNat ≤ 16
                · simp [canonOpExt, h1, h116]
                · by_cases h81 : bs.get! 0 = 0x81 <;> simp [canonOpExt, h1, h116, h81]
              · simp [canonOpExt, h0, h1]
      refine ⟨hCNotIf, ?_⟩
      obtain ⟨hStk, hAlt, hOut, hProps, hPre⟩ := hRel
      unfold checkCanonOp at hOp
      cases pv with
      | bool b =>
          simp only [Option.some.injEq, Prod.mk.injEq] at hOp
          obtain ⟨rfl, rfl⟩ := hOp
          exact ⟨⟨Or.inr ⟨b, rfl, rfl⟩, hStk⟩, hAlt, hOut, hProps, hPre⟩
      | bigint i =>
          by_cases hS : i = -1 ∨ (0 ≤ i ∧ i ≤ 16)
          · simp only [hS, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hOp
            obtain ⟨rfl, rfl⟩ := hOp
            simp only [canonOpExt, hS, ↓reduceIte, stepNonIf]
            exact ⟨⟨rfl, hStk⟩, hAlt, hOut, hProps, hPre⟩
          · simp only [hS, ↓reduceIte] at hOp
            cases hSafe : isSafeLargeInt i with
            | false => simp [hSafe] at hOp
            | true =>
                simp only [hSafe, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hOp
                obtain ⟨rfl, rfl⟩ := hOp
                simp only [isSafeLargeInt, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq,
                  bne_iff_ne, decide_eq_true_eq] at hSafe
                obtain ⟨⟨⟨hDec, hPos⟩, hZero⟩, hEnc⟩ := hSafe
                have hPos' : i ≠ 0 → (Emit.encodeScriptNumber i).size > 0 := by
                  intro hNe; rcases hPos with h0 | hG; exact absurd h0 hNe; exact hG
                have hZero' : i = 0 → (Emit.encodeScriptNumber i).size = 0 := by
                  intro h0; rcases hZero with hNe | hZ; exact absurd h0 hNe; exact hZ
                simp only [canonOpExt, hS, ↓reduceIte, stepNonIf]
                exact ⟨⟨Or.inr ⟨i, Emit.encodeScriptNumber i, rfl, rfl, hDec, hPos', hZero', hEnc⟩, hStk⟩,
                  hAlt, hOut, hProps, hPre⟩
      | bytes bs =>
          dsimp only at hOp
          by_cases h0 : bs.size = 0
          · simp only [h0, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hOp
            obtain ⟨rfl, rfl⟩ := hOp
            have hEmpty : bs = ByteArray.empty := by
              apply ByteArray.ext
              cases bs with | mk arr =>
              simp [ByteArray.size] at h0
              exact h0
            simp only [canonOpExt, h0, ↓reduceIte, stepNonIf]
            exact ⟨⟨Or.inr ⟨by rw [hEmpty], rfl⟩, hStk⟩, hAlt, hOut, hProps, hPre⟩
          · by_cases h1 : bs.size = 1
            · have hBsEq : bs = ByteArray.mk #[bs.get! 0] := by
                cases bs with | mk arr =>
                have hSz1 : arr.size = 1 := h1
                have hArr : arr = #[arr[0]'(by omega)] := by
                  cases arr with | mk l =>
                  cases l with
                  | nil => simp at hSz1
                  | cons x xs =>
                      cases xs with
                      | nil => rfl
                      | cons _ _ => simp at hSz1
                have hGet : ByteArray.get! ⟨arr⟩ 0 = arr[0]'(by omega) := by
                  change arr[0]! = arr[0]'(by omega)
                  exact getElem!_pos arr 0 (by omega)
                rw [hGet]; exact congrArg ByteArray.mk hArr
              by_cases h116 : 1 ≤ (bs.get! 0).toNat ∧ (bs.get! 0).toNat ≤ 16
              · have hCond : (1 ≤ (bs.get! 0).toNat ∧ (bs.get! 0).toNat ≤ 16) ∨ bs.get! 0 = 0x81 := Or.inl h116
                simp only [h1, hCond, ↓reduceIte] at hOp
                obtain ⟨rfl, rfl⟩ := hOp
                simp only [canonOpExt, h1, h116, ↓reduceIte, stepNonIf]
                have ⟨hDec, hEnc⟩ := bytes1_small_props (bs.get! 0) h116
                refine ⟨⟨Or.inr ⟨Int.ofNat (bs.get! 0).toNat, bs, rfl, rfl,
                  by rw [hBsEq]; exact hDec,
                  by intro _; omega,
                  by intro hZ; exfalso; rw [Int.ofNat_eq_natCast] at hZ; omega,
                  by rw [hBsEq]; exact hEnc⟩, hStk⟩, hAlt, hOut, hProps, hPre⟩
              · by_cases h81 : bs.get! 0 = 0x81
                · have hCond : (1 ≤ (bs.get! 0).toNat ∧ (bs.get! 0).toNat ≤ 16) ∨ bs.get! 0 = 0x81 := Or.inr h81
                  simp only [h1, hCond, ↓reduceIte] at hOp
                  obtain ⟨rfl, rfl⟩ := hOp
                  simp only [canonOpExt, h1, h81, ↓reduceIte, stepNonIf]
                  refine ⟨⟨Or.inr ⟨-1, bs, rfl, rfl, ?_, ?_, ?_, ?_⟩, hStk⟩, hAlt, hOut, hProps, hPre⟩
                  · rw [hBsEq, h81, ← encodeMinimalLE_neg_one, decodeMinimalLE_encodeMinimalLE_ext]
                  · intro _; omega
                  · intro hZ; exact absurd hZ (by decide)
                  · rw [hBsEq, h81, encodeMinimalLE_neg_one]
                · have hNotCond : ¬((1 ≤ (bs.get! 0).toNat ∧ (bs.get! 0).toNat ≤ 16) ∨ bs.get! 0 = 0x81) := by
                    intro hc; rcases hc with hc | hc; exact h116 hc; exact h81 hc
                  simp only [h1, hNotCond, ↓reduceIte] at hOp
                  obtain ⟨rfl, rfl⟩ := hOp
                  simp only [canonOpExt, h1, h116, h81, ↓reduceIte, stepNonIf]
                  exact ⟨⟨rfl, hStk⟩, hAlt, hOut, hProps, hPre⟩
            · simp only [h0, h1, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hOp
              obtain ⟨rfl, rfl⟩ := hOp
              simp only [canonOpExt, h0, h1, ↓reduceIte, stepNonIf]
              exact ⟨⟨rfl, hStk⟩, hAlt, hOut, hProps, hPre⟩
  | placeholder _ _ =>
      unfold checkCanonOp at hOp
      simp only [Option.some.injEq, Prod.mk.injEq] at hOp
      obtain ⟨rfl, rfl⟩ := hOp
      exact ⟨(fun _ _ h => by cases h), ⟨⟨rfl, hRel.1⟩, hRel.2⟩⟩
  | pushCodesepIndex =>
      unfold checkCanonOp at hOp
      simp only [Option.some.injEq, Prod.mk.injEq] at hOp
      obtain ⟨rfl, rfl⟩ := hOp
      exact ⟨(fun _ _ h => by cases h), ⟨⟨rfl, hRel.1⟩, hRel.2⟩⟩
  | dup =>
      unfold checkCanonOp at hOp
      exact ⟨(fun _ _ h => by cases h), stepCanonOpcode_sound "OP_DUP" tags altTags tags1 altTags1 sP sO hOp hRel⟩
  | swap =>
      unfold checkCanonOp at hOp
      exact ⟨(fun _ _ h => by cases h), stepCanonOpcode_sound "OP_SWAP" tags altTags tags1 altTags1 sP sO hOp hRel⟩
  | drop =>
      unfold checkCanonOp at hOp
      exact ⟨(fun _ _ h => by cases h), stepCanonOpcode_sound "OP_DROP" tags altTags tags1 altTags1 sP sO hOp hRel⟩
  | nip =>
      unfold checkCanonOp at hOp
      exact ⟨(fun _ _ h => by cases h), stepCanonOpcode_sound "OP_NIP" tags altTags tags1 altTags1 sP sO hOp hRel⟩
  | over =>
      unfold checkCanonOp at hOp
      exact ⟨(fun _ _ h => by cases h), stepCanonOpcode_sound "OP_OVER" tags altTags tags1 altTags1 sP sO hOp hRel⟩
  | rot =>
      unfold checkCanonOp at hOp
      exact ⟨(fun _ _ h => by cases h), stepCanonOpcode_sound "OP_ROT" tags altTags tags1 altTags1 sP sO hOp hRel⟩
  | tuck =>
      unfold checkCanonOp at hOp
      exact ⟨(fun _ _ h => by cases h), stepCanonOpcode_sound "OP_TUCK" tags altTags tags1 altTags1 sP sO hOp hRel⟩
  | pick d =>
      unfold checkCanonOp at hOp
      split at hOp
      · rename_i hd
        simp only [Option.some.injEq, Prod.mk.injEq] at hOp
        obtain ⟨rfl, rfl⟩ := hOp
        have ⟨hLP, hLO⟩ := canonListRel_length hRel.1
        have hNotGeP : ¬(d ≥ sP.stack.length) := by omega
        have hNotGeO : ¬(d ≥ sO.stack.length) := by omega
        refine ⟨(fun _ _ h => by cases h), ?_⟩
        simp only [canonOpExt, stepNonIf, applyPick, hNotGeP, hNotGeO, ↓reduceIte]
        exact ⟨⟨canonListRel_getElem! hd hRel.1, hRel.1⟩, hRel.2⟩
      · cases hOp
  | pickStruct d =>
      unfold checkCanonOp at hOp
      split at hOp
      · rename_i hd
        simp only [Option.some.injEq, Prod.mk.injEq] at hOp
        obtain ⟨rfl, rfl⟩ := hOp
        have ⟨hLP, hLO⟩ := canonListRel_length hRel.1
        have hNotGeP : ¬(d ≥ sP.stack.length) := by omega
        have hNotGeO : ¬(d ≥ sO.stack.length) := by omega
        refine ⟨(fun _ _ h => by cases h), ?_⟩
        simp only [canonOpExt, stepNonIf, applyPick, applyPickStruct, hNotGeP, hNotGeO, ↓reduceIte]
        exact ⟨⟨canonListRel_getElem! hd hRel.1, hRel.1⟩, hRel.2⟩
      · cases hOp
  | roll d =>
      unfold checkCanonOp at hOp
      split at hOp
      · rename_i hd
        simp only [Option.some.injEq, Prod.mk.injEq] at hOp
        obtain ⟨rfl, rfl⟩ := hOp
        have ⟨hLP, hLO⟩ := canonListRel_length hRel.1
        have hNotGeP : ¬(d ≥ sP.stack.length) := by omega
        have hNotGeO : ¬(d ≥ sO.stack.length) := by omega
        refine ⟨(fun _ _ h => by cases h), ?_⟩
        simp only [canonOpExt, stepNonIf, applyRoll, hNotGeP, hNotGeO, ↓reduceIte]
        exact ⟨⟨canonListRel_getElem! hd hRel.1, canonListRel_eraseIdx hRel.1⟩, hRel.2⟩
      · cases hOp
  | opcode code =>
      unfold checkCanonOp at hOp
      have hCNotIf : ∀ t e, canonOpExt (.opcode code) ≠ .ifOp t e := by
        unfold canonOpExt; split <;> simp_all
      have hStepEq : stepNonIf (canonOpExt (.opcode code)) sP = Stack.Eval.runOpcode code sP := by
        unfold canonOpExt; split <;> (try simp_all [stepNonIf]) <;> rfl
      refine ⟨hCNotIf, ?_⟩
      rw [hStepEq]
      exact stepCanonOpcode_sound code tags altTags tags1 altTags1 sP sO hOp hRel
  | rawBytes _ => unfold checkCanonOp at hOp; cases hOp

private theorem nat_strong_ind_ext {P : Nat → Prop} (h : ∀ n, (∀ m < n, P m) → P n) : ∀ n, P n :=
  fun n => Nat.strongRecOn n h

/-- **Recursive semantic soundness of `canonOpsExt`:**
whenever `checkCanonOps ops tags altTags = some (tags', altTags')`, executing the
canonicalized ops `canonOpsExt ops` agrees with executing `ops` up to `CanonResultRel`. -/
theorem runOps_canonOpsExt_of_checkCanonOps :
    ∀ (ops : List StackOp) (tags altTags tags' altTags' : List CanonTag) (sP sO : StackState),
      checkCanonOps ops tags altTags = some (tags', altTags') →
      CanonStateRel tags altTags sP sO →
      CanonResultRel tags' altTags' (runOps (canonOpsExt ops) sP) (runOps ops sO) := by
  intro ops
  have hInd : ∀ sz, ∀ ops, sizeOf ops = sz →
      ∀ tags altTags tags' altTags' sP sO,
        checkCanonOps ops tags altTags = some (tags', altTags') →
        CanonStateRel tags altTags sP sO →
        CanonResultRel tags' altTags' (runOps (canonOpsExt ops) sP) (runOps ops sO) :=
    nat_strong_ind_ext fun sz ih ops hSz tags altTags tags' altTags' sP sO hChk hRel => by
      cases ops with
      | nil =>
          simp only [checkCanonOps, Option.some.injEq, Prod.mk.injEq] at hChk
          obtain ⟨rfl, rfl⟩ := hChk
          simpa [canonOpsExt, runOps, CanonResultRel] using hRel
      | cons op rest =>
          have hRestLt : sizeOf rest < sz := by rw [← hSz]; simp_wf; omega
          simp only [checkCanonOps] at hChk
          by_cases hIsIf : ∃ thn els, op = .ifOp thn els
          · rcases hIsIf with ⟨thn, els, rfl⟩
            have hThnLt : sizeOf thn < sz := by rw [← hSz]; simp_wf; omega
            cases hOp : checkCanonOp (.ifOp thn els) tags altTags with
            | none => simp [hOp] at hChk
            | some p =>
                rcases p with ⟨tags1, altTags1⟩
                simp only [hOp] at hChk
                have hIfRun : ∀ (els' : Option (List StackOp)),
                    (match els with | none => none | some [] => none | some eOps => some (canonOpsExt eOps)) = els' →
                    CanonResultRel tags' altTags'
                      (runOps (.ifOp (canonOpsExt thn) els' :: canonOpsExt rest) sP)
                      (runOps (.ifOp thn els :: rest) sO) := by
                  intro els' hElsEq
                  unfold checkCanonOp at hOp
                  cases tags with
                  | nil => cases hOp
                  | cons tCond tRest =>
                      cases hThnChk : checkCanonOps thn tRest altTags with
                      | none => simp [hThnChk] at hOp
                      | some pThn =>
                          rcases pThn with ⟨tThn, aThn⟩
                          simp only [hThnChk] at hOp
                          obtain ⟨hStk, hAlt, hOut, hProps, hPre⟩ := hRel
                          obtain ⟨vP, rP, vO, rO, hSP, hSO, hV, hR⟩ := canonListRel_cons_elim hStk
                          rw [runOps, runOps]
                          simp only [StackState.pop?, hSP, hSO, asBool?_eq_of_canonValRel hV]
                          have hRestRel : CanonStateRel tRest altTags { sP with stack := rP } { sO with stack := rO } :=
                            ⟨hR, hAlt, hOut, hProps, hPre⟩
                          cases asBool? vO with
                          | none => trivial
                          | some b =>
                              cases b with
                              | true =>
                                  dsimp only
                                  have hThnRes := ih (sizeOf thn) hThnLt thn rfl tRest altTags tThn aThn
                                    { sP with stack := rP } { sO with stack := rO } hThnChk hRestRel
                                  cases h1 : runOps (canonOpsExt thn) { sP with stack := rP } with
                                  | error e1 =>
                                      cases h2 : runOps thn { sO with stack := rO } with
                                      | error e2 => trivial
                                      | ok sO1 => rw [h1, h2] at hThnRes; exact False.elim hThnRes
                                  | ok sP1 =>
                                      cases h2 : runOps thn { sO with stack := rO } with
                                      | error e2 => rw [h1, h2] at hThnRes; exact False.elim hThnRes
                                      | ok sO1 =>
                                          rw [h1, h2] at hThnRes
                                          have hJoinLeft : CanonStateRel tags1 altTags1 sP1 sO1 := by
                                            cases els with
                                            | none =>
                                                cases hJT : joinCanonTags tThn tRest with
                                                | none => simp [hJT] at hOp
                                                | some tJ =>
                                                    cases hJA : joinCanonTags aThn altTags with
                                                    | none => simp [hJT, hJA] at hOp
                                                    | some aJ =>
                                                        simp only [hJT, hJA, Option.some.injEq, Prod.mk.injEq] at hOp
                                                        obtain ⟨rfl, rfl⟩ := hOp
                                                        exact ⟨canonListRel_of_join_left hJT hThnRes.1,
                                                          canonListRel_of_join_left hJA hThnRes.2.1, hThnRes.2.2⟩
                                            | some eOps =>
                                                cases eOps with
                                                | nil =>
                                                    cases hJT : joinCanonTags tThn tRest with
                                                    | none => simp [hJT] at hOp
                                                    | some tJ =>
                                                        cases hJA : joinCanonTags aThn altTags with
                                                        | none => simp [hJT, hJA] at hOp
                                                        | some aJ =>
                                                            simp only [hJT, hJA, Option.some.injEq, Prod.mk.injEq] at hOp
                                                            obtain ⟨rfl, rfl⟩ := hOp
                                                            exact ⟨canonListRel_of_join_left hJT hThnRes.1,
                                                              canonListRel_of_join_left hJA hThnRes.2.1, hThnRes.2.2⟩
                                                | cons e0 es =>
                                                    cases hEC : checkCanonOps (e0 :: es) tRest altTags with
                                                    | none => simp [hEC] at hOp
                                                    | some pE =>
                                                        rcases pE with ⟨tE, aE⟩
                                                        simp only [hEC] at hOp
                                                        cases hJT : joinCanonTags tThn tE with
                                                        | none => simp [hJT] at hOp
                                                        | some tJ =>
                                                            cases hJA : joinCanonTags aThn aE with
                                                            | none => simp [hJT, hJA] at hOp
                                                            | some aJ =>
                                                                simp only [hJT, hJA, Option.some.injEq, Prod.mk.injEq] at hOp
                                                                obtain ⟨rfl, rfl⟩ := hOp
                                                                exact ⟨canonListRel_of_join_left hJT hThnRes.1,
                                                                  canonListRel_of_join_left hJA hThnRes.2.1, hThnRes.2.2⟩
                                          exact ih (sizeOf rest) hRestLt rest rfl tags1 altTags1 tags' altTags' sP1 sO1 hChk hJoinLeft
                              | false =>
                                  dsimp only
                                  cases els with
                                  | none =>
                                      subst hElsEq
                                      dsimp only
                                      cases hJT : joinCanonTags tThn tRest with
                                      | none => simp [hJT] at hOp
                                      | some tJ =>
                                          cases hJA : joinCanonTags aThn altTags with
                                          | none => simp [hJT, hJA] at hOp
                                          | some aJ =>
                                              simp only [hJT, hJA, Option.some.injEq, Prod.mk.injEq] at hOp
                                              obtain ⟨rfl, rfl⟩ := hOp
                                              have hJoinRight : CanonStateRel tJ aJ { sP with stack := rP } { sO with stack := rO } :=
                                                ⟨canonListRel_of_join_right hJT hRestRel.1,
                                                 canonListRel_of_join_right hJA hRestRel.2.1, hRestRel.2.2⟩
                                              exact ih (sizeOf rest) hRestLt rest rfl tJ aJ tags' altTags'
                                                { sP with stack := rP } { sO with stack := rO } hChk hJoinRight
                                  | some eOps =>
                                      cases eOps with
                                      | nil =>
                                          subst hElsEq
                                          dsimp only
                                          simp only [runOps]
                                          cases hJT : joinCanonTags tThn tRest with
                                          | none => simp [hJT] at hOp
                                          | some tJ =>
                                              cases hJA : joinCanonTags aThn altTags with
                                              | none => simp [hJT, hJA] at hOp
                                              | some aJ =>
                                                  simp only [hJT, hJA, Option.some.injEq, Prod.mk.injEq] at hOp
                                                  obtain ⟨rfl, rfl⟩ := hOp
                                                  have hJoinRight : CanonStateRel tJ aJ { sP with stack := rP } { sO with stack := rO } :=
                                                    ⟨canonListRel_of_join_right hJT hRestRel.1,
                                                     canonListRel_of_join_right hJA hRestRel.2.1, hRestRel.2.2⟩
                                                  exact ih (sizeOf rest) hRestLt rest rfl tJ aJ tags' altTags'
                                                    { sP with stack := rP } { sO with stack := rO } hChk hJoinRight
                                      | cons e0 es =>
                                          subst hElsEq
                                          dsimp only
                                          have hElsLt : sizeOf (e0 :: es) < sz := by rw [← hSz]; simp_wf; omega
                                          cases hEC : checkCanonOps (e0 :: es) tRest altTags with
                                          | none => simp [hEC] at hOp
                                          | some pE =>
                                              rcases pE with ⟨tE, aE⟩
                                              simp only [hEC] at hOp
                                              have hElsRes := ih (sizeOf (e0 :: es)) hElsLt (e0 :: es) rfl tRest altTags tE aE
                                                { sP with stack := rP } { sO with stack := rO } hEC hRestRel
                                              cases h1 : runOps (canonOpsExt (e0 :: es)) { sP with stack := rP } with
                                              | error e1 =>
                                                  cases h2 : runOps (e0 :: es) { sO with stack := rO } with
                                                  | error e2 => trivial
                                                  | ok sO1 => rw [h1, h2] at hElsRes; exact False.elim hElsRes
                                              | ok sP1 =>
                                                  cases h2 : runOps (e0 :: es) { sO with stack := rO } with
                                                  | error e2 => rw [h1, h2] at hElsRes; exact False.elim hElsRes
                                                  | ok sO1 =>
                                                      rw [h1, h2] at hElsRes
                                                      cases hJT : joinCanonTags tThn tE with
                                                      | none => simp [hJT] at hOp
                                                      | some tJ =>
                                                          cases hJA : joinCanonTags aThn aE with
                                                          | none => simp [hJT, hJA] at hOp
                                                          | some aJ =>
                                                              simp only [hJT, hJA, Option.some.injEq, Prod.mk.injEq] at hOp
                                                              obtain ⟨rfl, rfl⟩ := hOp
                                                              have hJoinRight : CanonStateRel tJ aJ sP1 sO1 :=
                                                                ⟨canonListRel_of_join_right hJT hElsRes.1,
                                                                 canonListRel_of_join_right hJA hElsRes.2.1, hElsRes.2.2⟩
                                                              exact ih (sizeOf rest) hRestLt rest rfl tJ aJ tags' altTags' sP1 sO1 hChk hJoinRight
                cases els with
                | none => exact hIfRun none rfl
                | some eOps =>
                    cases eOps with
                    | nil => exact hIfRun none rfl
                    | cons e0 es => exact hIfRun (some (canonOpsExt (e0 :: es))) rfl
          · have hNotIf : ∀ t e, op ≠ .ifOp t e := fun t e h => hIsIf ⟨t, e, h⟩
            cases hOp : checkCanonOp op tags altTags with
            | none => simp [hOp] at hChk
            | some p =>
                rcases p with ⟨tags1, altTags1⟩
                simp only [hOp] at hChk
                obtain ⟨hCNotIf, hStep⟩ := stepCanonNonIf_sound op hNotIf tags altTags tags1 altTags1 sP sO hOp hRel
                simp only [canonOpsExt]
                rw [Stack.Eval.runOps_cons_nonIf_eq (canonOpExt op) (canonOpsExt rest) sP hCNotIf,
                    Stack.Eval.runOps_cons_nonIf_eq op rest sO hNotIf]
                cases h1 : stepNonIf (canonOpExt op) sP with
                | error e1 =>
                    cases h2 : stepNonIf op sO with
                    | error e2 => trivial
                    | ok sO1 => rw [h1, h2] at hStep; exact False.elim hStep
                | ok sP1 =>
                    cases h2 : stepNonIf op sO with
                    | error e2 => rw [h1, h2] at hStep; exact False.elim hStep
                    | ok sO1 =>
                        rw [h1, h2] at hStep
                        exact ih (sizeOf rest) hRestLt rest rfl tags1 altTags1 tags' altTags' sP1 sO1 hChk hStep
  exact hInd (sizeOf ops) ops rfl

/-! ## Headline Extended Emit/Parse/Eval Acceptance-Agreement Theorem -/

/-- **Headline Wave 1b Emit/Parse/Eval round-trip theorem:**
Whenever `compEmittableOpsExt ops = true` and `checkCanonOps ops (List.replicate nParams .exact) []`
succeeds, parsing and executing `Emit.emitOpsFast ops` has **identical** `scriptAccepts`
(both error vs ok AND final `topTruthy`) to `runOps ops s` on EVERY symbolic `StackState` `s`
with `s.stack.length = nParams` and `s.altstack = []`. -/
theorem runParsedBytes_emitOpsFast_canonResultRel_of_compEmittableExt
    (ops : List StackOp) (nParams : Nat) (tags' altTags' : List CanonTag)
    (hEmit : compEmittableOpsExt ops = true)
    (hCanon : checkCanonOps ops (List.replicate nParams .exact) [] = some (tags', altTags'))
    (s : StackState) (hLen : s.stack.length = nParams) (hAlt : s.altstack = []) :
    CanonResultRel tags' altTags'
      (match parseScript (Emit.emitOpsFast ops) with
       | .ok parsed => runOps parsed s
       | .error _ => .error (.unsupported "parse failed"))
      (runOps ops s) := by
  rw [parseScript_emitOpsFast_of_compEmittableExt ops hEmit]
  have hRel0 : CanonStateRel (List.replicate nParams .exact) [] s s := by
    refine ⟨?_, ?_, rfl, rfl, rfl⟩
    · rw [← hLen]; exact canonListRel_replicate_exact s.stack
    · simp [hAlt, CanonListRel]
  exact runOps_canonOpsExt_of_checkCanonOps ops (List.replicate nParams .exact) []
    tags' altTags' s s hCanon hRel0

theorem runParsedBytes_emitOpsFast_accepts_eq_of_compEmittableExt
    (ops : List StackOp) (nParams : Nat)
    (hEmit : compEmittableOpsExt ops = true)
    (hCanon : (checkCanonOps ops (List.replicate nParams .exact) []).isSome = true)
    (s : StackState) (hLen : s.stack.length = nParams) (hAlt : s.altstack = []) :
    (match parseScript (Emit.emitOpsFast ops) with
     | .ok parsed => match runOps parsed s with | .ok s' => stackTopTruthy s' | .error _ => false
     | .error _ => false) =
    (match runOps ops s with | .ok s' => stackTopTruthy s' | .error _ => false) := by
  rw [Option.isSome_iff_exists] at hCanon
  obtain ⟨⟨tags', altTags'⟩, hChk⟩ := hCanon
  have hRes := runParsedBytes_emitOpsFast_canonResultRel_of_compEmittableExt ops nParams
    tags' altTags' hEmit hChk s hLen hAlt
  rw [parseScript_emitOpsFast_of_compEmittableExt ops hEmit] at hRes ⊢
  cases h1 : runOps (canonOpsExt ops) s <;> cases h2 : runOps ops s <;>
    simp only [h1, h2, CanonResultRel] at hRes ⊢
  · exact stackTopTruthy_eq_of_canonStateRel hRes

/-! ## Syntactic Identity Fast Path (`canonOpsExtFixed`) -/

mutual

def canonOpExtFixed : StackOp → Bool
  | .pickStruct _ | .placeholder _ _ | .pushCodesepIndex => false
  | .push (.bool _) => false
  | .push (.bigint i) => decide (i = -1 ∨ (0 ≤ i ∧ i ≤ 16))
  | .push (.bytes bs) =>
      decide (bs.size ≠ 0 ∧ (bs.size ≠ 1 ∨
        (¬(1 ≤ (bs.get! 0).toNat ∧ (bs.get! 0).toNat ≤ 16) ∧ bs.get! 0 ≠ 0x81)))
  | .opcode "OP_DUP" | .opcode "OP_SWAP" | .opcode "OP_NIP" | .opcode "OP_OVER"
  | .opcode "OP_ROT" | .opcode "OP_TUCK" | .opcode "OP_DROP" | .opcode "OP_0" => false
  | .ifOp thn none => canonOpsExtFixed thn
  | .ifOp _ (some []) => false
  | .ifOp thn (some (e :: es)) => canonOpsExtFixed thn && canonOpsExtFixed (e :: es)
  | _ => true

def canonOpsExtFixed : List StackOp → Bool
  | [] => true
  | op :: rest => canonOpExtFixed op && canonOpsExtFixed rest

end

mutual

theorem canonOpExt_eq_self_of_fixed :
    ∀ (op : StackOp), canonOpExtFixed op = true → canonOpExt op = op
  | .pickStruct _, h => by cases h
  | .placeholder _ _, h => by cases h
  | .pushCodesepIndex, h => by cases h
  | .push (.bool _), h => by cases h
  | .push (.bigint i), h => by
      simp only [canonOpExtFixed, decide_eq_true_eq] at h
      simp only [canonOpExt, h, ↓reduceIte]
  | .push (.bytes bs), h => by
      simp only [canonOpExtFixed, decide_eq_true_eq] at h
      rcases h with ⟨h0, h1 | ⟨h116, h81⟩⟩
      · simp only [canonOpExt, h0, h1, ↓reduceIte]
      · by_cases hSz1 : bs.size = 1
        · simp [canonOpExt, hSz1, h116, h81]
        · simp only [canonOpExt, h0, hSz1, ↓reduceIte]
  | .dup, _ | .swap, _ | .nip, _ | .over, _ | .rot, _ | .tuck, _ | .drop, _
  | .pick _, _ | .roll _, _ | .rawBytes _, _ => rfl
  | .opcode s, h => by
      by_cases h1 : s = "OP_DUP"; · subst h1; cases h
      by_cases h2 : s = "OP_SWAP"; · subst h2; cases h
      by_cases h3 : s = "OP_NIP"; · subst h3; cases h
      by_cases h4 : s = "OP_OVER"; · subst h4; cases h
      by_cases h5 : s = "OP_ROT"; · subst h5; cases h
      by_cases h6 : s = "OP_TUCK"; · subst h6; cases h
      by_cases h7 : s = "OP_DROP"; · subst h7; cases h
      by_cases h8 : s = "OP_0"; · subst h8; cases h
      unfold canonOpExt; split <;> simp_all
  | .ifOp thn none, h => by
      simp only [canonOpExtFixed] at h
      simp only [canonOpExt, canonOpsExt_eq_self_of_fixed thn h]
  | .ifOp _ (some []), h => by cases h
  | .ifOp thn (some (e :: es)), h => by
      simp only [canonOpExtFixed, Bool.and_eq_true] at h
      simp only [canonOpExt, canonOpsExt_eq_self_of_fixed thn h.1, canonOpsExt_eq_self_of_fixed (e :: es) h.2]

theorem canonOpsExt_eq_self_of_fixed :
    ∀ (ops : List StackOp), canonOpsExtFixed ops = true → canonOpsExt ops = ops
  | [], _ => rfl
  | op :: rest, h => by
      simp only [canonOpsExtFixed, Bool.and_eq_true] at h
      simp only [canonOpsExt, canonOpExt_eq_self_of_fixed op h.1, canonOpsExt_eq_self_of_fixed rest h.2]

end

/-- Combined method-level canonicalization check: either `checkCanonOps` certifies
abstract `CanonTag` preservation, OR `canonOpsExt ops = ops` syntactically. -/
def checkCanonMethod (ops : List StackOp) (nParams : Nat) : Bool :=
  (checkCanonOps ops (List.replicate nParams .exact) []).isSome || canonOpsExtFixed ops

theorem runOps_canonOpsExt_accepts_eq_of_checkCanonMethod
    (ops : List StackOp) (nParams : Nat)
    (hCanon : checkCanonMethod ops nParams = true)
    (s : StackState) (hLen : s.stack.length = nParams) (hAlt : s.altstack = []) :
    (match runOps (canonOpsExt ops) s with | .ok s' => stackTopTruthy s' | .error _ => false) =
    (match runOps ops s with | .ok s' => stackTopTruthy s' | .error _ => false) := by
  unfold checkCanonMethod at hCanon
  rw [Bool.or_eq_true] at hCanon
  rcases hCanon with hChk | hFixed
  · rw [Option.isSome_iff_exists] at hChk
    obtain ⟨⟨tags', altTags'⟩, hC⟩ := hChk
    have hRel0 : CanonStateRel (List.replicate nParams .exact) [] s s := by
      refine ⟨?_, ?_, rfl, rfl, rfl⟩
      · rw [← hLen]; exact canonListRel_replicate_exact s.stack
      · simp [hAlt, CanonListRel]
    have hRes := runOps_canonOpsExt_of_checkCanonOps ops (List.replicate nParams .exact) []
      tags' altTags' s s hC hRel0
    cases h1 : runOps (canonOpsExt ops) s <;> cases h2 : runOps ops s <;>
      simp only [h1, h2, CanonResultRel] at hRes ⊢
    · exact stackTopTruthy_eq_of_canonStateRel hRes
  · rw [canonOpsExt_eq_self_of_fixed ops hFixed]

theorem runParsedBytes_emitOpsFast_accepts_eq_of_checkCanonMethod
    (ops : List StackOp) (nParams : Nat)
    (hEmit : compEmittableOpsExt ops = true)
    (hCanon : checkCanonMethod ops nParams = true)
    (s : StackState) (hLen : s.stack.length = nParams) (hAlt : s.altstack = []) :
    (match parseScript (Emit.emitOpsFast ops) with
     | .ok parsed => match runOps parsed s with | .ok s' => stackTopTruthy s' | .error _ => false
     | .error _ => false) =
    (match runOps ops s with | .ok s' => stackTopTruthy s' | .error _ => false) := by
  rw [parseScript_emitOpsFast_of_compEmittableExt ops hEmit]
  exact runOps_canonOpsExt_accepts_eq_of_checkCanonMethod ops nParams hCanon s hLen hAlt

/-! ## Unconditional `[push d, OP_ROLL/OP_PICK]` Folding (`foldPushRollPick`)

`Lower.reconcileRoll` and `Stack.Rabin.rabinBodyOps` emit two-op sequences
`[.push (.bigint d), .opcode "OP_ROLL"]` and `[.push (.bigint d), .opcode "OP_PICK"]`
whose emitted bytes AND runtime execution are **unconditionally identical** to
`.roll d.toNat` and `.pick d.toNat` for every `0 ≤ d`. Folding them before
`compEmittableOpsExt` / `checkCanonMethod` preserves both `Emit.emitOpsFast` and
`runOps` with zero extra parser or canonicalization cases. -/

mutual

def foldPushRollPickOp : StackOp → StackOp
  | .ifOp thn none => .ifOp (foldPushRollPick thn) none
  | .ifOp thn (some els) => .ifOp (foldPushRollPick thn) (some (foldPushRollPick els))
  | op => op
termination_by op => sizeOf op

def foldPushRollPick : List StackOp → List StackOp
  | [] => []
  | .push (.bigint d) :: .opcode "OP_ROLL" :: rest =>
      if 0 ≤ d ∧ d ≤ 32767 then .roll d.toNat :: foldPushRollPick rest
      else .push (.bigint d) :: foldPushRollPick (.opcode "OP_ROLL" :: rest)
  | .push (.bigint d) :: .opcode "OP_PICK" :: rest =>
      if 0 ≤ d ∧ d ≤ 32767 then .pick d.toNat :: foldPushRollPick rest
      else .push (.bigint d) :: foldPushRollPick (.opcode "OP_PICK" :: rest)
  | op :: rest => foldPushRollPickOp op :: foldPushRollPick rest
termination_by ops => sizeOf ops

end

mutual

/-- Tail-recursive runtime equivalent of `foldPushRollPickOp` for stack safety
on large crypto scripts (60k–3.9M ops). -/
def foldPushRollPickOpTR : StackOp → StackOp
  | .ifOp thn none => .ifOp (foldPushRollPickTR thn []) none
  | .ifOp thn (some els) => .ifOp (foldPushRollPickTR thn []) (some (foldPushRollPickTR els []))
  | op => op
termination_by op => sizeOf op

/-- Tail-recursive runtime equivalent of `foldPushRollPick`. -/
def foldPushRollPickTR : List StackOp → List StackOp → List StackOp
  | [], acc => acc.reverse
  | .push (.bigint d) :: .opcode "OP_ROLL" :: rest, acc =>
      if 0 ≤ d ∧ d ≤ 32767 then foldPushRollPickTR rest (.roll d.toNat :: acc)
      else foldPushRollPickTR (.opcode "OP_ROLL" :: rest) (.push (.bigint d) :: acc)
  | .push (.bigint d) :: .opcode "OP_PICK" :: rest, acc =>
      if 0 ≤ d ∧ d ≤ 32767 then foldPushRollPickTR rest (.pick d.toNat :: acc)
      else foldPushRollPickTR (.opcode "OP_PICK" :: rest) (.push (.bigint d) :: acc)
  | op :: rest, acc => foldPushRollPickTR rest (foldPushRollPickOpTR op :: acc)
termination_by ops _ => sizeOf ops

end

def foldPushRollPickFast (ops : List StackOp) : List StackOp :=
  foldPushRollPickTR ops []

private theorem foldPushRollPickTR_cons_default (op : StackOp) (rest acc : List StackOp)
    (h1 : ∀ d r, op = .push (.bigint d) → rest = .opcode "OP_ROLL" :: r → False)
    (h2 : ∀ d r, op = .push (.bigint d) → rest = .opcode "OP_PICK" :: r → False) :
    foldPushRollPickTR (op :: rest) acc = foldPushRollPickTR rest (foldPushRollPickOpTR op :: acc) :=
  foldPushRollPickTR.eq_4 acc op rest h1 h2

private theorem foldPushRollPickTR_ind :
    ∀ (sz : Nat),
      (∀ (op : StackOp), sizeOf op ≤ sz → foldPushRollPickOpTR op = foldPushRollPickOp op) ∧
      (∀ (ops acc : List StackOp), sizeOf ops ≤ sz →
        foldPushRollPickTR ops acc = acc.reverse ++ foldPushRollPick ops) := by
  intro sz
  induction sz using Nat.strongRecOn with
  | ind n ih =>
      constructor
      · intro op hSz
        cases op with
        | ifOp t e =>
            cases e with
            | none =>
                have ht : sizeOf t < n := by
                  have : sizeOf t < sizeOf (StackOp.ifOp t none) := by simp_wf; omega
                  omega
                simp only [foldPushRollPickOpTR, foldPushRollPickOp, (ih (sizeOf t) ht).2 t [] (Nat.le_refl _),
                  List.reverse_nil, List.nil_append]
            | some e =>
                have ht : sizeOf t < n := by
                  have : sizeOf t < sizeOf (StackOp.ifOp t (some e)) := by simp_wf; omega
                  omega
                have he : sizeOf e < n := by
                  have : sizeOf e < sizeOf (StackOp.ifOp t (some e)) := by simp_wf; omega
                  omega
                simp only [foldPushRollPickOpTR, foldPushRollPickOp,
                  (ih (sizeOf t) ht).2 t [] (Nat.le_refl _),
                  (ih (sizeOf e) he).2 e [] (Nat.le_refl _),
                  List.reverse_nil, List.nil_append]
        | _ => simp [foldPushRollPickOpTR, foldPushRollPickOp]
      · intro ops acc hSz
        cases ops with
        | nil => simp [foldPushRollPickTR, foldPushRollPick]
        | cons op rest =>
            have hRestLt : sizeOf rest < n := by
              have : sizeOf rest < sizeOf (op :: rest) := by simp_wf; omega
              omega
            have hOpLt : sizeOf op < n := by
              have : sizeOf op < sizeOf (op :: rest) := by simp_wf; omega
              omega
            by_cases hRoll : ∃ d r, op = .push (.bigint d) ∧ rest = .opcode "OP_ROLL" :: r
            · rcases hRoll with ⟨d, r, rfl, rfl⟩
              have hRLt : sizeOf r < n := by
                have : sizeOf r < sizeOf (StackOp.push (.bigint d) :: .opcode "OP_ROLL" :: r) := by simp_wf; omega
                omega
              simp only [foldPushRollPickTR, foldPushRollPick]
              split
              · rw [(ih (sizeOf r) hRLt).2 r _ (Nat.le_refl _)]
                simp [List.reverse_cons, List.append_assoc]
              · rw [(ih (sizeOf r) hRLt).2 r _ (Nat.le_refl _)]
                simp [foldPushRollPickOpTR, foldPushRollPickOp, List.reverse_cons, List.append_assoc]
            · by_cases hPick : ∃ d r, op = .push (.bigint d) ∧ rest = .opcode "OP_PICK" :: r
              · rcases hPick with ⟨d, r, rfl, rfl⟩
                have hRLt : sizeOf r < n := by
                  have : sizeOf r < sizeOf (StackOp.push (.bigint d) :: .opcode "OP_PICK" :: r) := by simp_wf; omega
                  omega
                simp only [foldPushRollPickTR, foldPushRollPick]
                split
                · rw [(ih (sizeOf r) hRLt).2 r _ (Nat.le_refl _)]
                  simp [List.reverse_cons, List.append_assoc]
                · rw [(ih (sizeOf r) hRLt).2 r _ (Nat.le_refl _)]
                  simp [foldPushRollPickOpTR, foldPushRollPickOp, List.reverse_cons, List.append_assoc]
              · have h1 : ∀ d r, op = .push (.bigint d) → rest = .opcode "OP_ROLL" :: r → False :=
                  fun d r h1 h2 => hRoll ⟨d, r, h1, h2⟩
                have h2 : ∀ d r, op = .push (.bigint d) → rest = .opcode "OP_PICK" :: r → False :=
                  fun d r h1 h2 => hPick ⟨d, r, h1, h2⟩
                rw [foldPushRollPickTR_cons_default op rest acc h1 h2,
                    foldPushRollPick.eq_4 op rest h1 h2,
                    (ih (sizeOf op) hOpLt).1 op (Nat.le_refl _),
                    (ih (sizeOf rest) hRestLt).2 rest _ (Nat.le_refl _)]
                simp [List.reverse_cons, List.append_assoc]

theorem foldPushRollPickTR_eq (ops acc : List StackOp) :
    foldPushRollPickTR ops acc = acc.reverse ++ foldPushRollPick ops :=
  (foldPushRollPickTR_ind (sizeOf ops)).2 ops acc (Nat.le_refl _)

theorem foldPushRollPick_eq_foldPushRollPickFast :
    foldPushRollPick = foldPushRollPickFast := by
  funext ops
  unfold foldPushRollPickFast
  exact (foldPushRollPickTR_eq ops []).symm

attribute [csimp] foldPushRollPick_eq_foldPushRollPickFast

private theorem emitStackOp_push_roll_eq (d : Int) (h0 : 0 ≤ d) :
    Emit.emitStackOp (.push (.bigint d)) ++ Emit.emitStackOp (.opcode "OP_ROLL") =
    Emit.emitStackOp (.roll d.toNat) := by
  have hd : Int.ofNat d.toNat = d := by rw [Int.ofNat_eq_natCast]; exact Int.toNat_of_nonneg h0
  change Emit.encodePushBigInt d ++ ByteArray.mk #[0x7a] =
         Emit.encodePushBigInt (Int.ofNat d.toNat) ++ ByteArray.mk #[0x7a]
  rw [hd]

private theorem emitStackOp_push_pick_eq (d : Int) (h0 : 0 ≤ d) :
    Emit.emitStackOp (.push (.bigint d)) ++ Emit.emitStackOp (.opcode "OP_PICK") =
    Emit.emitStackOp (.pick d.toNat) := by
  have hd : Int.ofNat d.toNat = d := by rw [Int.ofNat_eq_natCast]; exact Int.toNat_of_nonneg h0
  change Emit.encodePushBigInt d ++ ByteArray.mk #[0x79] =
         Emit.encodePushBigInt (Int.ofNat d.toNat) ++ ByteArray.mk #[0x79]
  rw [hd]

private theorem foldPushRollPick_cons_default (op : StackOp) (rest : List StackOp)
    (h1 : ∀ d r, op = .push (.bigint d) → rest = .opcode "OP_ROLL" :: r → False)
    (h2 : ∀ d r, op = .push (.bigint d) → rest = .opcode "OP_PICK" :: r → False) :
    foldPushRollPick (op :: rest) = foldPushRollPickOp op :: foldPushRollPick rest :=
  foldPushRollPick.eq_4 op rest h1 h2

private theorem emitOps_foldPushRollPick_both :
    ∀ sz,
      (∀ op, sizeOf op ≤ sz → Emit.emitStackOp (foldPushRollPickOp op) = Emit.emitStackOp op) ∧
      (∀ ops, sizeOf ops ≤ sz → Emit.emitOps (foldPushRollPick ops) = Emit.emitOps ops) :=
  nat_strong_ind_ext fun sz ih => by
    refine ⟨?_, ?_⟩
    · intro op hLe
      cases op with
      | ifOp thn els =>
          cases els with
          | none =>
              have hLt : sizeOf thn < sz := by
                have : sizeOf thn < sizeOf (StackOp.ifOp thn none) := by simp_wf; omega
                omega
              simp only [foldPushRollPickOp, Emit.emitStackOp, (ih (sizeOf thn) hLt).2 thn (Nat.le_refl _)]
          | some eOps =>
              have hLtT : sizeOf thn < sz := by
                have : sizeOf thn < sizeOf (StackOp.ifOp thn (some eOps)) := by simp_wf; omega
                omega
              have hLtE : sizeOf eOps < sz := by
                have : sizeOf eOps < sizeOf (StackOp.ifOp thn (some eOps)) := by simp_wf; omega
                omega
              cases eOps with
              | nil =>
                  simp only [foldPushRollPickOp, foldPushRollPick, Emit.emitStackOp,
                    (ih (sizeOf thn) hLtT).2 thn (Nat.le_refl _)]
              | cons e0 es =>
                  have hEqE := (ih (sizeOf (e0 :: es)) hLtE).2 (e0 :: es) (Nat.le_refl _)
                  have hNeNil : foldPushRollPick (e0 :: es) ≠ [] := by
                    intro hEmpty
                    unfold foldPushRollPick at hEmpty
                    split at hEmpty
                    · cases ‹_ :: _ = []›
                    · split at hEmpty <;> cases hEmpty
                    · split at hEmpty <;> cases hEmpty
                    · cases hEmpty
                  cases hFold : foldPushRollPick (e0 :: es) with
                  | nil => exact absurd hFold hNeNil
                  | cons f0 fs =>
                      rw [hFold] at hEqE
                      simp only [foldPushRollPickOp, hFold, Emit.emitStackOp,
                        (ih (sizeOf thn) hLtT).2 thn (Nat.le_refl _), hEqE]
      | _ => simp [foldPushRollPickOp]
    · intro ops hLe
      cases ops with
      | nil => simp [foldPushRollPick]
      | cons op rest =>
          have hOpLt : sizeOf op < sz := by
            have : sizeOf op < sizeOf (op :: rest) := by simp_wf; omega
            omega
          have hRestLt : sizeOf rest < sz := by
            have : sizeOf rest < sizeOf (op :: rest) := by simp_wf; omega
            omega
          by_cases hRoll : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_ROLL" :: rest2
          · rcases hRoll with ⟨d, rest2, rfl, rfl⟩
            have hRest2Lt : sizeOf rest2 < sz := by
              have : sizeOf rest2 < sizeOf (StackOp.push (.bigint d) :: .opcode "OP_ROLL" :: rest2) := by
                simp_wf; omega
              omega
            rw [foldPushRollPick.eq_2]
            by_cases hRng : 0 ≤ d ∧ d ≤ 32767
            · rw [if_pos hRng]
              simp only [Emit.emitOps]
              rw [← ByteArray.append_assoc, emitStackOp_push_roll_eq d hRng.1,
                  (ih (sizeOf rest2) hRest2Lt).2 rest2 (Nat.le_refl _)]
            · rw [if_neg hRng]
              simp only [Emit.emitOps]
              rw [(ih (sizeOf (.opcode "OP_ROLL" :: rest2)) hRestLt).2 (.opcode "OP_ROLL" :: rest2) (Nat.le_refl _)]
              rfl
          · by_cases hPick : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_PICK" :: rest2
            · rcases hPick with ⟨d, rest2, rfl, rfl⟩
              have hRest2Lt : sizeOf rest2 < sz := by
                have : sizeOf rest2 < sizeOf (StackOp.push (.bigint d) :: .opcode "OP_PICK" :: rest2) := by
                  simp_wf; omega
                omega
              rw [foldPushRollPick.eq_3]
              by_cases hRng : 0 ≤ d ∧ d ≤ 32767
              · rw [if_pos hRng]
                simp only [Emit.emitOps]
                rw [← ByteArray.append_assoc, emitStackOp_push_pick_eq d hRng.1,
                    (ih (sizeOf rest2) hRest2Lt).2 rest2 (Nat.le_refl _)]
              · rw [if_neg hRng]
                simp only [Emit.emitOps]
                rw [(ih (sizeOf (.opcode "OP_PICK" :: rest2)) hRestLt).2 (.opcode "OP_PICK" :: rest2) (Nat.le_refl _)]
                rfl
            · rw [foldPushRollPick_cons_default op rest
                    (fun d r h1 h2 => hRoll ⟨d, r, h1, h2⟩)
                    (fun d r h1 h2 => hPick ⟨d, r, h1, h2⟩)]
              simp only [Emit.emitOps, (ih (sizeOf op) hOpLt).1 op (Nat.le_refl _),
                (ih (sizeOf rest) hRestLt).2 rest (Nat.le_refl _)]

theorem emitOps_foldPushRollPick (ops : List StackOp) :
    Emit.emitOps (foldPushRollPick ops) = Emit.emitOps ops :=
  (emitOps_foldPushRollPick_both (sizeOf ops)).2 ops (Nat.le_refl _)

theorem emitOpsFast_foldPushRollPick (ops : List StackOp) :
    Emit.emitOpsFast (foldPushRollPick ops) = Emit.emitOpsFast ops := by
  rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast, ← Emit.EmitFastProof.emitOps_eq_emitOpsFast]
  exact emitOps_foldPushRollPick ops

private theorem runOps_push_roll_eq (d : Int) (h0 : 0 ≤ d) (rest : List StackOp) (s : StackState) :
    runOps (.roll d.toNat :: rest) s = runOps (.push (.bigint d) :: .opcode "OP_ROLL" :: rest) s := by
  have hNotLt : ¬(d < 0) := by omega
  rw [Stack.Eval.runOps_cons_nonIf_eq (.roll d.toNat) rest s (by intro _ _ h; cases h),
      Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) (.opcode "OP_ROLL" :: rest) s (by intro _ _ h; cases h)]
  simp only [stepNonIf]
  rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_ROLL") rest (s.push (.vBigint d)) (by intro _ _ h; cases h)]
  simp only [stepNonIf]
  have hStep : runOpcode "OP_ROLL" (s.push (.vBigint d)) = applyRoll s d.toNat := by
    cases s; simp [runOpcode, StackState.push, StackState.pop?, asNonNegativeNat?, asInt?, hNotLt]
  rw [hStep]

private theorem runOps_push_pick_eq (d : Int) (h0 : 0 ≤ d) (rest : List StackOp) (s : StackState) :
    runOps (.pick d.toNat :: rest) s = runOps (.push (.bigint d) :: .opcode "OP_PICK" :: rest) s := by
  have hNotLt : ¬(d < 0) := by omega
  rw [Stack.Eval.runOps_cons_nonIf_eq (.pick d.toNat) rest s (by intro _ _ h; cases h),
      Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) (.opcode "OP_PICK" :: rest) s (by intro _ _ h; cases h)]
  simp only [stepNonIf]
  rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_PICK") rest (s.push (.vBigint d)) (by intro _ _ h; cases h)]
  simp only [stepNonIf]
  have hStep : runOpcode "OP_PICK" (s.push (.vBigint d)) = applyPick s d.toNat := by
    cases s; simp [runOpcode, StackState.push, StackState.pop?, asNonNegativeNat?, asInt?, hNotLt]
  rw [hStep]

private theorem runOps_foldPushRollPick_ind :
    ∀ sz, ∀ ops, sizeOf ops ≤ sz → ∀ s,
      runOps (foldPushRollPick ops) s = runOps ops s :=
  nat_strong_ind_ext fun sz ih ops hLe s => by
    cases ops with
    | nil => simp [foldPushRollPick]
    | cons op rest =>
        have hRestLt : sizeOf rest < sz := by
          have : sizeOf rest < sizeOf (op :: rest) := by simp_wf; omega
          omega
        by_cases hRoll : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_ROLL" :: rest2
        · rcases hRoll with ⟨d, rest2, rfl, rfl⟩
          have hRest2Lt : sizeOf rest2 < sz := by
            have : sizeOf rest2 < sizeOf (StackOp.push (.bigint d) :: .opcode "OP_ROLL" :: rest2) := by
              simp_wf; omega
            omega
          rw [foldPushRollPick.eq_2]
          by_cases hRng : 0 ≤ d ∧ d ≤ 32767
          · rw [if_pos hRng]
            rw [runOps_push_roll_eq d hRng.1,
                Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ s (by intro _ _ h; cases h),
                Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ s (by intro _ _ h; cases h)]
            cases stepNonIf (.push (.bigint d)) s with
            | error _ => rfl
            | ok s1 =>
                dsimp only
                rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_ROLL") _ s1 (by intro _ _ h; cases h),
                    Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_ROLL") _ s1 (by intro _ _ h; cases h)]
                cases stepNonIf (.opcode "OP_ROLL") s1 with
                | error _ => rfl
                | ok s2 => exact ih (sizeOf rest2) hRest2Lt rest2 (Nat.le_refl _) s2
          · rw [if_neg hRng]
            rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ s (by intro _ _ h; cases h),
                Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ s (by intro _ _ h; cases h)]
            cases stepNonIf (.push (.bigint d)) s with
            | error _ => rfl
            | ok s1 => exact ih (sizeOf (.opcode "OP_ROLL" :: rest2)) hRestLt (.opcode "OP_ROLL" :: rest2) (Nat.le_refl _) s1
        · by_cases hPick : ∃ d rest2, op = .push (.bigint d) ∧ rest = .opcode "OP_PICK" :: rest2
          · rcases hPick with ⟨d, rest2, rfl, rfl⟩
            have hRest2Lt : sizeOf rest2 < sz := by
              have : sizeOf rest2 < sizeOf (StackOp.push (.bigint d) :: .opcode "OP_PICK" :: rest2) := by
                simp_wf; omega
              omega
            rw [foldPushRollPick.eq_3]
            by_cases hRng : 0 ≤ d ∧ d ≤ 32767
            · rw [if_pos hRng]
              rw [runOps_push_pick_eq d hRng.1,
                  Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ s (by intro _ _ h; cases h),
                  Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ s (by intro _ _ h; cases h)]
              cases stepNonIf (.push (.bigint d)) s with
              | error _ => rfl
              | ok s1 =>
                  dsimp only
                  rw [Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_PICK") _ s1 (by intro _ _ h; cases h),
                      Stack.Eval.runOps_cons_nonIf_eq (.opcode "OP_PICK") _ s1 (by intro _ _ h; cases h)]
                  cases stepNonIf (.opcode "OP_PICK") s1 with
                  | error _ => rfl
                  | ok s2 => exact ih (sizeOf rest2) hRest2Lt rest2 (Nat.le_refl _) s2
            · rw [if_neg hRng]
              rw [Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ s (by intro _ _ h; cases h),
                  Stack.Eval.runOps_cons_nonIf_eq (.push (.bigint d)) _ s (by intro _ _ h; cases h)]
              cases stepNonIf (.push (.bigint d)) s with
              | error _ => rfl
              | ok s1 => exact ih (sizeOf (.opcode "OP_PICK" :: rest2)) hRestLt (.opcode "OP_PICK" :: rest2) (Nat.le_refl _) s1
          · rw [foldPushRollPick_cons_default op rest
                  (fun d r h1 h2 => hRoll ⟨d, r, h1, h2⟩)
                  (fun d r h1 h2 => hPick ⟨d, r, h1, h2⟩)]
            by_cases hIf : ∃ thn els, op = .ifOp thn els
            · rcases hIf with ⟨thn, els, rfl⟩
              have hThnLt : sizeOf thn < sz := by
                have : sizeOf thn < sizeOf (StackOp.ifOp thn els :: rest) := by simp_wf; omega
                omega
              cases els with
              | none =>
                  simp only [foldPushRollPickOp]
                  rw [runOps, runOps]
                  cases s.pop? with
                  | none => rfl
                  | some ps =>
                      rcases ps with ⟨v, s1⟩
                      dsimp only
                      cases asBool? v with
                      | none => rfl
                      | some b =>
                          cases b with
                          | false => exact ih (sizeOf rest) hRestLt rest (Nat.le_refl _) s1
                          | true =>
                              dsimp only
                              rw [ih (sizeOf thn) hThnLt thn (Nat.le_refl _) s1]
                              cases runOps thn s1 with
                              | error _ => rfl
                              | ok s2 => exact ih (sizeOf rest) hRestLt rest (Nat.le_refl _) s2
              | some eOps =>
                  have hElsLt : sizeOf eOps < sz := by
                    have : sizeOf eOps < sizeOf (StackOp.ifOp thn (some eOps) :: rest) := by simp_wf; omega
                    omega
                  simp only [foldPushRollPickOp]
                  rw [runOps, runOps]
                  cases s.pop? with
                  | none => rfl
                  | some ps =>
                      rcases ps with ⟨v, s1⟩
                      dsimp only
                      cases asBool? v with
                      | none => rfl
                      | some b =>
                          cases b with
                          | false =>
                              dsimp only
                              rw [ih (sizeOf eOps) hElsLt eOps (Nat.le_refl _) s1]
                              cases runOps eOps s1 with
                              | error _ => rfl
                              | ok s2 => exact ih (sizeOf rest) hRestLt rest (Nat.le_refl _) s2
                          | true =>
                              dsimp only
                              rw [ih (sizeOf thn) hThnLt thn (Nat.le_refl _) s1]
                              cases runOps thn s1 with
                              | error _ => rfl
                              | ok s2 => exact ih (sizeOf rest) hRestLt rest (Nat.le_refl _) s2
            · have hNotIf : ∀ t e, op ≠ .ifOp t e := fun t e h => hIf ⟨t, e, h⟩
              have hOpEq : foldPushRollPickOp op = op := by
                cases op with
                | ifOp t e => exact absurd rfl (hNotIf t e)
                | _ => simp [foldPushRollPickOp]
              rw [hOpEq, Stack.Eval.runOps_cons_nonIf_eq op _ s hNotIf,
                  Stack.Eval.runOps_cons_nonIf_eq op _ s hNotIf]
              cases stepNonIf op s with
              | error _ => rfl
              | ok s1 => exact ih (sizeOf rest) hRestLt rest (Nat.le_refl _) s1

theorem runOps_foldPushRollPick (ops : List StackOp) (s : StackState) :
    runOps (foldPushRollPick ops) s = runOps ops s :=
  runOps_foldPushRollPick_ind (sizeOf ops) ops (Nat.le_refl _) s

theorem runParsedBytes_emitOpsFast_accepts_eq_of_foldPushRollPick
    (ops : List StackOp) (nParams : Nat)
    (hEmit : compEmittableOpsExt (foldPushRollPick ops) = true)
    (hCanon : checkCanonMethod (foldPushRollPick ops) nParams = true)
    (s : StackState) (hLen : s.stack.length = nParams) (hAlt : s.altstack = []) :
    (match parseScript (Emit.emitOpsFast ops) with
     | .ok parsed => match runOps parsed s with | .ok s' => stackTopTruthy s' | .error _ => false
     | .error _ => false) =
    (match runOps ops s with | .ok s' => stackTopTruthy s' | .error _ => false) := by
  rw [← emitOpsFast_foldPushRollPick ops, ← runOps_foldPushRollPick ops s]
  exact runParsedBytes_emitOpsFast_accepts_eq_of_checkCanonMethod
    (foldPushRollPick ops) nParams hEmit hCanon s hLen hAlt

end CompSim
end RunarVerification.Stack
