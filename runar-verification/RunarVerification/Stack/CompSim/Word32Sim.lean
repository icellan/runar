import RunarVerification.Stack.Lower
import RunarVerification.Stack.Blake3
import RunarVerification.Stack.Sim
import RunarVerification.Crypto.HashBackend
import RunarVerification.Crypto.WotsPlusSpec

/-!
# Compositional Simulation — Shared 32-bit Word Operational Lemmas (`Word32Sim`)

Zero-axiom, zero-`sorry`, zero-`native_decide` operational simulation lemmas for
the 4-byte little-endian / big-endian `UInt32` word primitives shared by
SHA-256 (`Stack.Lower.sha*`) and BLAKE3 (`Stack.Blake3.b3*`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace Word32Sim

open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.Sim
open RunarVerification.Stack.Blake3
open RunarVerification.Stack.Lower
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Crypto.HashBackend (u32ToLE u32ToBE leU32At beU32At rotr32 u64ToBE)

/-! ## Helper: `ByteArray` equality & extraction -/

theorem ba_toList_length (b : ByteArray) : b.toList.length = b.size :=
  RunarVerification.Crypto.WotsPlusSpec.toList_length b

theorem ba_toList_append (a b : ByteArray) : (a ++ b).toList = a.toList ++ b.toList :=
  RunarVerification.Crypto.WotsPlusSpec.toList_append a b

theorem ba_toList_mk (xs : List UInt8) : (ByteArray.mk xs.toArray).toList = xs := by
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]

theorem ba_size_mk (xs : List UInt8) : (ByteArray.mk xs.toArray).size = xs.length := by
  rw [← ba_toList_length, ba_toList_mk]

theorem byteArray_eq_of_toList_eq {a b : ByteArray} (h : a.toList = b.toList) : a = b := by
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList,
      RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList] at h
  cases a; cases b
  exact ByteArray.ext (Array.ext' h)

theorem ba_toList_extract (b : ByteArray) (lo hi : Nat) :
    (b.extract lo hi).toList = (b.toList.drop lo).take (hi - lo) := by
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList,
      RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  have hdata : (b.extract lo hi).data = b.data.extract lo (lo + (hi - lo)) := by
    unfold ByteArray.extract ByteArray.copySlice
    change #[].extract 0 0 ++ b.data.extract lo (lo + (hi - lo)) ++ #[].extract _ = _
    simp
  rw [hdata, Array.toList_extract]
  unfold List.extract
  rw [Nat.add_sub_cancel_left]

theorem ba_size_extract (b : ByteArray) (lo hi : Nat) (hHi : hi ≤ b.size) (hLo : lo ≤ hi) :
    (b.extract lo hi).size = hi - lo := by
  rw [← ba_toList_length, ba_toList_extract, List.length_take, List.length_drop, ba_toList_length]
  omega

theorem u32ToLE_size (w : UInt32) : (u32ToLE w).size = 4 := rfl
theorem u32ToBE_size (w : UInt32) : (u32ToBE w).size = 4 := rfl

theorem u32ToLE_bytes_eq (w : UInt32) : ByteArray.mk (u32ToLEBytes w) = u32ToLE w := rfl
theorem b3PushU32LE_eq (w : UInt32) : b3PushU32LE w = .push (.bytes (u32ToLE w)) := rfl
theorem shaPushU32LE_eq (w : UInt32) : shaPushU32LE w = .push (.bytes (u32ToLE w)) := rfl

private theorem ba_getElem?_toList_eq_get! (b : ByteArray) (i : Nat) (hi : i < b.size) :
    b.toList[i]? = some (b.get! i) := by
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  have hi' : i < b.data.size := hi
  rw [List.getElem?_eq_getElem (by simpa using hi')]
  congr 1
  show b.data.toList[i]'hi' = b.data[i]!
  rw [getElem!_pos b.data i hi', Array.getElem_toList hi']

private theorem uint8_ofNat_toNat (n : Nat) : (UInt8.ofNat n).toNat = n % 256 :=
  BitVec.toNat_ofNat n 8

private theorem uint32_ofNat_toNat (n : Nat) : (UInt32.ofNat n).toNat = n % 2 ^ 32 :=
  BitVec.toNat_ofNat n 32

private theorem nat_toUInt32_toNat (n : Nat) : n.toUInt32.toNat = n % 2 ^ 32 :=
  BitVec.toNat_ofNat n 32

private theorem ba_size_array (a : Array UInt8) : (ByteArray.mk a).size = a.size := rfl

private theorem list_exists_concat_of_ne_nil {α : Type _} :
    ∀ (l : List α), l ≠ [] → ∃ init last, l = init ++ [last]
  | [], h => absurd rfl h
  | [x], _ => ⟨[], x, rfl⟩
  | x :: y :: rest, _ => by
      obtain ⟨init, last, h⟩ := list_exists_concat_of_ne_nil (y :: rest) (by simp)
      exact ⟨x :: init, last, by simp [h]⟩

theorem byteArray_extract_4 (bs : ByteArray) (i : Nat) (hi : i + 4 ≤ bs.size) :
    bs.extract i (i + 4) =
      ByteArray.mk #[bs.get! i, bs.get! (i + 1), bs.get! (i + 2), bs.get! (i + 3)] := by
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_extract]
  have hRhs : (ByteArray.mk #[bs.get! i, bs.get! (i + 1), bs.get! (i + 2), bs.get! (i + 3)]).toList =
      [bs.get! i, bs.get! (i + 1), bs.get! (i + 2), bs.get! (i + 3)] :=
    RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList _
  rw [hRhs]
  have hSub : i + 4 - i = 4 := by omega
  rw [hSub]
  apply List.ext_getElem?
  intro j
  rcases j with _ | _ | _ | _ | j'
  · rw [List.getElem?_take_of_lt (by omega), List.getElem?_drop, Nat.add_zero]
    exact ba_getElem?_toList_eq_get! bs i (by omega)
  · rw [List.getElem?_take_of_lt (by omega), List.getElem?_drop]
    exact ba_getElem?_toList_eq_get! bs (i + 1) (by omega)
  · rw [List.getElem?_take_of_lt (by omega), List.getElem?_drop]
    exact ba_getElem?_toList_eq_get! bs (i + 2) (by omega)
  · rw [List.getElem?_take_of_lt (by omega), List.getElem?_drop]
    exact ba_getElem?_toList_eq_get! bs (i + 3) (by omega)
  · rw [List.getElem?_eq_none (by simp; omega), List.getElem?_eq_none (by simp)]

/-! ## Pure kernel `UInt8` / `UInt32` bit-level algebra (zero `bv_decide`) -/

theorem uint32_xor_comm (a b : UInt32) : a ^^^ b = b ^^^ a := by
  apply UInt32.eq_of_toBitVec_eq; exact BitVec.xor_comm a.toBitVec b.toBitVec

theorem uint32_and_comm (a b : UInt32) : a &&& b = b &&& a := by
  apply UInt32.eq_of_toBitVec_eq; exact BitVec.and_comm a.toBitVec b.toBitVec

theorem uint32_add_comm (a b : UInt32) : a + b = b + a := by
  apply UInt32.eq_of_toBitVec_eq; exact BitVec.add_comm a.toBitVec b.toBitVec

theorem uint32_add_assoc (a b c : UInt32) : a + b + c = a + (b + c) := by
  apply UInt32.eq_of_toBitVec_eq; exact BitVec.add_assoc a.toBitVec b.toBitVec c.toBitVec

/-- Helper: bit `i` (`i < 8`) of `((w >>> s) &&& 0xff).toUInt8` is bit `s.toNat + i` of `w`. -/
private theorem byte_getLsbD_u32 (w s : UInt32) (hs : s.toNat < 32) (i : Nat) (hi : i < 8) :
    (((w >>> s) &&& 0xff).toUInt8).toBitVec.getLsbD i =
      w.toBitVec.getLsbD (s.toNat + i) := by
  have hEq : (((w >>> s) &&& 0xff).toUInt8).toBitVec =
      ((w.toBitVec >>> s.toNat) &&& 0xff#32).setWidth 8 := by
    change ((w.toBitVec >>> (s.toNat % 32)) &&& 255#32).setWidth 8 = _
    rw [Nat.mod_eq_of_lt hs]
  rw [hEq, BitVec.getLsbD_setWidth]
  simp only [hi, decide_true, Bool.true_and, BitVec.getLsbD_and, BitVec.getLsbD_ushiftRight]
  have hMask : (0xff#32 : BitVec 32).getLsbD i = true := by
    rcases i with _ | _ | _ | _ | _ | _ | _ | _ | i' <;> first | rfl | omega
  rw [hMask, Bool.and_true]

private theorem byte_getLsbD_u32_0 (w : UInt32) (i : Nat) (hi : i < 8) :
    ((w &&& 0xff).toUInt8).toBitVec.getLsbD i = w.toBitVec.getLsbD i := by
  have h := byte_getLsbD_u32 w 0 (by decide) i hi
  have hSh0 : w >>> (0 : UInt32) = w := by
    apply UInt32.eq_of_toBitVec_eq; simp
  simpa [hSh0] using h

private theorem u8_toUInt32_shift_getLsbD (b : UInt8) (s : UInt32) (hs : s.toNat < 32)
    (i : Nat) (hi : i < 32) :
    (b.toUInt32 <<< s).toBitVec.getLsbD i =
      (decide (s.toNat ≤ i) && decide (i - s.toNat < 8) && b.toBitVec.getLsbD (i - s.toNat)) := by
  have hEq : (b.toUInt32 <<< s).toBitVec = (b.toBitVec.setWidth 32) <<< s.toNat := by
    change (b.toBitVec.setWidth 32) <<< (s.toNat % 32) = _
    rw [Nat.mod_eq_of_lt hs]
  rw [hEq, BitVec.getLsbD_shiftLeft]
  simp only [hi, decide_true, Bool.true_and, BitVec.getLsbD_setWidth]
  by_cases hsi : s.toNat ≤ i
  · have hNotLt : ¬ (i < s.toNat) := by omega
    have hSubLt32 : i - s.toNat < 32 := by omega
    simp only [hsi, hNotLt, hSubLt32, decide_true, decide_false, Bool.not_false, Bool.true_and]
    by_cases h8 : i - s.toNat < 8
    · simp [h8]
    · have hFalse : b.toBitVec.getLsbD (i - s.toNat) = false := BitVec.getLsbD_of_ge _ _ (by omega)
      simp [h8, hFalse]
  · have hLt : i < s.toNat := by omega
    simp [hLt, hsi]

private theorem u8_toUInt32_getLsbD (b : UInt8) (i : Nat) (hi : i < 32) :
    b.toUInt32.toBitVec.getLsbD i = (decide (i < 8) && b.toBitVec.getLsbD i) := by
  have h := u8_toUInt32_shift_getLsbD b 0 (by decide) i hi
  have hSh0 : b.toUInt32 <<< (0 : UInt32) = b.toUInt32 := by
    apply UInt32.eq_of_toBitVec_eq; simp
  simpa [hSh0] using h

private theorem uint32_le_bytes_roundtrip (b0 b1 b2 b3 : UInt8) :
    let w : UInt32 := b0.toUInt32 ||| (b1.toUInt32 <<< 8) ||| (b2.toUInt32 <<< 16) ||| (b3.toUInt32 <<< 24)
    u32ToLE w = ByteArray.mk #[b0, b1, b2, b3] := by
  intro w
  have h8 : (8 : UInt32).toNat = 8 := rfl
  have h16 : (16 : UInt32).toNat = 16 := rfl
  have h24 : (24 : UInt32).toNat = 24 := rfl
  unfold u32ToLE
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_mk, ba_toList_mk]
  simp only [List.cons.injEq, and_true]
  refine ⟨?_, ?_, ?_, ?_⟩
  · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    rw [byte_getLsbD_u32_0 w i hi]
    simp only [w, UInt32.toBitVec_or, BitVec.getLsbD_or]
    rw [u8_toUInt32_getLsbD b0 i (by omega),
        u8_toUInt32_shift_getLsbD b1 8 (by decide) i (by omega),
        u8_toUInt32_shift_getLsbD b2 16 (by decide) i (by omega),
        u8_toUInt32_shift_getLsbD b3 24 (by decide) i (by omega), h8, h16, h24]
    simp [hi, show ¬ (8 ≤ i) by omega, show ¬ (16 ≤ i) by omega, show ¬ (24 ≤ i) by omega]
  · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    rw [byte_getLsbD_u32 w 8 (by decide) i hi, h8]
    simp only [w, UInt32.toBitVec_or, BitVec.getLsbD_or]
    rw [u8_toUInt32_getLsbD b0 (8 + i) (by omega),
        u8_toUInt32_shift_getLsbD b1 8 (by decide) (8 + i) (by omega),
        u8_toUInt32_shift_getLsbD b2 16 (by decide) (8 + i) (by omega),
        u8_toUInt32_shift_getLsbD b3 24 (by decide) (8 + i) (by omega), h8, h16, h24]
    simp [hi, show ¬ (8 + i < 8) by omega, show ¬ (16 ≤ 8 + i) by omega, show ¬ (24 ≤ 8 + i) by omega]
  · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    rw [byte_getLsbD_u32 w 16 (by decide) i hi, h16]
    simp only [w, UInt32.toBitVec_or, BitVec.getLsbD_or]
    rw [u8_toUInt32_getLsbD b0 (16 + i) (by omega),
        u8_toUInt32_shift_getLsbD b1 8 (by decide) (16 + i) (by omega),
        u8_toUInt32_shift_getLsbD b2 16 (by decide) (16 + i) (by omega),
        u8_toUInt32_shift_getLsbD b3 24 (by decide) (16 + i) (by omega), h8, h16, h24]
    simp [hi, show ¬ (16 + i < 8) by omega, show ¬ (16 + i - 8 < 8) by omega, show ¬ (24 ≤ 16 + i) by omega]
  · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    rw [byte_getLsbD_u32 w 24 (by decide) i hi, h24]
    simp only [w, UInt32.toBitVec_or, BitVec.getLsbD_or]
    rw [u8_toUInt32_getLsbD b0 (24 + i) (by omega),
        u8_toUInt32_shift_getLsbD b1 8 (by decide) (24 + i) (by omega),
        u8_toUInt32_shift_getLsbD b2 16 (by decide) (24 + i) (by omega),
        u8_toUInt32_shift_getLsbD b3 24 (by decide) (24 + i) (by omega), h8, h16, h24]
    simp [hi, show ¬ (24 + i < 8) by omega, show ¬ (24 + i - 8 < 8) by omega, show ¬ (24 + i - 16 < 8) by omega]

private theorem uint32_be_bytes_roundtrip (b0 b1 b2 b3 : UInt8) :
    let w : UInt32 := (b0.toUInt32 <<< 24) ||| (b1.toUInt32 <<< 16) ||| (b2.toUInt32 <<< 8) ||| b3.toUInt32
    u32ToBE w = ByteArray.mk #[b0, b1, b2, b3] := by
  intro w
  have hwEq : w = b3.toUInt32 ||| (b2.toUInt32 <<< 8) ||| (b1.toUInt32 <<< 16) ||| (b0.toUInt32 <<< 24) := by
    apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
    simp only [w, UInt32.toBitVec_or, BitVec.getLsbD_or]
    cases (b0.toUInt32 <<< 24).toBitVec.getLsbD i <;>
    cases (b1.toUInt32 <<< 16).toBitVec.getLsbD i <;>
    cases (b2.toUInt32 <<< 8).toBitVec.getLsbD i <;>
    cases b3.toUInt32.toBitVec.getLsbD i <;> rfl
  have hLE := uint32_le_bytes_roundtrip b3 b2 b1 b0
  rw [← hwEq] at hLE
  unfold u32ToLE at hLE
  have hBytes := congrArg ByteArray.toList hLE
  rw [ba_toList_mk, ba_toList_mk] at hBytes
  simp only [List.cons.injEq, and_true] at hBytes
  obtain ⟨h3, h2, h1, h0⟩ := hBytes
  unfold u32ToBE
  rw [h0, h1, h2, h3]

theorem u32ToLE_leU32At_eq_extract (bs : ByteArray) (i : Nat) (hi : i + 4 ≤ bs.size) :
    u32ToLE (leU32At bs i) = bs.extract i (i + 4) := by
  rw [byteArray_extract_4 bs i hi]
  unfold leU32At
  have h0 : i < bs.size := by omega
  have h1 : i + 1 < bs.size := by omega
  have h2 : i + 2 < bs.size := by omega
  have h3 : i + 3 < bs.size := by omega
  simp only [h0, h1, h2, h3, ↓reduceIte]
  exact uint32_le_bytes_roundtrip (bs.get! i) (bs.get! (i + 1)) (bs.get! (i + 2)) (bs.get! (i + 3))

theorem u32ToBE_beU32At_eq_extract (bs : ByteArray) (i : Nat) (hi : i + 4 ≤ bs.size) :
    u32ToBE (beU32At bs i) = bs.extract i (i + 4) := by
  rw [byteArray_extract_4 bs i hi]
  unfold beU32At
  have h0 : i < bs.size := by omega
  have h1 : i + 1 < bs.size := by omega
  have h2 : i + 2 < bs.size := by omega
  have h3 : i + 3 < bs.size := by omega
  simp only [h0, h1, h2, h3, ↓reduceIte]
  exact uint32_be_bytes_roundtrip (bs.get! i) (bs.get! (i + 1)) (bs.get! (i + 2)) (bs.get! (i + 3))

/-! ## Bitwise operations on 4-byte LE / BE `UInt32` words -/

private theorem byte_xor_u32 (a b s : UInt32) (hs : s.toNat < 32) :
    ((a >>> s) &&& 0xff).toUInt8 ^^^ ((b >>> s) &&& 0xff).toUInt8 =
      (((a ^^^ b) >>> s) &&& 0xff).toUInt8 := by
  apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  simp only [UInt8.toBitVec_xor, BitVec.getLsbD_xor, byte_getLsbD_u32 _ s hs i hi,
    UInt32.toBitVec_xor]

private theorem byte_xor_u32_0 (a b : UInt32) :
    (a &&& 0xff).toUInt8 ^^^ (b &&& 0xff).toUInt8 = ((a ^^^ b) &&& 0xff).toUInt8 := by
  apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  simp only [UInt8.toBitVec_xor, BitVec.getLsbD_xor, byte_getLsbD_u32_0 _ i hi,
    UInt32.toBitVec_xor]

private theorem byte_and_u32 (a b s : UInt32) (hs : s.toNat < 32) :
    ((a >>> s) &&& 0xff).toUInt8 &&& ((b >>> s) &&& 0xff).toUInt8 =
      (((a &&& b) >>> s) &&& 0xff).toUInt8 := by
  apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  simp only [UInt8.toBitVec_and, BitVec.getLsbD_and, byte_getLsbD_u32 _ s hs i hi,
    UInt32.toBitVec_and]

private theorem byte_and_u32_0 (a b : UInt32) :
    (a &&& 0xff).toUInt8 &&& (b &&& 0xff).toUInt8 = ((a &&& b) &&& 0xff).toUInt8 := by
  apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  simp only [UInt8.toBitVec_and, BitVec.getLsbD_and, byte_getLsbD_u32_0 _ i hi,
    UInt32.toBitVec_and]

private theorem byte_or_u32 (a b s : UInt32) (hs : s.toNat < 32) :
    ((a >>> s) &&& 0xff).toUInt8 ||| ((b >>> s) &&& 0xff).toUInt8 =
      (((a ||| b) >>> s) &&& 0xff).toUInt8 := by
  apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  simp only [UInt8.toBitVec_or, BitVec.getLsbD_or, byte_getLsbD_u32 _ s hs i hi,
    UInt32.toBitVec_or]

private theorem byte_or_u32_0 (a b : UInt32) :
    (a &&& 0xff).toUInt8 ||| (b &&& 0xff).toUInt8 = ((a ||| b) &&& 0xff).toUInt8 := by
  apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  simp only [UInt8.toBitVec_or, BitVec.getLsbD_or, byte_getLsbD_u32_0 _ i hi,
    UInt32.toBitVec_or]

private theorem byte_not_u32 (a s : UInt32) (hs : s.toNat + 8 ≤ 32) :
    ~~~ ((a >>> s) &&& 0xff).toUInt8 = (((~~~ a) >>> s) &&& 0xff).toUInt8 := by
  apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  simp only [UInt8.toBitVec_not, BitVec.getLsbD_not, byte_getLsbD_u32 _ s (by omega) i hi,
    UInt32.toBitVec_not, hi, decide_true, Bool.true_and, show s.toNat + i < 32 by omega]

private theorem byte_not_u32_0 (a : UInt32) :
    ~~~ (a &&& 0xff).toUInt8 = ((~~~ a) &&& 0xff).toUInt8 := by
  apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  simp only [UInt8.toBitVec_not, BitVec.getLsbD_not, byte_getLsbD_u32_0 _ i hi,
    UInt32.toBitVec_not, hi, decide_true, Bool.true_and, show i < 32 by omega]

theorem zipBytesWith?_xor_u32LE (a b : UInt32) :
    zipBytesWith? (· ^^^ ·) (u32ToLE a) (u32ToLE b) = some (u32ToLE (a ^^^ b)) := by
  unfold zipBytesWith? u32ToLE
  rw [ba_size_mk, ba_size_mk]
  simp only [List.length_cons, List.length_nil, ne_eq, not_true_eq_false, ↓reduceIte,
    ba_toList_mk, List.zipWith_cons_cons, List.zipWith_nil_left, Option.some.injEq]
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_mk, ba_toList_mk]
  simp only [List.cons.injEq, and_true]
  exact ⟨byte_xor_u32_0 a b, byte_xor_u32 a b 8 (by decide),
         byte_xor_u32 a b 16 (by decide), byte_xor_u32 a b 24 (by decide)⟩

theorem zipBytesWith?_and_u32LE (a b : UInt32) :
    zipBytesWith? (· &&& ·) (u32ToLE a) (u32ToLE b) = some (u32ToLE (a &&& b)) := by
  unfold zipBytesWith? u32ToLE
  rw [ba_size_mk, ba_size_mk]
  simp only [List.length_cons, List.length_nil, ne_eq, not_true_eq_false, ↓reduceIte,
    ba_toList_mk, List.zipWith_cons_cons, List.zipWith_nil_left, Option.some.injEq]
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_mk, ba_toList_mk]
  simp only [List.cons.injEq, and_true]
  exact ⟨byte_and_u32_0 a b, byte_and_u32 a b 8 (by decide),
         byte_and_u32 a b 16 (by decide), byte_and_u32 a b 24 (by decide)⟩

theorem zipBytesWith?_or_u32LE (a b : UInt32) :
    zipBytesWith? (· ||| ·) (u32ToLE a) (u32ToLE b) = some (u32ToLE (a ||| b)) := by
  unfold zipBytesWith? u32ToLE
  rw [ba_size_mk, ba_size_mk]
  simp only [List.length_cons, List.length_nil, ne_eq, not_true_eq_false, ↓reduceIte,
    ba_toList_mk, List.zipWith_cons_cons, List.zipWith_nil_left, Option.some.injEq]
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_mk, ba_toList_mk]
  simp only [List.cons.injEq, and_true]
  exact ⟨byte_or_u32_0 a b, byte_or_u32 a b 8 (by decide),
         byte_or_u32 a b 16 (by decide), byte_or_u32 a b 24 (by decide)⟩

theorem invertBytes_u32LE (a : UInt32) :
    invertBytes (u32ToLE a) = u32ToLE (~~~ a) := by
  unfold invertBytes u32ToLE
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_mk, ba_toList_mk, ba_toList_mk]
  simp only [List.map_cons, List.map_nil, List.cons.injEq, and_true]
  exact ⟨byte_not_u32_0 a, byte_not_u32 a 8 (by decide),
         byte_not_u32 a 16 (by decide), byte_not_u32 a 24 (by decide)⟩

theorem zipBytesWith?_xor_u32BE (a b : UInt32) :
    zipBytesWith? (· ^^^ ·) (u32ToBE a) (u32ToBE b) = some (u32ToBE (a ^^^ b)) := by
  unfold zipBytesWith? u32ToBE
  rw [ba_size_mk, ba_size_mk]
  simp only [List.length_cons, List.length_nil, ne_eq, not_true_eq_false, ↓reduceIte,
    ba_toList_mk, List.zipWith_cons_cons, List.zipWith_nil_left, Option.some.injEq]
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_mk, ba_toList_mk]
  simp only [List.cons.injEq, and_true]
  exact ⟨byte_xor_u32 a b 24 (by decide), byte_xor_u32 a b 16 (by decide),
         byte_xor_u32 a b 8 (by decide), byte_xor_u32_0 a b⟩

theorem zipBytesWith?_or_u32BE (a b : UInt32) :
    zipBytesWith? (· ||| ·) (u32ToBE a) (u32ToBE b) = some (u32ToBE (a ||| b)) := by
  unfold zipBytesWith? u32ToBE
  rw [ba_size_mk, ba_size_mk]
  simp only [List.length_cons, List.length_nil, ne_eq, not_true_eq_false, ↓reduceIte,
    ba_toList_mk, List.zipWith_cons_cons, List.zipWith_nil_left, Option.some.injEq]
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_mk, ba_toList_mk]
  simp only [List.cons.injEq, and_true]
  exact ⟨byte_or_u32 a b 24 (by decide), byte_or_u32 a b 16 (by decide),
         byte_or_u32 a b 8 (by decide), byte_or_u32_0 a b⟩

theorem runOpcode_XOR_u32LE (s : StackState) (a b : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE b) :: .vBytes (u32ToLE a) :: rest) :
    runOpcode "OP_XOR" s = .ok { s with stack := .vBytes (u32ToLE (a ^^^ b)) :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp only [runOpcode, liftBytesNumBinChecked, popN, StackState.pop?, asBytesNum?, asBytes?,
    bitwiseBytes, zipBytesWith?_xor_u32LE, StackState.push]

theorem runOpcode_AND_u32LE (s : StackState) (a b : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE b) :: .vBytes (u32ToLE a) :: rest) :
    runOpcode "OP_AND" s = .ok { s with stack := .vBytes (u32ToLE (a &&& b)) :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp only [runOpcode, liftBytesNumBinChecked, popN, StackState.pop?, asBytesNum?, asBytes?,
    bitwiseBytes, zipBytesWith?_and_u32LE, StackState.push]

theorem runOpcode_OR_u32LE (s : StackState) (a b : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE b) :: .vBytes (u32ToLE a) :: rest) :
    runOpcode "OP_OR" s = .ok { s with stack := .vBytes (u32ToLE (a ||| b)) :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp only [runOpcode, liftBytesNumBinChecked, popN, StackState.pop?, asBytesNum?, asBytes?,
    bitwiseBytes, zipBytesWith?_or_u32LE, StackState.push]

theorem runOpcode_INVERT_u32LE (s : StackState) (a : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE a) :: rest) :
    runOpcode "OP_INVERT" s = .ok { s with stack := .vBytes (u32ToLE (~~~ a)) :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp only [runOpcode, liftBytesNumUnary, StackState.pop?, asBytesNum?, asBytes?,
    invertBytes_u32LE, StackState.push]

theorem runOpcode_XOR_u32BE (s : StackState) (a b : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToBE b) :: .vBytes (u32ToBE a) :: rest) :
    runOpcode "OP_XOR" s = .ok { s with stack := .vBytes (u32ToBE (a ^^^ b)) :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp only [runOpcode, liftBytesNumBinChecked, popN, StackState.pop?, asBytesNum?, asBytes?,
    bitwiseBytes, zipBytesWith?_xor_u32BE, StackState.push]

theorem runOpcode_OR_u32BE (s : StackState) (a b : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToBE b) :: .vBytes (u32ToBE a) :: rest) :
    runOpcode "OP_OR" s = .ok { s with stack := .vBytes (u32ToBE (a ||| b)) :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp only [runOpcode, liftBytesNumBinChecked, popN, StackState.pop?, asBytesNum?, asBytes?,
    bitwiseBytes, zipBytesWith?_or_u32BE, StackState.push]

/-! ## Byte reversal (`b3ReverseBytes4` = `shaReverseBytes4`) -/

theorem shaReverseBytes4_eq_b3 : shaReverseBytes4 = b3ReverseBytes4 := rfl
theorem shaLe2Num_eq_b3 : shaLe2Num = b3Le2Num := rfl
theorem shaNum2Le_eq_b3 : shaNum2Le = b3Num2Le := rfl
theorem shaRotrBE_eq_b3 (n : Nat) : shaRotrBE n = b3RotrBE n := rfl
theorem shaAdd32_eq_b3 : shaAdd32 = b3Add32 := rfl
theorem shaAddNAux_eq_b3 : ∀ n, shaAddNAux n = b3AddNAux n
  | 0 => rfl
  | n + 1 => by simp [shaAddNAux, b3AddNAux, shaLe2Num_eq_b3, shaAddNAux_eq_b3 n]; rfl

theorem shaAddN_eq_b3 (n : Nat) : shaAddN n = b3AddN n := by
  unfold shaAddN b3AddN; split <;> simp [shaLe2Num_eq_b3, shaNum2Le_eq_b3, shaAddNAux_eq_b3]

theorem shaSplit4N_eq_b3 : ∀ n, shaSplit4N n = b3Split4N n
  | 0 => rfl
  | n + 1 => by simp [shaSplit4N, b3Split4N, shaPushI, b3PushI, shaOpc, b3Opc, shaSplit4N_eq_b3 n]

private theorem asNonNegativeNatNum?_1 : asNonNegativeNatNum? (.vBigint 1) = some 1 := rfl
private theorem asNonNegativeNatNum?_2 : asNonNegativeNatNum? (.vBigint 2) = some 2 := rfl
private theorem asNonNegativeNatNum?_4 : asNonNegativeNatNum? (.vBigint 4) = some 4 := rfl

private theorem byteArray_mk4_extract (b0 b1 b2 b3 : UInt8) :
    (ByteArray.mk #[b0, b1, b2, b3]).extract 0 1 = ByteArray.mk #[b0] ∧
    (ByteArray.mk #[b0, b1, b2, b3]).extract 1 4 = ByteArray.mk #[b1, b2, b3] ∧
    (ByteArray.mk #[b1, b2, b3]).extract 0 1 = ByteArray.mk #[b1] ∧
    (ByteArray.mk #[b1, b2, b3]).extract 1 3 = ByteArray.mk #[b2, b3] ∧
    (ByteArray.mk #[b2, b3]).extract 0 1 = ByteArray.mk #[b2] ∧
    (ByteArray.mk #[b2, b3]).extract 1 2 = ByteArray.mk #[b3] := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> apply byteArray_eq_of_toList_eq <;>
    rw [ba_toList_extract, ba_toList_mk, ba_toList_mk] <;> rfl

theorem byteArray_cat_bytes (a b : List UInt8) :
    ByteArray.mk a.toArray ++ ByteArray.mk b.toArray = ByteArray.mk (a ++ b).toArray := by
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_append, ba_toList_mk, ba_toList_mk, ba_toList_mk]

private theorem ba_size_4 (b0 b1 b2 b3 : UInt8) : (ByteArray.mk #[b0, b1, b2, b3]).size = 4 := rfl
private theorem ba_size_3 (b0 b1 b2 : UInt8) : (ByteArray.mk #[b0, b1, b2]).size = 3 := rfl
private theorem ba_size_2 (b0 b1 : UInt8) : (ByteArray.mk #[b0, b1]).size = 2 := rfl

theorem runOps_reverseBytes4_bytes (s : StackState) (b0 b1 b2 b3 : UInt8) (rest : List Value)
    (hStk : s.stack = .vBytes (ByteArray.mk #[b0, b1, b2, b3]) :: rest) :
    runOps b3ReverseBytes4 s =
      .ok { s with stack := .vBytes (ByteArray.mk #[b3, b2, b1, b0]) :: rest } := by
  cases s; simp only at hStk; subst hStk
  obtain ⟨e1, e2, e3, e4, e5, e6⟩ := byteArray_mk4_extract b0 b1 b2 b3
  simp only [b3ReverseBytes4, b3PushI, b3Opc, runOps, stepNonIf, runOpcode, popN, StackState.pop?,
    StackState.push, asBytesNum?, asBytes?, asNonNegativeNatNum?_1, applySwap, liftBytesBin,
    ba_size_4, show ¬ (1 > 4) by decide, ↓reduceIte, e1, e2,
    ba_size_3, show ¬ (1 > 3) by decide, e3, e4,
    ba_size_2, show ¬ (1 > 2) by decide, e5, e6,
    byteArray_cat_bytes, List.cons_append, List.nil_append]

theorem runOps_reverseBytes4_le2be (s : StackState) (w : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE w) :: rest) :
    runOps b3ReverseBytes4 s = .ok { s with stack := .vBytes (u32ToBE w) :: rest } :=
  runOps_reverseBytes4_bytes s _ _ _ _ rest hStk

theorem runOps_reverseBytes4_be2le (s : StackState) (w : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToBE w) :: rest) :
    runOps b3ReverseBytes4 s = .ok { s with stack := .vBytes (u32ToLE w) :: rest } :=
  runOps_reverseBytes4_bytes s _ _ _ _ rest hStk

/-! ## `le2Num` and `num2Le` -/

private theorem u32_byte0_toNat (w : UInt32) : (w &&& 0xff).toUInt8.toNat = w.toNat % 256 := by
  rw [UInt32.toNat_toUInt8, UInt32.toNat_and]
  have hff : (0xff : UInt32).toNat = 2 ^ 8 - 1 := rfl
  rw [hff, Nat.and_two_pow_sub_one_eq_mod, Nat.mod_mod]

private theorem u32_byte_toNat (w s : UInt32) (hs : s.toNat < 32) :
    ((w >>> s) &&& 0xff).toUInt8.toNat = (w.toNat / 2 ^ s.toNat) % 256 := by
  rw [u32_byte0_toNat, UInt32.toNat_shiftRight, Nat.mod_eq_of_lt hs, Nat.shiftRight_eq_div_pow]

theorem decodeMinimalLE_u32ToLE_zero (w : UInt32) :
    decodeMinimalLE (u32ToLE w ++ ByteArray.mk #[0x00]) = Int.ofNat w.toNat := by
  unfold u32ToLE
  rw [byteArray_cat_bytes]
  simp only [decodeMinimalLE, ba_toList_mk, List.cons_append, List.nil_append,
    List.reverse_cons, List.reverse_nil]
  change Int.ofNat (decodeMagnitudeLE
    [ (w &&& 0xff).toUInt8
    , ((w >>> 8) &&& 0xff).toUInt8
    , ((w >>> 16) &&& 0xff).toUInt8
    , ((w >>> 24) &&& 0xff).toUInt8
    , 0 ]) = Int.ofNat w.toNat
  congr 1
  simp only [decodeMagnitudeLE]
  have hw : w.toNat < 2 ^ 32 := w.toBitVec.isLt
  rw [u32_byte0_toNat w, u32_byte_toNat w 8 (by decide),
      u32_byte_toNat w 16 (by decide), u32_byte_toNat w 24 (by decide)]
  change w.toNat % 256 + 256 * ((w.toNat / 256) % 256 +
    256 * ((w.toNat / 65536) % 256 + 256 * ((w.toNat / 16777216) % 256 + 256 * (0 + 256 * 0)))) = w.toNat
  omega

theorem runOps_le2Num (s : StackState) (w : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE w) :: rest) :
    runOps b3Le2Num s = .ok { s with stack := .vBigint (Int.ofNat w.toNat) :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp only [b3Le2Num, b3Opc, runOps, stepNonIf, runOpcode, liftBytesBin, popN, StackState.pop?,
    StackState.push, asBytesNum?, asBytes?, decodeMinimalLE_u32ToLE_zero]

/-! ### General `num2binEncode?` for unsigned `Nat` fitting in `k` signed bytes -/

/-- `k`-byte unsigned little-endian encoding of `n : Nat`. -/
def encodeLEList : Nat → Nat → List UInt8
  | 0, _     => []
  | k + 1, n => UInt8.ofNat (n % 256) :: encodeLEList k (n / 256)

theorem encodeLEList_length (k n : Nat) : (encodeLEList k n).length = k := by
  induction k generalizing n with
  | zero => rfl
  | succ k ih => simp [encodeLEList, ih]

theorem encodeLEList_zero (k : Nat) : encodeLEList k 0 = List.replicate k (0 : UInt8) := by
  induction k with
  | zero => rfl
  | succ k ih => simp [encodeLEList, List.replicate_succ, ih]

private theorem absToBytesLE_zero : absToBytesLE 0 = [] := by
  unfold absToBytesLE; simp

private theorem absToBytesLE_step (n : Nat) (hNe : n ≠ 0) :
    absToBytesLE n = UInt8.ofNat (n % 256) :: absToBytesLE (n / 256) := by
  conv => lhs; unfold absToBytesLE
  simp only [hNe, ↓reduceDIte, Nat.shiftRight_eq_div_pow]
  have hPow : (2 : Nat) ^ 8 = 256 := rfl
  rw [hPow]
  congr 1
  apply UInt8.toNat_inj.mp
  rw [uint8_ofNat_toNat, uint8_ofNat_toNat]
  have hff : (255 : Nat) = 2 ^ 8 - 1 := rfl
  rw [hff, Nat.and_two_pow_sub_one_eq_mod, Nat.mod_mod]

private theorem absToBytesLE_eq_encodeLEList :
    ∀ (k n : Nat), n > 0 → n < 256 ^ k →
      ∃ pad : Nat, absToBytesLE n ++ List.replicate pad (0 : UInt8) = encodeLEList k n
  | 0, n, hPos, hLt => by simp at hLt; omega
  | k + 1, n, hPos, hLt => by
      have hNe : n ≠ 0 := by omega
      rw [absToBytesLE_step n hNe]
      by_cases hDiv : n / 256 = 0
      · refine ⟨k, ?_⟩
        rw [encodeLEList, hDiv, absToBytesLE_zero, encodeLEList_zero]
        simp
      · have hDivPos : n / 256 > 0 := by omega
        have hDivLt : n / 256 < 256 ^ k := by
          have : 256 ^ (k + 1) = 256 * 256 ^ k := by rw [Nat.pow_succ, Nat.mul_comm]
          omega
        obtain ⟨pad, hPad⟩ := absToBytesLE_eq_encodeLEList k (n / 256) hDivPos hDivLt
        refine ⟨pad, ?_⟩
        simp only [encodeLEList, List.cons_append, hPad]

private theorem absToBytesLE_nonempty (n : Nat) (hPos : n > 0) : absToBytesLE n ≠ [] := by
  rw [absToBytesLE_step n (by omega)]; simp

private theorem absToBytesLE_last_lt_128 :
    ∀ (k n : Nat) (hPos : n > 0), n < 128 * 256 ^ k →
      (absToBytesLE n).length ≤ k + 1 ∧
      ((absToBytesLE n).length = k + 1 →
        ((absToBytesLE n).getLast (absToBytesLE_nonempty n hPos)).toNat < 128)
  | 0, n, hPos, hLt => by
      have hDiv : n / 256 = 0 := by omega
      have hEq : absToBytesLE n = [UInt8.ofNat (n % 256)] := by
        rw [absToBytesLE_step n (by omega), hDiv, absToBytesLE_zero]
      refine ⟨by simp [hEq], fun _ => ?_⟩
      have hLast : (absToBytesLE n).getLast (absToBytesLE_nonempty n hPos) = UInt8.ofNat (n % 256) := by
        simp [hEq]
      rw [hLast, uint8_ofNat_toNat]
      omega
  | k + 1, n, hPos, hLt => by
      have hNe : n ≠ 0 := by omega
      by_cases hDiv : n / 256 = 0
      · have hEq : absToBytesLE n = [UInt8.ofNat (n % 256)] := by
          rw [absToBytesLE_step n hNe, hDiv, absToBytesLE_zero]
        refine ⟨by simp [hEq], fun hLen => by simp [hEq] at hLen⟩
      · have hDivPos : n / 256 > 0 := by omega
        have hDivLt : n / 256 < 128 * 256 ^ k := by
          have : 256 ^ (k + 1) = 256 * 256 ^ k := by rw [Nat.pow_succ, Nat.mul_comm]
          omega
        have hStep : absToBytesLE n = UInt8.ofNat (n % 256) :: absToBytesLE (n / 256) :=
          absToBytesLE_step n hNe
        obtain ⟨hL, hLast⟩ := absToBytesLE_last_lt_128 k (n / 256) hDivPos hDivLt
        refine ⟨by rw [hStep]; simp; omega, fun hLen => ?_⟩
        have hLen' : (absToBytesLE (n / 256)).length = k + 1 := by rw [hStep] at hLen; simp at hLen; omega
        have hGL : (absToBytesLE n).getLast (absToBytesLE_nonempty n hPos) =
            (absToBytesLE (n / 256)).getLast (absToBytesLE_nonempty (n / 256) hDivPos) := by
          simp only [hStep, List.getLast_cons (absToBytesLE_nonempty (n / 256) hDivPos)]
        rw [hGL]
        exact hLast hLen'

private theorem uint8_and_7f_of_lt_128 (b : UInt8) (h : b.toNat < 128) : b &&& 0x7f = b := by
  apply UInt8.toNat_inj.mp
  rw [UInt8.toNat_and]
  have h7f : (0x7f : UInt8).toNat = 2 ^ 7 - 1 := rfl
  rw [h7f, Nat.and_two_pow_sub_one_eq_mod]
  exact Nat.mod_eq_of_lt h

private theorem uint8_and_80_eq_zero_iff (b : UInt8) :
    (b &&& 0x80 = 0) ↔ b.toNat < 128 := by
  have hb : b.toNat < 256 := b.toBitVec.isLt
  constructor
  · intro h
    have hBit : b.toBitVec.getLsbD 7 = false := by
      have h7 := congrArg (fun x : UInt8 => x.toBitVec.getLsbD 7) h
      simpa [UInt8.toBitVec_and, BitVec.getLsbD_and] using h7
    rw [BitVec.getLsbD_eq_getElem (by omega : 7 < 8), BitVec.getElem_eq_testBit_toNat,
        Nat.testBit_eq_decide_div_mod_eq] at hBit
    have hMod : (b.toNat / 2 ^ 7) % 2 = 0 := by simpa using hBit
    omega
  · intro h
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    simp only [UInt8.toBitVec_and, BitVec.getLsbD_and]
    rcases i with _ | _ | _ | _ | _ | _ | _ | _ | i'
    · simp
    · simp
    · simp
    · simp
    · simp
    · simp
    · simp
    · have h7 : b.toBitVec[7] = false := by
        rw [BitVec.getElem_eq_testBit_toNat, Nat.testBit_eq_decide_div_mod_eq]
        have : b.toNat / 2 ^ 7 = 0 := by omega
        simp [this]
      simp [h7]
    · omega

private theorem uint8_or_80_ne_zero (b : UInt8) : (b &&& 0x7f ||| 0x80) ≠ (0x00 : UInt8) := by
  intro h
  have h7 := congrArg (fun x : UInt8 => x.toBitVec.getLsbD 7) h
  simp [UInt8.toBitVec_or] at h7

private theorem encodeMinimalLE_ofNat_small (k n : Nat) (hPos : n > 0) (hLt : n < 128 * 256 ^ k) :
    (encodeMinimalLE (Int.ofNat n)).size ≤ k + 1 ∧
    (encodeMinimalLE (Int.ofNat n)).toList ≠ [] ∧
    (∃ pad : Nat,
      (encodeMinimalLE (Int.ofNat n)).toList ++ List.replicate pad (0 : UInt8) =
        encodeLEList (k + 1) n) ∧
    (∀ hNe, ((encodeMinimalLE (Int.ofNat n)).toList.getLast hNe).toNat < 128) := by
  have hNe0 : (Int.ofNat n) ≠ 0 := Int.ofNat_ne_zero.mpr (by omega)
  have hNotNeg : ¬ ((Int.ofNat n) < 0) := Int.not_lt.mpr (Int.natCast_nonneg n)
  have hAbs : (Int.ofNat n).natAbs = n := rfl
  obtain ⟨hLen, hLastLt⟩ := absToBytesLE_last_lt_128 k n hPos hLt
  obtain ⟨pad0, hPad0⟩ := absToBytesLE_eq_encodeLEList (k + 1) n hPos (by
    have : 256 ^ (k + 1) = 256 * 256 ^ k := by rw [Nat.pow_succ, Nat.mul_comm]
    omega)
  have hNonEmpty := absToBytesLE_nonempty n hPos
  obtain ⟨init, last, hDecomp⟩ := list_exists_concat_of_ne_nil _ hNonEmpty
  have hRev : (absToBytesLE n).reverse = last :: init.reverse := by
    rw [hDecomp, List.reverse_append, List.reverse_singleton, List.singleton_append]
  have hGetLast : (absToBytesLE n).getLast hNonEmpty = last := by
    simp [hDecomp]
  unfold encodeMinimalLE
  simp only [hNe0, ↓reduceIte, hAbs, hNotNeg, hRev]
  by_cases hZero : (last &&& 0x80) = 0
  · have hEqEnc : (if (last &&& 0x80) ≠ 0 then
        ByteArray.mk ((init.reverse.reverse ++ [last, 0x00]).toArray)
      else ByteArray.mk (absToBytesLE n).toArray) = ByteArray.mk (absToBytesLE n).toArray := by
      simp [hZero]
    simp only [hEqEnc, ba_size_mk, ba_toList_mk]
    have hLastLt128 : last.toNat < 128 := (uint8_and_80_eq_zero_iff last).mp hZero
    refine ⟨hLen, hNonEmpty, ⟨pad0, hPad0⟩, fun _ => by rw [hGetLast]; exact hLastLt128⟩
  · have hEqEnc : (if (last &&& 0x80) ≠ 0 then
        ByteArray.mk ((init.reverse.reverse ++ [last, 0x00]).toArray)
      else ByteArray.mk (absToBytesLE n).toArray) = ByteArray.mk ((init ++ [last, 0x00]).toArray) := by
      simp [hZero]
    have hLastGe128 : last.toNat ≥ 128 := by
      cases Nat.lt_or_ge last.toNat 128 with
      | inl hLt128 => exact absurd ((uint8_and_80_eq_zero_iff last).mpr hLt128) hZero
      | inr hGe128 => exact hGe128
    have hLenLt : (absToBytesLE n).length < k + 1 := by
      cases Nat.lt_or_ge (absToBytesLE n).length (k + 1) with
      | inl h => exact h
      | inr hGe =>
          have hEq : (absToBytesLE n).length = k + 1 := by omega
          have := hLastLt hEq
          rw [hGetLast] at this; omega
    have hPadPos : pad0 ≥ 1 := by
      have hL := congrArg List.length hPad0
      simp [encodeLEList_length] at hL; omega
    simp only [hEqEnc, ba_size_mk, ba_toList_mk]
    have hEqOrig : init ++ [last] = absToBytesLE n := hDecomp.symm
    refine ⟨?_, by simp, ⟨pad0 - 1, ?_⟩, fun _ => by simp⟩
    · have hIL : init.length + 1 = (absToBytesLE n).length := by
        simpa [List.length_append] using congrArg List.length hEqOrig
      simp only [List.length_append, List.length_cons, List.length_nil]
      omega
    · have hRep : List.replicate pad0 (0 : UInt8) = (0 : UInt8) :: List.replicate (pad0 - 1) (0 : UInt8) := by
        cases pad0 with | zero => omega | succ p => simp [List.replicate_succ]
      rw [← hPad0, hRep, ← hEqOrig]
      simp [List.append_assoc]

/-- Exact `num2binEncode?` for any non-negative `n < 128 * 256^k` into `k + 1` bytes. -/
theorem num2binEncode?_ofNat_eq (k n : Nat) (hLt : n < 128 * 256 ^ k) :
    num2binEncode? (Int.ofNat n) (k + 1) = some (ByteArray.mk (encodeLEList (k + 1) n).toArray) := by
  by_cases h0 : n = 0
  · subst h0
    have hZ0 : (Int.ofNat 0) = 0 := rfl
    simp only [num2binEncode?, hZ0, ↓reduceIte, padToSize, ByteArray.size_empty, Nat.sub_zero,
      encodeLEList_zero, Option.some.injEq]
    apply byteArray_eq_of_toList_eq
    rw [ba_toList_append, ba_toList_mk, ba_toList_mk]
    have hEmp : ByteArray.empty.data.toList = [] := rfl
    rw [hEmp, List.nil_append]
  · have hPos : n > 0 := by omega
    obtain ⟨hSize, hNonEmpty, ⟨pad, hPad⟩, hLastLt⟩ := encodeMinimalLE_ofNat_small k n hPos hLt
    have hNe0 : (Int.ofNat n) ≠ 0 := Int.ofNat_ne_zero.mpr (by omega)
    have hNotGt : ¬ ((encodeMinimalLE (Int.ofNat n)).size > k + 1) := by omega
    have hNotNeg : ¬ ((Int.ofNat n) < 0) := Int.not_lt.mpr (Int.natCast_nonneg n)
    obtain ⟨body, last, hDecomp⟩ := list_exists_concat_of_ne_nil _ hNonEmpty
    have hRev : (encodeMinimalLE (Int.ofNat n)).toList.reverse = last :: body.reverse := by
      rw [hDecomp, List.reverse_append, List.reverse_singleton, List.singleton_append]
    have hLastLt128 : last.toNat < 128 := by
      have h1 := hLastLt hNonEmpty
      have h2 : (encodeMinimalLE (Int.ofNat n)).toList.getLast hNonEmpty = last := by
        simp only [hDecomp, List.getLast_concat]
      rw [h2] at h1
      exact h1
    have hStrip : last &&& 0x7f = last := uint8_and_7f_of_lt_128 last hLastLt128
    have hPadEq : pad = (k + 1) - (encodeMinimalLE (Int.ofNat n)).size := by
      have hL := congrArg List.length hPad
      rw [List.length_append, ba_toList_length, List.length_replicate, encodeLEList_length] at hL
      omega
    unfold num2binEncode?
    simp only [hNe0, ↓reduceIte, hNotGt, hNotNeg, hRev, List.reverse_reverse, hStrip]
    by_cases hPad0 : k + 1 - (encodeMinimalLE (Int.ofNat n)).size = 0
    · simp only [hPad0, ↓reduceIte, Option.some.injEq]
      apply byteArray_eq_of_toList_eq
      rw [ba_toList_mk, ba_toList_mk]
      rw [← hDecomp, ← hPad, hPadEq, hPad0, List.replicate_zero, List.append_nil]
    · simp only [hPad0, ↓reduceIte, Option.some.injEq]
      apply byteArray_eq_of_toList_eq
      rw [ba_toList_mk, ba_toList_mk]
      have hDropLast : (List.replicate (k + 1 - (encodeMinimalLE (Int.ofNat n)).size) (0 : UInt8)).dropLast ++ [(0 : UInt8)] =
          List.replicate (k + 1 - (encodeMinimalLE (Int.ofNat n)).size) (0 : UInt8) := by
        generalize hM : k + 1 - (encodeMinimalLE (Int.ofNat n)).size = m at hPad0 ⊢
        cases m with
        | zero => exact absurd rfl hPad0
        | succ m' => rw [List.replicate_succ', List.dropLast_concat]
      rw [List.append_assoc, List.append_assoc, hDropLast, ← List.append_assoc, ← hDecomp, ← hPadEq, hPad]

/-- Specialize `num2binEncode?_ofNat_eq` to `k = 4` (5-byte signed output for `n < 2^39`). -/
theorem num2binEncode?_5_ofNat (n : Nat) (hn : n < 2 ^ 39) :
    num2binEncode? (Int.ofNat n) 5 =
      some (u32ToLE (UInt32.ofNat n) ++ ByteArray.mk #[UInt8.ofNat ((n / 2 ^ 32) % 256)]) := by
  have hEq := num2binEncode?_ofNat_eq 4 n (by omega)
  rw [hEq]
  congr 1
  unfold u32ToLE
  rw [byteArray_cat_bytes]
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_mk, ba_toList_mk]
  simp only [encodeLEList, List.cons_append, List.nil_append, List.cons.injEq, and_true]
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · apply UInt8.toNat_inj.mp; rw [u32_byte0_toNat, uint8_ofNat_toNat, uint32_ofNat_toNat]; omega
  · apply UInt8.toNat_inj.mp; rw [u32_byte_toNat _ 8 (by decide), uint8_ofNat_toNat, uint32_ofNat_toNat]; change _ = (n % 2 ^ 32 / 256) % 256; omega
  · apply UInt8.toNat_inj.mp; rw [u32_byte_toNat _ 16 (by decide), uint8_ofNat_toNat, uint32_ofNat_toNat]; change _ = (n % 2 ^ 32 / 65536) % 256; omega
  · apply UInt8.toNat_inj.mp; rw [u32_byte_toNat _ 24 (by decide), uint8_ofNat_toNat, uint32_ofNat_toNat]; change _ = (n % 2 ^ 32 / 16777216) % 256; omega
  · apply UInt8.toNat_inj.mp; rw [uint8_ofNat_toNat, uint8_ofNat_toNat]; omega

/-- Specialize `num2binEncode?_ofNat_eq` to `k = 3` (4-byte signed output for `n < 2^31`). -/
theorem num2binEncode?_4_ofNat (n : Nat) (hn : n < 2 ^ 31) :
    num2binEncode? (Int.ofNat n) 4 = some (u32ToLE (UInt32.ofNat n)) := by
  have hEq := num2binEncode?_ofNat_eq 3 n (by omega)
  rw [hEq]
  congr 1
  unfold u32ToLE
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_mk, ba_toList_mk]
  simp only [encodeLEList, List.cons.injEq, and_true]
  refine ⟨?_, ?_, ?_, ?_⟩
  · apply UInt8.toNat_inj.mp; rw [u32_byte0_toNat, uint8_ofNat_toNat, uint32_ofNat_toNat]; omega
  · apply UInt8.toNat_inj.mp; rw [u32_byte_toNat _ 8 (by decide), uint8_ofNat_toNat, uint32_ofNat_toNat]; change _ = (n % 2 ^ 32 / 256) % 256; omega
  · apply UInt8.toNat_inj.mp; rw [u32_byte_toNat _ 16 (by decide), uint8_ofNat_toNat, uint32_ofNat_toNat]; change _ = (n % 2 ^ 32 / 65536) % 256; omega
  · apply UInt8.toNat_inj.mp; rw [u32_byte_toNat _ 24 (by decide), uint8_ofNat_toNat, uint32_ofNat_toNat]; change _ = (n % 2 ^ 32 / 16777216) % 256; omega

/-- Specialize `num2binEncode?_ofNat_eq` to `k = 8` (9-byte signed output for `n < 2^64`). -/
theorem num2binEncode?_9_u64 (n : Nat) (hn : n < 2 ^ 64) :
    num2binEncode? (Int.ofNat n) 9 =
      some (u32ToLE (UInt32.ofNat n) ++ u32ToLE (UInt32.ofNat (n / 2 ^ 32)) ++ ByteArray.mk #[0x00]) := by
  have hEq := num2binEncode?_ofNat_eq 8 n (by omega)
  rw [hEq]
  congr 1
  unfold u32ToLE
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_append, ba_toList_append, ba_toList_mk, ba_toList_mk, ba_toList_mk, ba_toList_mk]
  simp only [encodeLEList, List.cons_append, List.nil_append, List.cons.injEq, and_true]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · apply UInt8.toNat_inj.mp; rw [u32_byte0_toNat, uint8_ofNat_toNat, uint32_ofNat_toNat]; omega
  · apply UInt8.toNat_inj.mp; rw [u32_byte_toNat _ 8 (by decide), uint8_ofNat_toNat, uint32_ofNat_toNat]; change _ = (n % 2 ^ 32 / 256) % 256; omega
  · apply UInt8.toNat_inj.mp; rw [u32_byte_toNat _ 16 (by decide), uint8_ofNat_toNat, uint32_ofNat_toNat]; change _ = (n % 2 ^ 32 / 65536) % 256; omega
  · apply UInt8.toNat_inj.mp; rw [u32_byte_toNat _ 24 (by decide), uint8_ofNat_toNat, uint32_ofNat_toNat]; change _ = (n % 2 ^ 32 / 16777216) % 256; omega
  · apply UInt8.toNat_inj.mp; rw [u32_byte0_toNat, uint8_ofNat_toNat, uint32_ofNat_toNat]; omega
  · apply UInt8.toNat_inj.mp; rw [u32_byte_toNat _ 8 (by decide), uint8_ofNat_toNat, uint32_ofNat_toNat]; change _ = ((n / 2 ^ 32) % 2 ^ 32 / 256) % 256; omega
  · apply UInt8.toNat_inj.mp; rw [u32_byte_toNat _ 16 (by decide), uint8_ofNat_toNat, uint32_ofNat_toNat]; change _ = ((n / 2 ^ 32) % 2 ^ 32 / 65536) % 256; omega
  · apply UInt8.toNat_inj.mp; rw [u32_byte_toNat _ 24 (by decide), uint8_ofNat_toNat, uint32_ofNat_toNat]; change _ = ((n / 2 ^ 32) % 2 ^ 32 / 16777216) % 256; omega
  · apply UInt8.toNat_inj.mp; rw [uint8_ofNat_toNat]; have h0 : (0 : UInt8).toNat = 0 := rfl; rw [h0]; omega

private theorem byteArray_mk_append_singleton_extract_last (xs : List UInt8) (b : UInt8)
    (hLen : xs.length = 8) :
    (ByteArray.mk (xs ++ [b]).toArray).extract 8 (ByteArray.mk (xs ++ [b]).toArray).size =
      ByteArray.mk #[b] := by
  have hSz : (ByteArray.mk (xs ++ [b]).toArray).size = 9 := by
    rw [ba_size_mk, List.length_append, hLen]; rfl
  rw [hSz]
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_extract, ba_toList_mk, ba_toList_mk]
  rw [List.drop_append_of_le_length (by omega : 8 ≤ xs.length), ← hLen, List.drop_length, hLen]
  simp

/-- If `n < 0 ∨ n ≥ 2^64`, then either `num2binEncode? n 9 = none` or the 9th byte is `≠ 0x00`. -/
theorem num2binEncode?_9_outOfRange (n : Int) (hOut : ¬ (0 ≤ n ∧ n < 2 ^ 64)) :
    ∀ bs, num2binEncode? n 9 = some bs → bs.extract 8 bs.size ≠ ByteArray.mk #[0x00] := by
  intro bs hEnc hEq
  by_cases hNeg : n < 0
  · have hNe0 : n ≠ 0 := by omega
    unfold num2binEncode? at hEnc
    simp only [hNe0, ↓reduceIte, hNeg] at hEnc
    split at hEnc
    · cases hEnc
    · rename_i hNotGt9
      cases hRev : (encodeMinimalLE n).toList.reverse with
      | nil => simp [hRev] at hEnc
      | cons last revBody =>
          simp only [hRev] at hEnc
          have hRevLen : (encodeMinimalLE n).size = revBody.length + 1 := by
            have := congrArg List.length hRev
            simp [ba_toList_length] at this
            omega
          split at hEnc
          · rename_i hPad0
            simp only [Option.some.injEq] at hEnc
            subst hEnc
            have hRL : revBody.reverse.length = 8 := by simp; omega
            rw [byteArray_mk_append_singleton_extract_last revBody.reverse (last &&& 0x7f ||| 0x80) hRL] at hEq
            have hByte := congrArg (fun b => b.get! 0) hEq
            exact uint8_or_80_ne_zero last hByte
          · rename_i hPadNe0
            simp only [Option.some.injEq] at hEnc
            subst hEnc
            have hLeadLen : (revBody.reverse ++ [last &&& 0x7f] ++
                (List.replicate (9 - (encodeMinimalLE n).size) (0 : UInt8)).dropLast).length = 8 := by
              simp only [List.length_append, List.length_cons, List.length_nil,
                List.length_dropLast, List.length_replicate, List.length_reverse]
              omega
            rw [byteArray_mk_append_singleton_extract_last _ 0x80 hLeadLen] at hEq
            have hByte := congrArg (fun b => b.get! 0) hEq
            exact absurd hByte (by decide)
  · have hGe : n ≥ 2 ^ 64 := by omega
    have hnEq : n = Int.ofNat n.toNat := by rw [Int.ofNat_eq_natCast]; omega
    rw [hnEq] at hEnc
    by_cases hLt71 : n.toNat < 128 * 256 ^ 8
    · rw [num2binEncode?_ofNat_eq 8 n.toNat hLt71] at hEnc
      simp only [Option.some.injEq] at hEnc
      subst hEnc
      have hSz : (ByteArray.mk (encodeLEList 9 n.toNat).toArray).size = 9 := by
        rw [ba_size_mk, encodeLEList_length]
      have hExt : (ByteArray.mk (encodeLEList 9 n.toNat).toArray).extract 8 9 =
          ByteArray.mk #[UInt8.ofNat ((n.toNat / 2 ^ 64) % 256)] := by
        apply byteArray_eq_of_toList_eq
        rw [ba_toList_extract, ba_toList_mk, ba_toList_mk]
        simp only [encodeLEList, List.drop_succ_cons, List.drop_zero,
          List.take_succ_cons, List.take_zero, List.cons.injEq, and_true]
        apply UInt8.toNat_inj.mp; rw [uint8_ofNat_toNat, uint8_ofNat_toNat]; omega
      rw [hSz, hExt] at hEq
      have hListEq := congrArg ByteArray.toList hEq
      rw [ba_toList_mk, ba_toList_mk] at hListEq
      simp only [List.cons.injEq, and_true] at hListEq
      have hNatEq := congrArg UInt8.toNat hListEq
      rw [uint8_ofNat_toNat] at hNatEq
      have hZeroNat : (0 : UInt8).toNat = 0 := rfl
      rw [hZeroNat] at hNatEq
      omega
    · have hGe71 : n.toNat ≥ 128 * 256 ^ 8 := by omega
      have hAbsLen : ∀ (k m : Nat), m ≥ 256 ^ k → (absToBytesLE m).length ≥ k + 1 := by
        intro k
        induction k with
        | zero => intro m hm; rw [absToBytesLE_step m (by omega)]; simp
        | succ k ih =>
            intro m hm
            have hNe : m ≠ 0 := by
              have : 256 ^ (k + 1) ≥ 1 := Nat.one_le_pow _ _ (by omega)
              omega
            rw [absToBytesLE_step m hNe, List.length_cons]
            have hDiv : m / 256 ≥ 256 ^ k := by
              have : 256 ^ (k + 1) = 256 * 256 ^ k := by rw [Nat.pow_succ, Nat.mul_comm]
              omega
            have := ih (m / 256) hDiv
            omega
      have hNe0 : (Int.ofNat n.toNat) ≠ 0 := Int.ofNat_ne_zero.mpr (by omega)
      have hNotNegNat : ¬ ((Int.ofNat n.toNat) < 0) := Int.not_lt.mpr (Int.natCast_nonneg n.toNat)
      have hEncGt9 : (encodeMinimalLE (Int.ofNat n.toNat)).size > 9 := by
        by_cases hGe72 : n.toNat ≥ 256 ^ 9
        · have hL := hAbsLen 9 n.toNat hGe72
          unfold encodeMinimalLE
          simp only [hNe0, ↓reduceIte, hNotNegNat]
          have hAbsEq : (Int.ofNat n.toNat).natAbs = n.toNat := rfl
          rw [hAbsEq]
          cases hR : (absToBytesLE n.toNat).reverse with
          | nil =>
              have hZero : (absToBytesLE n.toNat).length = 0 := by
                simpa [List.length_reverse] using congrArg List.length hR
              omega
          | cons last revBody =>
              dsimp only
              have hRL := congrArg List.length hR; simp at hRL
              by_cases hZ : (last &&& 0x80) = 0
              · have hIf : (if (last &&& 0x80) ≠ 0 then
                    ByteArray.mk ((revBody.reverse ++ [last, 0x00]).toArray)
                  else ByteArray.mk (absToBytesLE n.toNat).toArray) =
                    ByteArray.mk (absToBytesLE n.toNat).toArray := by simp [hZ]
                rw [hIf, ba_size_mk]; omega
              · have hIf : (if (last &&& 0x80) ≠ 0 then
                    ByteArray.mk ((revBody.reverse ++ [last, 0x00]).toArray)
                  else ByteArray.mk (absToBytesLE n.toNat).toArray) =
                    ByteArray.mk ((revBody.reverse ++ [last, 0x00]).toArray) := by simp [hZ]
                rw [hIf, ba_size_mk, List.length_append, List.length_reverse]; simp; omega
        · have hToNatPos : n.toNat > 0 := by omega
          have hToNatLt : n.toNat < 256 ^ 9 := by omega
          have hL := hAbsLen 8 n.toNat (by omega)
          obtain ⟨pad0, hPad0⟩ := absToBytesLE_eq_encodeLEList 9 n.toNat hToNatPos hToNatLt
          have hLenLe9 : (absToBytesLE n.toNat).length ≤ 9 := by
            have := congrArg List.length hPad0; simp [encodeLEList_length] at this; omega
          have hLenEq9 : (absToBytesLE n.toNat).length = 9 := by omega
          have hPadEq0 : pad0 = 0 := by
            have := congrArg List.length hPad0; simp [encodeLEList_length, hLenEq9] at this; omega
          rw [hPadEq0, List.replicate_zero, List.append_nil] at hPad0
          unfold encodeMinimalLE
          simp only [hNe0, ↓reduceIte, hNotNegNat]
          have hAbsEq : (Int.ofNat n.toNat).natAbs = n.toNat := rfl
          rw [hAbsEq]
          have hRevHead : (absToBytesLE n.toNat).reverse.head? =
              some (UInt8.ofNat ((n.toNat / 2 ^ 64) % 256)) := by
            rw [hPad0]
            simp only [encodeLEList, List.reverse_cons, List.reverse_nil, List.nil_append,
              List.cons_append, List.head?_cons, Option.some.injEq]
            congr 1
            omega
          cases hR : (absToBytesLE n.toNat).reverse with
          | nil => rw [hR] at hRevHead; cases hRevHead
          | cons last revBody =>
              dsimp only
              rw [hR] at hRevHead; simp only [List.head?_cons, Option.some.injEq] at hRevHead
              subst hRevHead
              have hHigh : (UInt8.ofNat ((n.toNat / 2 ^ 64) % 256) &&& 0x80) ≠ 0 := by
                intro hZ
                have hLt := (uint8_and_80_eq_zero_iff _).mp hZ
                rw [uint8_ofNat_toNat] at hLt; omega
              have hRL := congrArg List.length hR; simp [hLenEq9] at hRL
              have hIf : (if (UInt8.ofNat ((n.toNat / 2 ^ 64) % 256) &&& 0x80) ≠ 0 then
                  ByteArray.mk ((revBody.reverse ++ [UInt8.ofNat ((n.toNat / 2 ^ 64) % 256), 0x00]).toArray)
                else ByteArray.mk (absToBytesLE n.toNat).toArray) =
                  ByteArray.mk ((revBody.reverse ++ [UInt8.ofNat ((n.toNat / 2 ^ 64) % 256), 0x00]).toArray) := by
                simp [hHigh]
              rw [hIf, ba_size_mk, List.length_append, List.length_reverse]; simp; omega
      unfold num2binEncode? at hEnc
      simp only [hNe0, ↓reduceIte, hEncGt9] at hEnc
      cases hEnc

theorem byteArray_append_extract_left (a b : ByteArray) :
    (a ++ b).extract 0 a.size = a := by
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_extract, ba_toList_append]
  simp [ba_toList_length]

theorem byteArray_append_extract_right (a b : ByteArray) :
    (a ++ b).extract a.size (a ++ b).size = b := by
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_extract, ba_toList_append]
  have hSub : (a ++ b).size - a.size = b.size := by rw [ByteArray.size_append]; omega
  rw [hSub, ← ba_toList_length a, List.drop_left, ← ba_toList_length b, List.take_length]

theorem runOps_num2Le (s : StackState) (n : Nat) (hn : n < 2 ^ 39) (rest : List Value)
    (hStk : s.stack = .vBigint (Int.ofNat n) :: rest) :
    runOps b3Num2Le s = .ok { s with stack := .vBytes (u32ToLE (UInt32.ofNat n)) :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp only [b3Num2Le, b3PushI, b3Opc, runOps, stepNonIf, runOpcode, popN, StackState.pop?,
    StackState.push, asNum?, asInt?, asBytesNum?, asBytes?]
  have h5 : ¬ ((5 : Int) < 0) := by decide
  have h5Nat : (5 : Int).toNat = 5 := rfl
  simp only [h5, ↓reduceIte, h5Nat, num2binEncode?_5_ofNat n hn, asNonNegativeNatNum?_4]
  simp only [ByteArray.size_append, u32ToLE_size, ba_size_mk, List.length_cons, List.length_nil,
    show ¬ (4 > 4 + 1) by decide, ↓reduceIte, applyDrop]
  have hL : (u32ToLE (UInt32.ofNat n) ++ ByteArray.mk #[UInt8.ofNat ((n / 2 ^ 32) % 256)]).extract 0 4 =
      u32ToLE (UInt32.ofNat n) := byteArray_append_extract_left _ _
  rw [hL]

/-! ## Modular 32-bit addition (`b3Add32`, `b3AddN 3`, `b3AddN 4`, `b3AddN 5`) -/

private theorem uint32_ofNat_add (a b : UInt32) :
    UInt32.ofNat (a.toNat + b.toNat) = a + b := by
  apply UInt32.eq_of_toBitVec_eq
  simp [UInt32.toBitVec_add]

theorem runOps_add32 (s : StackState) (a b : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE b) :: .vBytes (u32ToLE a) :: rest) :
    runOps b3Add32 s = .ok { s with stack := .vBytes (u32ToLE (a + b)) :: rest } := by
  unfold b3Add32
  rw [Stack.Sim.runOps_append, Stack.Sim.runOps_append, Stack.Sim.runOps_append, Stack.Sim.runOps_append]
  rw [runOps_le2Num s b (.vBytes (u32ToLE a) :: rest) hStk]
  dsimp only
  have hSwap : runOps [.swap] { s with stack := .vBigint (Int.ofNat b.toNat) :: .vBytes (u32ToLE a) :: rest } =
      .ok { s with stack := .vBytes (u32ToLE a) :: .vBigint (Int.ofNat b.toNat) :: rest } := by
    simp [runOps, stepNonIf, applySwap]
  rw [hSwap]
  dsimp only
  rw [runOps_le2Num _ a (.vBigint (Int.ofNat b.toNat) :: rest) rfl]
  dsimp only
  have hAdd : runOps [b3Opc "OP_ADD"]
      { s with stack := .vBigint (Int.ofNat a.toNat) :: .vBigint (Int.ofNat b.toNat) :: rest } =
      .ok { s with stack := .vBigint (Int.ofNat (b.toNat + a.toNat)) :: rest } := by
    simp [b3Opc, runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?,
      StackState.push, asNum?, asInt?]
  rw [hAdd]
  dsimp only
  have hLt : b.toNat + a.toNat < 2 ^ 39 := by
    have ha : a.toNat < 2 ^ 32 := a.toBitVec.isLt
    have hb : b.toNat < 2 ^ 32 := b.toBitVec.isLt
    omega
  rw [runOps_num2Le _ (b.toNat + a.toNat) hLt rest rfl]
  rw [Nat.add_comm, uint32_ofNat_add]

private theorem runOps_addNAux_step (s : StackState) (acc : Nat) (w : UInt32) (rest : List Value)
    (hStk : s.stack = .vBigint (Int.ofNat acc) :: .vBytes (u32ToLE w) :: rest) :
    runOps ([.swap] ++ b3Le2Num ++ [b3Opc "OP_ADD"]) s =
      .ok { s with stack := .vBigint (Int.ofNat (acc + w.toNat)) :: rest } := by
  cases s with | mk st alt out pr pre =>
  simp only at hStk; subst hStk
  rw [Stack.Sim.runOps_append, Stack.Sim.runOps_append]
  have hSwap : runOps [.swap] { stack := .vBigint (Int.ofNat acc) :: .vBytes (u32ToLE w) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } =
      .ok { stack := .vBytes (u32ToLE w) :: .vBigint (Int.ofNat acc) :: rest, altstack := alt, outputs := out, props := pr, preimage := pre } := by
    simp [runOps, stepNonIf, applySwap]
  rw [hSwap]
  dsimp only
  rw [runOps_le2Num _ w (.vBigint (Int.ofNat acc) :: rest) rfl]
  dsimp only
  simp only [b3Opc, runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?,
    StackState.push, asNum?, asInt?]
  rfl

theorem runOps_addN_3 (s : StackState) (w0 w1 w2 : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE w0) :: .vBytes (u32ToLE w1) :: .vBytes (u32ToLE w2) :: rest) :
    runOps (b3AddN 3) s = .ok { s with stack := .vBytes (u32ToLE (w0 + w1 + w2)) :: rest } := by
  have hDef : b3AddN 3 =
      b3Le2Num ++ ([.swap] ++ b3Le2Num ++ [b3Opc "OP_ADD"]) ++
      ([.swap] ++ b3Le2Num ++ [b3Opc "OP_ADD"]) ++ b3Num2Le := by
    simp [b3AddN, b3AddNAux, List.append_assoc]
  rw [hDef, Stack.Sim.runOps_append, Stack.Sim.runOps_append, Stack.Sim.runOps_append]
  rw [runOps_le2Num s w0 _ hStk]; dsimp only
  rw [runOps_addNAux_step _ w0.toNat w1 _ rfl]; dsimp only
  rw [runOps_addNAux_step _ (w0.toNat + w1.toNat) w2 rest rfl]; dsimp only
  have hLt : w0.toNat + w1.toNat + w2.toNat < 2 ^ 39 := by
    have h0 : w0.toNat < 2 ^ 32 := w0.toBitVec.isLt
    have h1 : w1.toNat < 2 ^ 32 := w1.toBitVec.isLt
    have h2 : w2.toNat < 2 ^ 32 := w2.toBitVec.isLt
    omega
  rw [runOps_num2Le _ (w0.toNat + w1.toNat + w2.toNat) hLt rest rfl]
  have hEq : UInt32.ofNat (w0.toNat + w1.toNat + w2.toNat) = w0 + w1 + w2 := by
    apply UInt32.eq_of_toBitVec_eq; simp [UInt32.toBitVec_add]
  rw [hEq]

theorem runOps_addN_4 (s : StackState) (w0 w1 w2 w3 : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE w0) :: .vBytes (u32ToLE w1) ::
                      .vBytes (u32ToLE w2) :: .vBytes (u32ToLE w3) :: rest) :
    runOps (b3AddN 4) s = .ok { s with stack := .vBytes (u32ToLE (w0 + w1 + w2 + w3)) :: rest } := by
  have hDef : b3AddN 4 =
      b3Le2Num ++ ([.swap] ++ b3Le2Num ++ [b3Opc "OP_ADD"]) ++
      ([.swap] ++ b3Le2Num ++ [b3Opc "OP_ADD"]) ++
      ([.swap] ++ b3Le2Num ++ [b3Opc "OP_ADD"]) ++ b3Num2Le := by
    simp [b3AddN, b3AddNAux, List.append_assoc]
  rw [hDef, Stack.Sim.runOps_append, Stack.Sim.runOps_append, Stack.Sim.runOps_append, Stack.Sim.runOps_append]
  rw [runOps_le2Num s w0 _ hStk]; dsimp only
  rw [runOps_addNAux_step _ w0.toNat w1 _ rfl]; dsimp only
  rw [runOps_addNAux_step _ (w0.toNat + w1.toNat) w2 _ rfl]; dsimp only
  rw [runOps_addNAux_step _ (w0.toNat + w1.toNat + w2.toNat) w3 rest rfl]; dsimp only
  have hLt : w0.toNat + w1.toNat + w2.toNat + w3.toNat < 2 ^ 39 := by
    have h0 : w0.toNat < 2 ^ 32 := w0.toBitVec.isLt
    have h1 : w1.toNat < 2 ^ 32 := w1.toBitVec.isLt
    have h2 : w2.toNat < 2 ^ 32 := w2.toBitVec.isLt
    have h3 : w3.toNat < 2 ^ 32 := w3.toBitVec.isLt
    omega
  rw [runOps_num2Le _ (w0.toNat + w1.toNat + w2.toNat + w3.toNat) hLt rest rfl]
  have hEq : UInt32.ofNat (w0.toNat + w1.toNat + w2.toNat + w3.toNat) = w0 + w1 + w2 + w3 := by
    apply UInt32.eq_of_toBitVec_eq; simp [UInt32.toBitVec_add]
  rw [hEq]

theorem runOps_addN_5 (s : StackState) (w0 w1 w2 w3 w4 : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE w0) :: .vBytes (u32ToLE w1) ::
                      .vBytes (u32ToLE w2) :: .vBytes (u32ToLE w3) ::
                      .vBytes (u32ToLE w4) :: rest) :
    runOps (b3AddN 5) s =
      .ok { s with stack := .vBytes (u32ToLE (w0 + w1 + w2 + w3 + w4)) :: rest } := by
  have hDef : b3AddN 5 =
      b3Le2Num ++ ([.swap] ++ b3Le2Num ++ [b3Opc "OP_ADD"]) ++
      ([.swap] ++ b3Le2Num ++ [b3Opc "OP_ADD"]) ++
      ([.swap] ++ b3Le2Num ++ [b3Opc "OP_ADD"]) ++
      ([.swap] ++ b3Le2Num ++ [b3Opc "OP_ADD"]) ++ b3Num2Le := by
    simp [b3AddN, b3AddNAux, List.append_assoc]
  rw [hDef, Stack.Sim.runOps_append, Stack.Sim.runOps_append, Stack.Sim.runOps_append, Stack.Sim.runOps_append, Stack.Sim.runOps_append]
  rw [runOps_le2Num s w0 _ hStk]; dsimp only
  rw [runOps_addNAux_step _ w0.toNat w1 _ rfl]; dsimp only
  rw [runOps_addNAux_step _ (w0.toNat + w1.toNat) w2 _ rfl]; dsimp only
  rw [runOps_addNAux_step _ (w0.toNat + w1.toNat + w2.toNat) w3 _ rfl]; dsimp only
  rw [runOps_addNAux_step _ (w0.toNat + w1.toNat + w2.toNat + w3.toNat) w4 rest rfl]; dsimp only
  have hLt : w0.toNat + w1.toNat + w2.toNat + w3.toNat + w4.toNat < 2 ^ 39 := by
    have h0 : w0.toNat < 2 ^ 32 := w0.toBitVec.isLt
    have h1 : w1.toNat < 2 ^ 32 := w1.toBitVec.isLt
    have h2 : w2.toNat < 2 ^ 32 := w2.toBitVec.isLt
    have h3 : w3.toNat < 2 ^ 32 := w3.toBitVec.isLt
    have h4 : w4.toNat < 2 ^ 32 := w4.toBitVec.isLt
    omega
  rw [runOps_num2Le _ (w0.toNat + w1.toNat + w2.toNat + w3.toNat + w4.toNat) hLt rest rfl]
  have hEq : UInt32.ofNat (w0.toNat + w1.toNat + w2.toNat + w3.toNat + w4.toNat) =
      w0 + w1 + w2 + w3 + w4 := by
    apply UInt32.eq_of_toBitVec_eq; simp [UInt32.toBitVec_add]
  rw [hEq]

/-! ## Rotations and shifts on 4-byte words (`b3RotrBE`, `shaShrBE`, `b3Rotr16LE`, `b3Rotr8LE`, `b3RotrLEGeneral`) -/

private theorem decodeBEAux_u32ToBE (w : UInt32) :
    decodeBEAux 0 (u32ToBE w).toList = w.toNat := by
  unfold u32ToBE
  rw [ba_toList_mk]
  simp only [decodeBEAux]
  have hw : w.toNat < 2 ^ 32 := w.toBitVec.isLt
  rw [u32_byte0_toNat w, u32_byte_toNat w 8 (by decide),
      u32_byte_toNat w 16 (by decide), u32_byte_toNat w 24 (by decide)]
  change (((0 * 256 + (w.toNat / 16777216) % 256) * 256 + (w.toNat / 65536) % 256) * 256 +
    (w.toNat / 256) % 256) * 256 + w.toNat % 256 = w.toNat
  omega

private theorem encodeBEList_4_eq_u32ToBE (v : Nat) :
    ByteArray.mk (encodeBEList 4 (v % 2 ^ 32)).toArray = u32ToBE (UInt32.ofNat v) := by
  unfold u32ToBE
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_mk, ba_toList_mk]
  simp only [encodeBEList, List.cons.injEq, and_true]
  refine ⟨?_, ?_, ?_, ?_⟩
  · apply UInt8.toNat_inj.mp; rw [u32_byte_toNat _ 24 (by decide), uint8_ofNat_toNat, uint32_ofNat_toNat]; change (v % 2 ^ 32 / 16777216) % 256 % 256 = (v % 2 ^ 32 / 16777216) % 256; omega
  · apply UInt8.toNat_inj.mp; rw [u32_byte_toNat _ 16 (by decide), uint8_ofNat_toNat, uint32_ofNat_toNat]; change (v % 2 ^ 32 / 65536) % 256 % 256 = (v % 2 ^ 32 / 65536) % 256; omega
  · apply UInt8.toNat_inj.mp; rw [u32_byte_toNat _ 8 (by decide), uint8_ofNat_toNat, uint32_ofNat_toNat]; change (v % 2 ^ 32 / 256) % 256 % 256 = (v % 2 ^ 32 / 256) % 256; omega
  · apply UInt8.toNat_inj.mp; rw [u32_byte0_toNat, uint8_ofNat_toNat, uint32_ofNat_toNat]; omega

theorem lshiftBytes_u32ToBE (w : UInt32) (n : Nat) (hn1 : 0 < n) (hn2 : n < 32) :
    lshiftBytes (u32ToBE w) n = u32ToBE (w <<< n.toUInt32) := by
  unfold lshiftBytes
  have hSize : (u32ToBE w).size = 4 := rfl
  have hNe0 : (n == 0) = false := by cases n with | zero => omega | succ _ => rfl
  simp only [hSize, hNe0, decodeBEAux_u32ToBE]
  change ByteArray.mk (encodeBEList 4 ((w.toNat * 2 ^ n) % 2 ^ 32)).toArray = u32ToBE (w <<< n.toUInt32)
  rw [encodeBEList_4_eq_u32ToBE]
  congr 1
  apply UInt32.toNat_inj.mp
  have hN : n.toUInt32.toNat = n := by rw [nat_toUInt32_toNat]; exact Nat.mod_eq_of_lt (by omega)
  simp only [uint32_ofNat_toNat, UInt32.toNat_shiftLeft, hN, Nat.mod_eq_of_lt hn2, Nat.shiftLeft_eq]

theorem rshiftBytes_u32ToBE (w : UInt32) (n : Nat) (hn1 : 0 < n) (hn2 : n < 32) :
    rshiftBytes (u32ToBE w) n = u32ToBE (w >>> n.toUInt32) := by
  unfold rshiftBytes
  have hSize : (u32ToBE w).size = 4 := rfl
  have hNe0 : (n == 0) = false := by cases n with | zero => omega | succ _ => rfl
  simp only [hSize, hNe0, decodeBEAux_u32ToBE]
  have hDivLt : w.toNat / 2 ^ n < 2 ^ 32 := by
    have hw := w.toBitVec.isLt
    exact Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hw
  have hMod : (w.toNat / 2 ^ n) % 2 ^ 32 = w.toNat / 2 ^ n := Nat.mod_eq_of_lt hDivLt
  change ByteArray.mk (encodeBEList 4 (w.toNat / 2 ^ n)).toArray = u32ToBE (w >>> n.toUInt32)
  rw [← hMod, encodeBEList_4_eq_u32ToBE]
  congr 1
  apply UInt32.toNat_inj.mp
  have hN : n.toUInt32.toNat = n := by rw [nat_toUInt32_toNat]; exact Nat.mod_eq_of_lt (by omega)
  simp only [uint32_ofNat_toNat, UInt32.toNat_shiftRight, hN, Nat.mod_eq_of_lt hn2,
    Nat.shiftRight_eq_div_pow, Nat.mod_eq_of_lt hDivLt]

theorem runOps_shrBE (s : StackState) (w : UInt32) (n : Nat) (hn1 : 0 < n) (hn2 : n < 32)
    (rest : List Value) (hStk : s.stack = .vBytes (u32ToBE w) :: rest) :
    runOps (shaShrBE n) s = .ok { s with stack := .vBytes (u32ToBE (w >>> n.toUInt32)) :: rest } := by
  cases s; simp only at hStk; subst hStk
  have hToNat : (Int.ofNat n).toNat = n := rfl
  have hNonNeg : ¬(Int.ofNat n < 0) := by omega
  simp only [shaShrBE, shaPushI, shaOpc, runOps, stepNonIf, runOpcode, popN, StackState.pop?,
    StackState.push, asBytesNum?, asBytes?, asNum?, asInt?, hToNat, hNonNeg, ↓reduceIte,
    rshiftBytes_u32ToBE w n hn1 hn2]

theorem runOps_rotrBE (s : StackState) (w : UInt32) (n : Nat) (hn1 : 0 < n) (hn2 : n < 32)
    (rest : List Value) (hStk : s.stack = .vBytes (u32ToBE w) :: rest) :
    runOps (b3RotrBE n) s = .ok { s with stack := .vBytes (u32ToBE (rotr32 w n)) :: rest } := by
  cases s; simp only at hStk; subst hStk
  have hToNat1 : (Int.ofNat n).toNat = n := rfl
  have hToNat2 : (Int.ofNat (32 - n)).toNat = 32 - n := rfl
  have hNonNeg1 : ¬(Int.ofNat n < 0) := by omega
  have hNonNeg2 : ¬(Int.ofNat (32 - n) < 0) := by omega
  simp only [b3RotrBE, b3PushI, b3Opc, runOps, stepNonIf, runOpcode, popN, StackState.pop?,
    StackState.push, asBytesNum?, asBytes?, asNum?, asInt?, applyDup, applySwap,
    hToNat1, hToNat2, hNonNeg1, hNonNeg2, ↓reduceIte, liftBytesNumBinChecked, bitwiseBytes,
    rshiftBytes_u32ToBE w n hn1 hn2,
    lshiftBytes_u32ToBE w (32 - n) (by omega) (by omega),
    zipBytesWith?_or_u32BE]
  have hRotr : rotr32 w n = (w >>> n.toUInt32) ||| (w <<< (32 - n).toUInt32) := by
    unfold rotr32
    have hMod : n % 32 = n := Nat.mod_eq_of_lt hn2
    simp [hMod, show n ≠ 0 by omega]
  rw [hRotr]

theorem runOps_rotrLEGeneral (s : StackState) (w : UInt32) (n : Nat) (hn1 : 0 < n) (hn2 : n < 32)
    (rest : List Value) (hStk : s.stack = .vBytes (u32ToLE w) :: rest) :
    runOps (b3RotrLEGeneral n) s = .ok { s with stack := .vBytes (u32ToLE (rotr32 w n)) :: rest } := by
  unfold b3RotrLEGeneral
  rw [Stack.Sim.runOps_append, Stack.Sim.runOps_append]
  rw [runOps_reverseBytes4_le2be s w rest hStk]
  dsimp only
  rw [runOps_rotrBE _ w n hn1 hn2 rest rfl]
  dsimp only
  exact runOps_reverseBytes4_be2le _ (rotr32 w n) rest rfl

private theorem rotr32_getLsbD (w : UInt32) (n : Nat) (hn1 : 0 < n) (hn2 : n < 32) (i : Nat) (hi : i < 32) :
    (rotr32 w n).toBitVec.getLsbD i =
      if i + n < 32 then w.toBitVec.getLsbD (i + n) else w.toBitVec.getLsbD (i + n - 32) := by
  have hRotr : rotr32 w n = (w >>> n.toUInt32) ||| (w <<< (32 - n).toUInt32) := by
    unfold rotr32; simp [Nat.mod_eq_of_lt hn2, show n ≠ 0 by omega]
  rw [hRotr, UInt32.toBitVec_or, BitVec.getLsbD_or]
  have hR : (w >>> n.toUInt32).toBitVec = w.toBitVec >>> n := by
    change w.toBitVec >>> (n.toUInt32.toNat % 32) = _
    simp [Nat.mod_eq_of_lt (by omega : n < 2 ^ 32), Nat.mod_eq_of_lt hn2]
  have hL : (w <<< (32 - n).toUInt32).toBitVec = w.toBitVec <<< (32 - n) := by
    change w.toBitVec <<< ((32 - n).toUInt32.toNat % 32) = _
    simp [Nat.mod_eq_of_lt (by omega : 32 - n < 2 ^ 32), Nat.mod_eq_of_lt (by omega : 32 - n < 32)]
  rw [hR, hL, BitVec.getLsbD_ushiftRight, BitVec.getLsbD_shiftLeft]
  simp only [hi, decide_true, Bool.true_and]
  by_cases hIn : i + n < 32
  · have hLt : i < 32 - n := by omega
    have hAdd : n + i = i + n := Nat.add_comm n i
    simp [hIn, hLt, hAdd]
  · have hGe : ¬ (i < 32 - n) := by omega
    have hOob : w.toBitVec.getLsbD (n + i) = false := BitVec.getLsbD_of_ge _ _ (by omega)
    have hSub : i - (32 - n) = i + n - 32 := by omega
    simp [hIn, hGe, hOob, hSub]

theorem runOps_rotr16LE (s : StackState) (w : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE w) :: rest) :
    runOps b3Rotr16LE s = .ok { s with stack := .vBytes (u32ToLE (rotr32 w 16)) :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp only [b3Rotr16LE, b3PushI, b3Opc, runOps, stepNonIf, runOpcode, popN, StackState.pop?,
    StackState.push, asBytesNum?, asBytes?, asNonNegativeNatNum?_2, applySwap,
    liftBytesBin, u32ToLE_size, show ¬ (2 > 4) by decide, ↓reduceIte]
  have h1 : (u32ToLE w).extract 0 2 =
      ByteArray.mk #[(w &&& 0xff).toUInt8, ((w >>> 8) &&& 0xff).toUInt8] := by
    apply byteArray_eq_of_toList_eq; rw [ba_toList_extract]; unfold u32ToLE; rw [ba_toList_mk, ba_toList_mk]; rfl
  have h2 : (u32ToLE w).extract 2 4 =
      ByteArray.mk #[((w >>> 16) &&& 0xff).toUInt8, ((w >>> 24) &&& 0xff).toUInt8] := by
    apply byteArray_eq_of_toList_eq; rw [ba_toList_extract]; unfold u32ToLE; rw [ba_toList_mk, ba_toList_mk]; rfl
  rw [h1, h2, byteArray_cat_bytes]
  congr 1; congr 1; congr 1; congr 1
  unfold u32ToLE
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_mk, ba_toList_mk]
  simp only [List.cons_append, List.nil_append, List.cons.injEq, and_true]
  have h8 : (8 : UInt32).toNat = 8 := rfl
  have h16 : (16 : UInt32).toNat = 16 := rfl
  have h24 : (24 : UInt32).toNat = 24 := rfl
  refine ⟨?_, ?_, ?_, ?_⟩
  · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    rw [byte_getLsbD_u32 w 16 (by decide) i hi, byte_getLsbD_u32_0 (rotr32 w 16) i hi,
        rotr32_getLsbD w 16 (by omega) (by omega) i (by omega), h16]
    simp [show i + 16 < 32 by omega, Nat.add_comm]
  · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    rw [byte_getLsbD_u32 w 24 (by decide) i hi, byte_getLsbD_u32 (rotr32 w 16) 8 (by decide) i hi, h8, h24,
        rotr32_getLsbD w 16 (by omega) (by omega) (8 + i) (by omega)]
    simp [show 8 + i + 16 < 32 by omega, show 24 + i = 8 + i + 16 by omega]
  · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    rw [byte_getLsbD_u32_0 w i hi, byte_getLsbD_u32 (rotr32 w 16) 16 (by decide) i hi, h16,
        rotr32_getLsbD w 16 (by omega) (by omega) (16 + i) (by omega)]
    simp [show ¬ (16 + i + 16 < 32) by omega, show 16 + i + 16 - 32 = i by omega]
  · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    rw [byte_getLsbD_u32 w 8 (by decide) i hi, byte_getLsbD_u32 (rotr32 w 16) 24 (by decide) i hi, h8, h24,
        rotr32_getLsbD w 16 (by omega) (by omega) (24 + i) (by omega)]
    simp [show ¬ (24 + i + 16 < 32) by omega, show 24 + i + 16 - 32 = 8 + i by omega]

theorem runOps_rotr8LE (s : StackState) (w : UInt32) (rest : List Value)
    (hStk : s.stack = .vBytes (u32ToLE w) :: rest) :
    runOps b3Rotr8LE s = .ok { s with stack := .vBytes (u32ToLE (rotr32 w 8)) :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp only [b3Rotr8LE, b3PushI, b3Opc, runOps, stepNonIf, runOpcode, popN, StackState.pop?,
    StackState.push, asBytesNum?, asBytes?, asNonNegativeNatNum?_1, applySwap,
    liftBytesBin, u32ToLE_size, show ¬ (1 > 4) by decide, ↓reduceIte]
  have h1 : (u32ToLE w).extract 0 1 =
      ByteArray.mk #[(w &&& 0xff).toUInt8] := by
    apply byteArray_eq_of_toList_eq; rw [ba_toList_extract]; unfold u32ToLE; rw [ba_toList_mk, ba_toList_mk]; rfl
  have h2 : (u32ToLE w).extract 1 4 =
      ByteArray.mk #[((w >>> 8) &&& 0xff).toUInt8, ((w >>> 16) &&& 0xff).toUInt8,
        ((w >>> 24) &&& 0xff).toUInt8] := by
    apply byteArray_eq_of_toList_eq; rw [ba_toList_extract]; unfold u32ToLE; rw [ba_toList_mk, ba_toList_mk]; rfl
  rw [h1, h2, byteArray_cat_bytes]
  congr 1; congr 1; congr 1; congr 1
  unfold u32ToLE
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_mk, ba_toList_mk]
  simp only [List.cons_append, List.nil_append, List.cons.injEq, and_true]
  have h8 : (8 : UInt32).toNat = 8 := rfl
  have h16 : (16 : UInt32).toNat = 16 := rfl
  have h24 : (24 : UInt32).toNat = 24 := rfl
  refine ⟨?_, ?_, ?_, ?_⟩
  · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    rw [byte_getLsbD_u32 w 8 (by decide) i hi, byte_getLsbD_u32_0 (rotr32 w 8) i hi,
        rotr32_getLsbD w 8 (by omega) (by omega) i (by omega), h8]
    simp [show i + 8 < 32 by omega, Nat.add_comm]
  · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    rw [byte_getLsbD_u32 w 16 (by decide) i hi, byte_getLsbD_u32 (rotr32 w 8) 8 (by decide) i hi, h8, h16,
        rotr32_getLsbD w 8 (by omega) (by omega) (8 + i) (by omega)]
    simp [show 8 + i + 8 < 32 by omega, show 16 + i = 8 + i + 8 by omega]
  · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    rw [byte_getLsbD_u32 w 24 (by decide) i hi, byte_getLsbD_u32 (rotr32 w 8) 16 (by decide) i hi, h16, h24,
        rotr32_getLsbD w 8 (by omega) (by omega) (16 + i) (by omega)]
    simp [show 16 + i + 8 < 32 by omega, show 24 + i = 16 + i + 8 by omega]
  · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    rw [byte_getLsbD_u32_0 w i hi, byte_getLsbD_u32 (rotr32 w 8) 24 (by decide) i hi, h24,
        rotr32_getLsbD w 8 (by omega) (by omega) (24 + i) (by omega)]
    simp [show ¬ (24 + i + 8 < 32) by omega, show 24 + i + 8 - 32 = i by omega]

/-! ## Multi-word splitting (`b3Split4N` = `shaSplit4N`) -/

private theorem byteArray_extract_extract (bs : ByteArray) (a b c d : Nat)
    (h2 : c ≤ d) (h3 : d ≤ b) :
    (bs.extract a (a + b)).extract c d = bs.extract (a + c) (a + d) := by
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_extract, ba_toList_extract, ba_toList_extract]
  simp only [Nat.add_sub_cancel_left]
  rw [List.drop_take, List.drop_drop, List.take_take]
  have hMin : min (d - c) (b - c) = d - c := by omega
  have hSub : a + d - (a + c) = d - c := by omega
  rw [hMin, hSub]

/-- Splitting a `4 * (n + 1)`-byte buffer at offset `off` produces `n + 1` 4-byte
chunks on the stack (chunk `off + 4 * n` on top, chunk `off` deepest). -/
theorem runOps_split4N_aux :
    ∀ (n : Nat) (s : StackState) (bs : ByteArray) (off : Nat) (rest : List Value),
      off + 4 * (n + 1) ≤ bs.size →
      s.stack = .vBytes (bs.extract off (off + 4 * (n + 1))) :: rest →
      runOps (b3Split4N n) s =
        .ok { s with
              stack := ((List.range (n + 1)).reverse.map
                (fun k => .vBytes (bs.extract (off + 4 * k) (off + 4 * k + 4)))) ++ rest }
  | 0, s, bs, off, rest, _, hStk => by
      cases s; simp only at hStk; subst hStk
      simp [b3Split4N, runOps]
  | n + 1, s, bs, off, rest, hBound, hStk => by
      cases s with | mk st alt out pr pre =>
      simp only at hStk; subst hStk
      unfold b3Split4N
      rw [Stack.Sim.runOps_append]
      have hSz : (bs.extract off (off + 4 * (n + 1 + 1))).size = 4 * (n + 2) := by
        rw [ba_size_extract _ _ _ hBound (by omega)]; omega
      have hStep : runOps [b3PushI 4, b3Opc "OP_SPLIT"]
          { stack := .vBytes (bs.extract off (off + 4 * (n + 1 + 1))) :: rest,
            altstack := alt, outputs := out, props := pr, preimage := pre } =
          .ok { stack := .vBytes (bs.extract (off + 4) (off + 4 + 4 * (n + 1))) ::
                         .vBytes (bs.extract off (off + 4)) :: rest,
                altstack := alt, outputs := out, props := pr, preimage := pre } := by
        simp only [b3PushI, b3Opc, runOps, stepNonIf, runOpcode, popN, StackState.pop?,
          StackState.push, asBytesNum?, asBytes?, asNonNegativeNatNum?_4, hSz]
        have hNotGt : ¬ (4 > 4 * (n + 2)) := by omega
        simp only [hNotGt, ↓reduceIte]
        have hL : (bs.extract off (off + 4 * (n + 1 + 1))).extract 0 4 = bs.extract off (off + 4) := by
          simpa using byteArray_extract_extract bs off (4 * (n + 1 + 1)) 0 4 (by omega) (by omega)
        have hR : (bs.extract off (off + 4 * (n + 1 + 1))).extract 4 (4 * (n + 2)) =
            bs.extract (off + 4) (off + 4 + 4 * (n + 1)) := by
          have hE := byteArray_extract_extract bs off (4 * (n + 1 + 1)) 4 (4 * (n + 2)) (by omega) (by omega)
          have hEndEq : off + 4 * (n + 2) = off + 4 + 4 * (n + 1) := by omega
          exact hE.trans (congrArg (bs.extract (off + 4)) hEndEq)
        rw [hL, hR]
      rw [hStep]
      dsimp only
      have hRec := runOps_split4N_aux n
        { stack := .vBytes (bs.extract (off + 4) (off + 4 + 4 * (n + 1))) ::
                   .vBytes (bs.extract off (off + 4)) :: rest,
          altstack := alt, outputs := out, props := pr, preimage := pre }
        bs (off + 4) (.vBytes (bs.extract off (off + 4)) :: rest) (by omega) rfl
      rw [hRec]
      have hListEq :
          ((List.range (n + 1)).reverse.map
            (fun k => Value.vBytes (bs.extract (off + 4 + 4 * k) (off + 4 + 4 * k + 4)))) ++
            (Value.vBytes (bs.extract off (off + 4)) :: rest) =
          ((List.range (n + 1 + 1)).reverse.map
            (fun k => Value.vBytes (bs.extract (off + 4 * k) (off + 4 * k + 4)))) ++ rest := by
        have hRange : List.range (n + 1 + 1) = 0 :: (List.range (n + 1)).map (· + 1) :=
          List.range_succ_eq_map
        rw [hRange, List.reverse_cons, List.map_append, List.map_singleton, List.append_assoc]
        simp only [List.map_reverse, List.map_map, Function.comp_def, Nat.mul_zero, Nat.add_zero,
          List.singleton_append]
        congr 1
        congr 1
        apply List.map_congr_left
        intro k _
        have h1 : off + 4 + 4 * k = off + 4 * (k + 1) := by omega
        rw [h1]
      rw [hListEq]

theorem runOps_split4N_le (n : Nat) (s : StackState) (bs : ByteArray) (rest : List Value)
    (hSize : bs.size = 4 * (n + 1)) (hStk : s.stack = .vBytes bs :: rest) :
    runOps (b3Split4N n) s =
      .ok { s with
            stack := ((List.range (n + 1)).reverse.map
              (fun k => .vBytes (u32ToLE (leU32At bs (4 * k))))) ++ rest } := by
  have hExt : bs.extract 0 (0 + 4 * (n + 1)) = bs := by
    simp only [Nat.zero_add, ← hSize]
    apply byteArray_eq_of_toList_eq
    rw [ba_toList_extract, Nat.sub_zero, List.drop_zero, ← ba_toList_length, List.take_length]
  have h := runOps_split4N_aux n s bs 0 rest (by omega) (by rw [hExt]; exact hStk)
  rw [h]
  congr 1; congr 1; congr 1
  apply List.map_congr_left
  intro k hk
  simp only [List.mem_reverse, List.mem_range] at hk
  simp only [Nat.zero_add]
  rw [u32ToLE_leU32At_eq_extract bs (4 * k) (by omega)]

theorem runOps_split4N_be (n : Nat) (s : StackState) (bs : ByteArray) (rest : List Value)
    (hSize : bs.size = 4 * (n + 1)) (hStk : s.stack = .vBytes bs :: rest) :
    runOps (shaSplit4N n) s =
      .ok { s with
            stack := ((List.range (n + 1)).reverse.map
              (fun k => .vBytes (u32ToBE (beU32At bs (4 * k))))) ++ rest } := by
  rw [shaSplit4N_eq_b3]
  have hExt : bs.extract 0 (0 + 4 * (n + 1)) = bs := by
    simp only [Nat.zero_add, ← hSize]
    apply byteArray_eq_of_toList_eq
    rw [ba_toList_extract, Nat.sub_zero, List.drop_zero, ← ba_toList_length, List.take_length]
  have h := runOps_split4N_aux n s bs 0 rest (by omega) (by rw [hExt]; exact hStk)
  rw [h]
  congr 1; congr 1; congr 1
  apply List.map_congr_left
  intro k hk
  simp only [List.mem_reverse, List.mem_range] at hk
  simp only [Nat.zero_add]
  rw [u32ToBE_beU32At_eq_extract bs (4 * k) (by omega)]

/-! ## Zero padding helper (`num2binEncode? 0 k`) -/

theorem num2binEncode?_zero_eq (k : Nat) :
    num2binEncode? 0 k = some (ByteArray.mk (Array.replicate k (0 : UInt8))) := by
  simp only [num2binEncode?, ↓reduceIte, padToSize, ByteArray.size_empty, Nat.sub_zero,
    Option.some.injEq]
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_append, ba_toList_mk]
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList,
      RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  have hEmp : ByteArray.empty.data.toList = [] := rfl
  rw [hEmp, List.nil_append]
  simp

end Word32Sim
end CompSim
end RunarVerification.Stack
