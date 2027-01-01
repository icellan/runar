import RunarVerification.Stack.Ec
import RunarVerification.Stack.Lower
import RunarVerification.Stack.CompSim.TrackerSim
import RunarVerification.Stack.CompSim.Word32Sim
import RunarVerification.Crypto.Secp256k1

/-!
# Compositional Simulation — secp256k1 EC Operational Proof (`EcProof`)

Zero-axiom, zero-`sorry`, zero-`native_decide` operational simulation of all
10 secp256k1 elliptic curve builtins in `Stack.Ec`:
* `emitEcModReduce`
* `emitEcPointX`, `emitEcPointY`, `emitEcMakePoint`
* `emitEcEncodeCompressed`, `emitEcNegate`, `emitEcOnCurve`
* `emitEcAdd`, `emitEcMul`, `emitEcMulGen`

Discharges and replaces the two retired `Crypto/Spec.lean §7` axioms
(`emitEcMul_runOps_eq`, `emitEcMulGen_runOps_eq`) and provides polymorphic
`CompSim`-ready simulation theorems + `noFlatIfTokens` proofs for `CryptoDispatch`.
-/

namespace RunarVerification.Stack
namespace CompSim
namespace EcProof

open RunarVerification.ANF.Eval (Value EvalError)
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.Ec
open RunarVerification.Stack.CompSim.TrackerSim
open RunarVerification.Stack.CompSim.Word32Sim
open RunarVerification.Crypto
open RunarVerification.Crypto.Secp256k1

/-! ## 1. Byte Reversal (`emitReverse32Ops`) & 32-Byte BE ↔ Int Bridges -/

/-- Reverse a `ByteArray`'s bytes. -/
def revBytes (b : ByteArray) : ByteArray :=
  ByteArray.mk b.toList.reverse.toArray

theorem revBytes_size (b : ByteArray) : (revBytes b).size = b.size := by
  rw [← ba_toList_length, revBytes, ba_toList_mk, List.length_reverse, ba_toList_length]

theorem revBytes_toList (b : ByteArray) : (revBytes b).toList = b.toList.reverse := by
  simp [revBytes, ba_toList_mk]

private theorem runOps_emitReverse32Step_valid (s : StackState) (v acc : ByteArray)
    (rest : List Value) (hSz : 1 ≤ v.size)
    (hStk : s.stack = .vBytes v :: .vBytes acc :: rest) :
    runOps emitReverse32Step s =
      .ok { s with stack := .vBytes (v.extract 1 v.size) :: .vBytes (v.extract 0 1 ++ acc) :: rest } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have h1NN : ¬ ((1 : Int) < 0) := by decide
  have h1TN : (1 : Int).toNat = 1 := rfl
  have hNotGt : ¬ (1 > v.size) := by omega
  simp [emitReverse32Step, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
    applyRot, applySwap, asNum?, asInt?, asBytes?, asBytesNum?, asNonNegativeNatNum?,
    liftBytesBin, h1NN, h1TN, hNotGt]

private theorem runOps_emitReverse32Step_abort (s : StackState) (v acc : ByteArray)
    (rest : List Value) (hSz : v.size = 0)
    (hStk : s.stack = .vBytes v :: .vBytes acc :: rest) :
    ∃ e, runOps emitReverse32Step s = .error e := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have h1NN : ¬ ((1 : Int) < 0) := by decide
  have h1TN : (1 : Int).toNat = 1 := rfl
  have hGt : 1 > v.size := by omega
  refine ⟨.unsupported "OP_SPLIT: index past end", ?_⟩
  simp [emitReverse32Step, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
    asNum?, asInt?, asBytes?, asBytesNum?, asNonNegativeNatNum?, h1NN, h1TN, hGt]

private theorem ba_append_empty (b : ByteArray) : b ++ ByteArray.empty = b := by
  apply byteArray_eq_of_toList_eq
  have hE : ByteArray.empty.toList = [] := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; rfl
  rw [ba_toList_append, hE, List.append_nil]

private theorem extract_1_extract (v : ByteArray) (n : Nat) (h : n + 1 ≤ v.size) :
    (v.extract 1 v.size).extract 0 n = v.extract 1 (n + 1) := by
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_extract, ba_toList_extract, ba_toList_extract]
  rw [Nat.sub_zero, List.drop_zero, List.take_take, Nat.add_sub_cancel_right]
  have hMin : min n (v.size - 1) = n := by omega
  rw [hMin]

private theorem extract_1_tail (v : ByteArray) (n : Nat) (h : n + 1 ≤ v.size) :
    (v.extract 1 v.size).extract n (v.extract 1 v.size).size = v.extract (n + 1) v.size := by
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_extract, ba_toList_extract, ba_toList_extract]
  rw [ba_size_extract v 1 v.size (by omega) (by omega)]
  rw [List.drop_take, List.take_take, List.drop_drop, Nat.add_comm 1 n]
  have hMin : min (v.size - 1 - n) (v.size - 1 - n) = v.size - (n + 1) := by omega
  rw [hMin]

private theorem revBytes_extract_step (v acc : ByteArray) (n : Nat) (h : n + 1 ≤ v.size) :
    revBytes ((v.extract 1 v.size).extract 0 n) ++ (v.extract 0 1 ++ acc) =
    revBytes (v.extract 0 (n + 1)) ++ acc := by
  apply byteArray_eq_of_toList_eq
  rw [ba_toList_append, ba_toList_append, ba_toList_append, revBytes_toList, revBytes_toList,
      extract_1_extract v n h, ba_toList_extract, ba_toList_extract, ba_toList_extract]
  simp only [Nat.sub_zero, List.drop_zero, ← List.append_assoc]
  have hSplit : v.toList.take (n + 1) = v.toList.take 1 ++ (v.toList.drop 1).take n := by
    cases hL : v.toList with
    | nil =>
        have h0 := ba_toList_length v
        rw [hL] at h0; simp at h0; omega
    | cons b bs =>
        simp
  rw [hSplit, List.reverse_append, show (v.toList.take 1).reverse = v.toList.take 1 by
    cases hL : v.toList with
    | nil => rfl
    | cons b bs => rfl]
  simp

theorem runOps_emitReverse32Loop_valid :
    ∀ (n : Nat) (s : StackState) (v acc : ByteArray) (rest : List Value),
      n ≤ v.size →
      s.stack = .vBytes v :: .vBytes acc :: rest →
      runOps (emitReverse32Loop n) s =
        .ok { s with
              stack := .vBytes (v.extract n v.size) ::
                       .vBytes (revBytes (v.extract 0 n) ++ acc) :: rest }
  | 0, s, v, acc, rest, _, hStk => by
      cases s with | mk stk alt o p pre =>
      simp only at hStk; subst hStk
      have h0 : v.extract 0 v.size = v := by
        apply byteArray_eq_of_toList_eq
        rw [ba_toList_extract]
        simp only [Nat.sub_zero, List.drop_zero, ← ba_toList_length, List.take_length]
      have hE : revBytes (v.extract 0 0) ++ acc = acc := by
        apply byteArray_eq_of_toList_eq
        rw [ba_toList_append, revBytes_toList, ba_toList_extract]
        simp
      unfold emitReverse32Loop runOps
      rw [h0, hE]
  | n + 1, s, v, acc, rest, hSz, hStk => by
      unfold emitReverse32Loop
      rw [Stack.Eval.runOps_append]
      rw [runOps_emitReverse32Step_valid s v acc rest (by omega) hStk]
      simp only []
      have hSz1 : n ≤ (v.extract 1 v.size).size := by
        rw [ba_size_extract v 1 v.size (Nat.le_refl _) (by omega)]; omega
      rw [runOps_emitReverse32Loop_valid n _ (v.extract 1 v.size) (v.extract 0 1 ++ acc) rest hSz1 rfl]
      rw [extract_1_tail v n hSz, revBytes_extract_step v acc n hSz]

theorem runOps_emitReverse32Loop_abort :
    ∀ (n : Nat) (s : StackState) (v acc : ByteArray) (rest : List Value),
      v.size < n →
      s.stack = .vBytes v :: .vBytes acc :: rest →
      ∃ e, runOps (emitReverse32Loop n) s = .error e
  | 0, _, _, _, _, hLt, _ => by omega
  | n + 1, s, v, acc, rest, hLt, hStk => by
      unfold emitReverse32Loop
      rw [Stack.Eval.runOps_append]
      by_cases h0 : v.size = 0
      · obtain ⟨e, hE⟩ := runOps_emitReverse32Step_abort s v acc rest h0 hStk
        rw [hE]; exact ⟨e, rfl⟩
      · rw [runOps_emitReverse32Step_valid s v acc rest (by omega) hStk]
        simp only []
        have hLt1 : (v.extract 1 v.size).size < n := by
          rw [ba_size_extract v 1 v.size (Nat.le_refl _) (by omega)]; omega
        exact runOps_emitReverse32Loop_abort n _ _ _ rest hLt1 rfl

theorem runOps_emitReverse32Ops_valid (s : StackState) (v : ByteArray) (rest : List Value)
    (hSz : 32 ≤ v.size)
    (hStk : s.stack = .vBytes v :: rest) :
    runOps emitReverse32Ops s =
      .ok { s with stack := .vBytes (revBytes (v.extract 0 32)) :: rest } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  unfold emitReverse32Ops
  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  have hInit :
      runOps [.opcode "OP_0", .swap]
        { stack := .vBytes v :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes v :: .vBigint 0 :: rest, altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [runOps, stepNonIf, runOpcode, StackState.push, applySwap]
  rw [hInit]; simp only []
  -- Wait: OP_0 pushes .vBigint 0, whose asBytesNum? = some ByteArray.empty!
  -- Let's step the first iteration directly so acc becomes .vBytes (v.extract 0 1), then run 31 more!
  have hStep0 :
      runOps emitReverse32Step
        { stack := .vBytes v :: .vBigint 0 :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (v.extract 1 v.size) :: .vBytes (v.extract 0 1) :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    have h1NN : ¬ ((1 : Int) < 0) := by decide
    have h1TN : (1 : Int).toNat = 1 := rfl
    have hNotGt : ¬ (1 > v.size) := by omega
    have hCat : v.extract 0 1 ++ ByteArray.empty = v.extract 0 1 := ba_append_empty _
    simp [emitReverse32Step, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
      applyRot, applySwap, asNum?, asInt?, asBytes?, asBytesNum?, asNonNegativeNatNum?,
      liftBytesBin, h1NN, h1TN, hNotGt, hCat]
  have hLoop32 : emitReverse32Loop 32 = emitReverse32Step ++ emitReverse32Loop 31 := rfl
  rw [hLoop32, Stack.Eval.runOps_append, hStep0]; simp only []
  have hSz1 : 31 ≤ (v.extract 1 v.size).size := by
    rw [ba_size_extract v 1 v.size (Nat.le_refl _) (by omega)]; omega
  rw [runOps_emitReverse32Loop_valid 31 _ (v.extract 1 v.size) (v.extract 0 1) rest hSz1 rfl]
  simp only []
  have hDrop :
      runOps [.drop]
        { stack := .vBytes ((v.extract 1 v.size).extract 31 (v.extract 1 v.size).size) ::
                   .vBytes (revBytes ((v.extract 1 v.size).extract 0 31) ++ v.extract 0 1) :: rest,
          altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (revBytes ((v.extract 1 v.size).extract 0 31) ++ v.extract 0 1) :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [runOps, stepNonIf, applyDrop]
  rw [hDrop]
  have hRevEq : revBytes ((v.extract 1 v.size).extract 0 31) ++ v.extract 0 1 =
      revBytes (v.extract 0 32) := by
    have h := revBytes_extract_step v ByteArray.empty 31 hSz
    simpa [ba_append_empty] using h
  rw [hRevEq]

theorem runOps_emitReverse32Ops_abort (s : StackState) (v : ByteArray) (rest : List Value)
    (hLt : v.size < 32)
    (hStk : s.stack = .vBytes v :: rest) :
    ∃ e, runOps emitReverse32Ops s = .error e := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  unfold emitReverse32Ops
  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  have hInit :
      runOps [.opcode "OP_0", .swap]
        { stack := .vBytes v :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes v :: .vBigint 0 :: rest, altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [runOps, stepNonIf, runOpcode, StackState.push, applySwap]
  rw [hInit]; simp only []
  have hLoop32 : emitReverse32Loop 32 = emitReverse32Step ++ emitReverse32Loop 31 := rfl
  rw [hLoop32, Stack.Eval.runOps_append]
  by_cases h0 : v.size = 0
  · have h1NN : ¬ ((1 : Int) < 0) := by decide
    have h1TN : (1 : Int).toNat = 1 := rfl
    have hGt : 1 > v.size := by omega
    have hFail :
        runOps emitReverse32Step
          { stack := .vBytes v :: .vBigint 0 :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
        .error (.unsupported "OP_SPLIT: index past end") := by
      simp [emitReverse32Step, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
        asNum?, asInt?, asBytes?, asBytesNum?, asNonNegativeNatNum?, h1NN, h1TN, hGt]
    rw [hFail]; exact ⟨_, rfl⟩
  · have h1NN : ¬ ((1 : Int) < 0) := by decide
    have h1TN : (1 : Int).toNat = 1 := rfl
    have hNotGt : ¬ (1 > v.size) := by omega
    have hCat : v.extract 0 1 ++ ByteArray.empty = v.extract 0 1 := ba_append_empty _
    have hStep0 :
        runOps emitReverse32Step
          { stack := .vBytes v :: .vBigint 0 :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
        .ok { stack := .vBytes (v.extract 1 v.size) :: .vBytes (v.extract 0 1) :: rest,
              altstack := alt, outputs := o, props := p, preimage := pre } := by
      simp [emitReverse32Step, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
        applyRot, applySwap, asNum?, asInt?, asBytes?, asBytesNum?, asNonNegativeNatNum?,
        liftBytesBin, h1NN, h1TN, hNotGt, hCat]
    rw [hStep0]; simp only []
    have hLt1 : (v.extract 1 v.size).size < 31 := by
      rw [ba_size_extract v 1 v.size (Nat.le_refl _) (by omega)]; omega
    obtain ⟨e, hE⟩ := runOps_emitReverse32Loop_abort 31
      { stack := .vBytes (v.extract 1 v.size) :: .vBytes (v.extract 0 1) :: rest,
        altstack := alt, outputs := o, props := p, preimage := pre }
      (v.extract 1 v.size) (v.extract 0 1) rest hLt1 rfl
    rw [hE]; exact ⟨e, rfl⟩

/-! ### `decodeMinimalLE` of reversed 32 bytes + `0x00` = `Secp256k1.be32At` -/

private theorem decodeMagnitudeLE_append (xs ys : List UInt8) :
    decodeMagnitudeLE (xs ++ ys) = decodeMagnitudeLE xs + 256 ^ xs.length * decodeMagnitudeLE ys := by
  induction xs with
  | nil => simp [decodeMagnitudeLE]
  | cons b rest ih =>
      simp only [List.cons_append, decodeMagnitudeLE, List.length_cons, ih]
      have hPow : 256 ^ (rest.length + 1) = 256 * 256 ^ rest.length := by
        rw [Nat.pow_succ, Nat.mul_comm]
      rw [hPow, Nat.mul_add, ← Nat.mul_assoc]
      omega

private theorem decodeMinimalLE_append_zero (bs : ByteArray) :
    decodeMinimalLE (bs ++ ByteArray.mk #[0x00]) = Int.ofNat (decodeMagnitudeLE bs.toList) := by
  unfold decodeMinimalLE
  have hToList : (bs ++ ByteArray.mk #[0x00]).toList = bs.toList ++ [(0 : UInt8)] := by
    have h0 : (ByteArray.mk #[0x00]).toList = [(0 : UInt8)] := by
      rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
    rw [ba_toList_append, h0]
  have hRev : (bs ++ ByteArray.mk #[0x00]).toList.reverse = (0 : UInt8) :: bs.toList.reverse := by
    rw [hToList, List.reverse_append, List.reverse_singleton, List.singleton_append]
  have hNe : (bs ++ ByteArray.mk #[0x00]).size ≠ 0 := by
    rw [ByteArray.size_append]; simp [ba_size_mk]
  have hEmp : (bs ++ ByteArray.mk #[0x00]).isEmpty = false := by
    unfold ByteArray.isEmpty
    exact decide_eq_false hNe
  simp only [hRev]
  simp only [show ((0 : UInt8) &&& 0x80) = 0 by decide,
    show ((0 : UInt8) &&& 0x7f) = 0 by decide, List.reverse_reverse]
  rw [decodeMagnitudeLE_append]
  simp [decodeMagnitudeLE]

private theorem decodeMagnitudeLE_reverse_eq_decodeBEAux :
    ∀ (xs : List UInt8) (acc : Nat),
      decodeBEAux acc xs = acc * 256 ^ xs.length + decodeMagnitudeLE xs.reverse
  | [], acc => by simp [decodeBEAux, decodeMagnitudeLE]
  | b :: rest, acc => by
      simp only [decodeBEAux, List.length_cons, List.reverse_cons]
      rw [decodeMagnitudeLE_reverse_eq_decodeBEAux rest (acc * 256 + b.toNat)]
      rw [decodeMagnitudeLE_append]
      simp only [decodeMagnitudeLE, List.length_reverse, Nat.mul_zero, Nat.add_zero]
      have hPow : 256 ^ (rest.length + 1) = 256 * 256 ^ rest.length := by
        rw [Nat.pow_succ, Nat.mul_comm]
      rw [hPow]
      have hDist : (acc * 256 + b.toNat) * 256 ^ rest.length =
          acc * (256 * 256 ^ rest.length) + b.toNat * 256 ^ rest.length := by
        rw [Nat.add_mul, Nat.mul_assoc]
      rw [hDist, Nat.mul_comm (256 ^ rest.length) b.toNat]
      omega

private theorem ba_extract_toList_32 (b : ByteArray) (start : Nat) (hSz : start + 32 ≤ b.size) :
    (b.extract start (start + 32)).toList =
      [ b.get! (start + 0),  b.get! (start + 1),  b.get! (start + 2),  b.get! (start + 3),
        b.get! (start + 4),  b.get! (start + 5),  b.get! (start + 6),  b.get! (start + 7),
        b.get! (start + 8),  b.get! (start + 9),  b.get! (start + 10), b.get! (start + 11),
        b.get! (start + 12), b.get! (start + 13), b.get! (start + 14), b.get! (start + 15),
        b.get! (start + 16), b.get! (start + 17), b.get! (start + 18), b.get! (start + 19),
        b.get! (start + 20), b.get! (start + 21), b.get! (start + 22), b.get! (start + 23),
        b.get! (start + 24), b.get! (start + 25), b.get! (start + 26), b.get! (start + 27),
        b.get! (start + 28), b.get! (start + 29), b.get! (start + 30), b.get! (start + 31) ] := by
  apply List.ext_getElem
  · rw [ba_toList_length, ba_size_extract b start (start + 32) hSz (by omega)]; simp
  · intro i hi1 hi2
    have hLt32 : i < 32 := by simpa using hi2
    have hAt : (b.extract start (start + 32)).toList[i]'hi1 = b.get! (start + i) := by
      have hEx : (b.extract start (start + 32)).toList = (b.toList.drop start).take 32 := by
        rw [ba_toList_extract]; simp [Nat.add_sub_cancel_left]
      have hiD : i < ((b.toList.drop start).take 32).length := by rwa [← hEx]
      have hStep1 : (b.extract start (start + 32)).toList[i]'hi1 = ((b.toList.drop start).take 32)[i]'hiD := by
        congr 1
      rw [hStep1, List.getElem_take, List.getElem_drop]
      have hIdxLt : start + i < b.data.size := by change start + i < b.size; omega
      have hTL : b.toList[start + i]'(by rw [ba_toList_length]; exact hIdxLt) = b.data[start + i]'hIdxLt := by
        simp [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
      rw [hTL]
      show b.data[start + i]'hIdxLt = b.data[start + i]!
      rw [getElem!_pos b.data (start + i) hIdxLt]
    rw [hAt]
    -- Match i ∈ {0..31}
    rcases (show i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
                 i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨
                 i = 16 ∨ i = 17 ∨ i = 18 ∨ i = 19 ∨ i = 20 ∨ i = 21 ∨ i = 22 ∨ i = 23 ∨
                 i = 24 ∨ i = 25 ∨ i = 26 ∨ i = 27 ∨ i = 28 ∨ i = 29 ∨ i = 30 ∨ i = 31 by omega) with
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl

theorem decodeMinimalLE_rev32_zero_eq_be32At (b : ByteArray) (start : Nat)
    (hSz : start + 32 ≤ b.size) :
    decodeMinimalLE (revBytes (b.extract start (start + 32)) ++ ByteArray.mk #[0x00]) =
      Secp256k1.be32At b start := by
  rw [decodeMinimalLE_append_zero, revBytes_toList]
  have hBE := decodeMagnitudeLE_reverse_eq_decodeBEAux (b.extract start (start + 32)).toList 0
  simp only [Nat.zero_mul, Nat.zero_add] at hBE
  rw [← hBE, ba_extract_toList_32 b start hSz]
  unfold Secp256k1.be32At
  simp only [show start + 0 < b.size by omega, show start + 1 < b.size by omega,
    show start + 2 < b.size by omega, show start + 3 < b.size by omega,
    show start + 4 < b.size by omega, show start + 5 < b.size by omega,
    show start + 6 < b.size by omega, show start + 7 < b.size by omega,
    show start + 8 < b.size by omega, show start + 9 < b.size by omega,
    show start + 10 < b.size by omega, show start + 11 < b.size by omega,
    show start + 12 < b.size by omega, show start + 13 < b.size by omega,
    show start + 14 < b.size by omega, show start + 15 < b.size by omega,
    show start + 16 < b.size by omega, show start + 17 < b.size by omega,
    show start + 18 < b.size by omega, show start + 19 < b.size by omega,
    show start + 20 < b.size by omega, show start + 21 < b.size by omega,
    show start + 22 < b.size by omega, show start + 23 < b.size by omega,
    show start + 24 < b.size by omega, show start + 25 < b.size by omega,
    show start + 26 < b.size by omega, show start + 27 < b.size by omega,
    show start + 28 < b.size by omega, show start + 29 < b.size by omega,
    show start + 30 < b.size by omega, show start + 31 < b.size by omega,
    ↓reduceIte, decodeBEAux, Nat.zero_mul, Nat.zero_add]
  simp only [Int.ofNat_eq_natCast, Int.natCast_add, Int.natCast_mul]
  rfl

theorem be32At_nonneg (b : ByteArray) (start : Nat) : 0 ≤ Secp256k1.be32At b start := by
  unfold Secp256k1.be32At
  dsimp only
  have hb : ∀ i, 0 ≤ (if start + i < b.size then ((b.get! (start + i)).toNat : Int) else 0) := by
    intro i; split <;> omega
  have h0 := hb 0; have h1 := hb 1; have h2 := hb 2; have h3 := hb 3
  have h4 := hb 4; have h5 := hb 5; have h6 := hb 6; have h7 := hb 7
  have h8 := hb 8; have h9 := hb 9; have h10 := hb 10; have h11 := hb 11
  have h12 := hb 12; have h13 := hb 13; have h14 := hb 14; have h15 := hb 15
  have h16 := hb 16; have h17 := hb 17; have h18 := hb 18; have h19 := hb 19
  have h20 := hb 20; have h21 := hb 21; have h22 := hb 22; have h23 := hb 23
  have h24 := hb 24; have h25 := hb 25; have h26 := hb 26; have h27 := hb 27
  have h28 := hb 28; have h29 := hb 29; have h30 := hb 30; have h31 := hb 31
  omega

theorem be32At_lt (b : ByteArray) (start : Nat) : Secp256k1.be32At b start < 2 ^ 256 := by
  unfold Secp256k1.be32At
  dsimp only
  have hb : ∀ i, (if start + i < b.size then ((b.get! (start + i)).toNat : Int) else 0) < 256 := by
    intro i; split
    · exact Int.ofNat_lt.mpr (UInt8.toNat_lt _)
    · omega
  have h0 := hb 0; have h1 := hb 1; have h2 := hb 2; have h3 := hb 3
  have h4 := hb 4; have h5 := hb 5; have h6 := hb 6; have h7 := hb 7
  have h8 := hb 8; have h9 := hb 9; have h10 := hb 10; have h11 := hb 11
  have h12 := hb 12; have h13 := hb 13; have h14 := hb 14; have h15 := hb 15
  have h16 := hb 16; have h17 := hb 17; have h18 := hb 18; have h19 := hb 19
  have h20 := hb 20; have h21 := hb 21; have h22 := hb 22; have h23 := hb 23
  have h24 := hb 24; have h25 := hb 25; have h26 := hb 26; have h27 := hb 27
  have h28 := hb 28; have h29 := hb 29; have h30 := hb 30; have h31 := hb 31
  omega

/-! ### Signed `num2binEncode?` at width `k + 1` & 32-byte BE encoding -/

private theorem uint8_lt128_of_and80_zero (b : UInt8) (h : b &&& 0x80 = 0) : b.toNat < 128 := by
  have hTB : (b &&& 0x80).toNat.testBit 7 = (0 : UInt8).toNat.testBit 7 :=
    congrArg (fun x : UInt8 => x.toNat.testBit 7) h
  have hNat : (b &&& 0x80).toNat = b.toNat &&& 128 := by
    change (b.toBitVec &&& (0x80 : BitVec 8)).toNat = b.toNat &&& 128
    simp [BitVec.toNat_and]
  rw [hNat, Nat.testBit_and] at hTB
  have h128 : (128 : Nat).testBit 7 = true := by decide
  have h0 : (0 : UInt8).toNat.testBit 7 = false := by decide
  rw [h128, h0, Bool.and_true] at hTB
  rw [Nat.testBit_eq_decide_div_mod_eq] at hTB
  have hBLt := UInt8.toNat_lt b
  have hMod : b.toNat / 2 ^ 7 % 2 ≠ 1 := by simpa using hTB
  omega

private theorem uint8_and7f_of_lt128 (b : UInt8) (h : b.toNat < 128) : b &&& 0x7f = b := by
  apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  change (b.toBitVec &&& (0x7f : BitVec 8)).toNat = b.toNat
  rw [BitVec.toNat_and]
  have h7f : (0x7f : BitVec 8).toNat = 2 ^ 7 - 1 := by decide
  rw [h7f, Nat.and_two_pow_sub_one_eq_mod]
  exact Nat.mod_eq_of_lt h

private theorem uint8_or80_and7f (b : UInt8) (h : b.toNat < 128) :
    (b ||| 0x80) &&& 0x7f = b := by
  apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  change ((b.toBitVec ||| (0x80 : BitVec 8)) &&& (0x7f : BitVec 8)).toNat = b.toNat
  rw [BitVec.toNat_and, BitVec.toNat_or]
  have h80 : (0x80 : BitVec 8).toNat = 128 := by decide
  have h7f : (0x7f : BitVec 8).toNat = 127 := by decide
  have hBVal : b.toBitVec.toNat = b.toNat := rfl
  rw [h80, h7f, hBVal]
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_and, Nat.testBit_or]
  by_cases hi : i < 7
  · have h127 : (127 : Nat).testBit i = true := by
      have : (127 : Nat) = 2 ^ 7 - 1 := by decide
      rw [this, Nat.testBit_two_pow_sub_one]; exact decide_eq_true hi
    have h128 : (128 : Nat).testBit i = false := by
      have : (128 : Nat) = 2 ^ 7 := by decide
      rw [this, Nat.testBit_two_pow]; exact decide_eq_false (by omega)
    rw [h127, h128, Bool.or_false, Bool.and_true]
  · have h127 : (127 : Nat).testBit i = false := by
      have : (127 : Nat) = 2 ^ 7 - 1 := by decide
      rw [this, Nat.testBit_two_pow_sub_one]; exact decide_eq_false hi
    have hPowLe : 2 ^ 7 ≤ 2 ^ i := Nat.pow_le_pow_right (by omega : 0 < 2) (by omega : 7 ≤ i)
    have hB : b.toNat.testBit i = false := Nat.testBit_lt_two_pow (by omega : b.toNat < 2 ^ i)
    rw [h127, hB, Bool.and_false]

private theorem encodeMinimalLE_neg_eq (n : Nat) (hPos : n > 0) :
    ∃ bs last,
      (encodeMinimalLE (Int.ofNat n)).toList = bs ++ [last] ∧
      (encodeMinimalLE (-(Int.ofNat n))).toList = bs ++ [last ||| 0x80] ∧
      last.toNat < 128 := by
  have hNePos : (Int.ofNat n) ≠ 0 := Int.ofNat_ne_zero.mpr (by omega)
  have hNeNeg : (-(Int.ofNat n)) ≠ 0 := by rw [Int.ofNat_eq_natCast]; omega
  have hAbsPos : (Int.ofNat n).natAbs = n := rfl
  have hAbsNeg : (-(Int.ofNat n)).natAbs = n := by rw [Int.ofNat_eq_natCast]; omega
  have hNotNeg : ¬ ((Int.ofNat n) < 0) := by rw [Int.ofNat_eq_natCast]; omega
  have hIsNeg : -(Int.ofNat n) < 0 := by rw [Int.ofNat_eq_natCast]; omega
  unfold encodeMinimalLE
  simp only [hNePos, hNeNeg, ↓reduceIte, hAbsPos, hAbsNeg, hNotNeg, hIsNeg]
  cases hRev : (absToBytesLE n).reverse with
  | nil =>
      have hLen : (absToBytesLE n).length > 0 := by
        rw [absToBytesLE]; simp [show n ≠ 0 by omega]
      have hRevLen := congrArg List.length hRev
      rw [List.length_reverse] at hRevLen
      simp only [List.length_nil] at hRevLen
      omega
  | cons b revRest =>
      have hOrig : absToBytesLE n = revRest.reverse ++ [b] := by
        have := congrArg List.reverse hRev; simpa using this
      by_cases hHigh : (b &&& 0x80) ≠ 0
      · have hEqF : ¬ ((b &&& 0x80) = 0) := hHigh
        refine ⟨revRest.reverse ++ [b], 0x00, ?_, ?_, by decide⟩
        · simp [hHigh, ba_toList_mk, List.append_assoc]
        · simp [hHigh, ba_toList_mk, List.append_assoc,
            show ((0x00 : UInt8) ||| 0x80) = 0x80 by decide]
      · have hZero : (b &&& 0x80) = 0 := Classical.not_not.mp hHigh
        have hLt128 : b.toNat < 128 := uint8_lt128_of_and80_zero b hZero
        refine ⟨revRest.reverse, b, ?_, ?_, hLt128⟩
        · simp [hZero, ba_toList_mk, hOrig]
        · simp [hZero, ba_toList_mk]

/-- Exact `num2binEncode?` for any signed `x` with `x.natAbs < 128 * 256^k`:
always returns `some enc` of size `k + 1` whose low `k` bytes equal
`encodeLEList k x.natAbs`. -/
theorem num2binEncode?_signed_ok (k : Nat) (x : Int) (hLt : x.natAbs < 128 * 256 ^ k) :
    ∃ enc, num2binEncode? x (k + 1) = some enc ∧ enc.size = k + 1 ∧
      (enc.extract 0 k).toList = encodeLEList k x.natAbs := by
  have hOfNat := num2binEncode?_ofNat_eq k x.natAbs hLt
  by_cases hx : 0 ≤ x
  · have hEq : x = Int.ofNat x.natAbs := by rw [Int.ofNat_eq_natCast]; omega
    rw [hEq, hOfNat]
    refine ⟨ByteArray.mk (encodeLEList (k + 1) x.natAbs).toArray, rfl, ?_, ?_⟩
    · rw [ba_size_mk, encodeLEList_length]
    · rw [ba_toList_extract, ba_toList_mk, Nat.sub_zero, List.drop_zero]
      have hTake : ∀ m n, (encodeLEList (m + 1) n).take m = encodeLEList m n := by
        intro m
        induction m with
        | zero => intro _; simp [encodeLEList]
        | succ m' ih =>
            intro n
            unfold encodeLEList
            rw [List.take_succ_cons, ih (n / 256)]
      exact hTake k x.natAbs
  · have hPos : x.natAbs > 0 := by omega
    have hEq : x = -(Int.ofNat x.natAbs) := by rw [Int.ofNat_eq_natCast]; omega
    obtain ⟨bs, last, hPosL, hNegL, hLastLt⟩ := encodeMinimalLE_neg_eq x.natAbs hPos
    have hSzEq : (encodeMinimalLE (-(Int.ofNat x.natAbs))).size =
        (encodeMinimalLE (Int.ofNat x.natAbs)).size := by
      rw [← ba_toList_length, ← ba_toList_length, hPosL, hNegL]; simp
    have hSzLe : (encodeMinimalLE (Int.ofNat x.natAbs)).size ≤ k + 1 := by
      by_cases hGt : (encodeMinimalLE (Int.ofNat x.natAbs)).size > k + 1
      · unfold num2binEncode? at hOfNat
        have hNe0 : (Int.ofNat x.natAbs) ≠ 0 := Int.ofNat_ne_zero.mpr (by omega)
        rw [if_neg hNe0, if_pos hGt] at hOfNat
        cases hOfNat
      · omega
    have hPosPad : bs ++ [last] ++ List.replicate (k + 1 - (bs.length + 1)) (0 : UInt8) =
        encodeLEList (k + 1) x.natAbs := by
      unfold num2binEncode? at hOfNat
      have hNe0 : (Int.ofNat x.natAbs) ≠ 0 := Int.ofNat_ne_zero.mpr (by omega)
      have hNotGt : ¬ ((encodeMinimalLE (Int.ofNat x.natAbs)).size > k + 1) := by omega
      have hNN : ¬ ((Int.ofNat x.natAbs) < 0) := by rw [Int.ofNat_eq_natCast]; omega
      have hRevP : (encodeMinimalLE (Int.ofNat x.natAbs)).toList.reverse = last :: bs.reverse := by
        rw [hPosL, List.reverse_append, List.reverse_singleton, List.singleton_append]
      have hStrip : last &&& 0x7f = last := uint8_and7f_of_lt128 last hLastLt
      have hLenP : (encodeMinimalLE (Int.ofNat x.natAbs)).size = bs.length + 1 := by
        rw [← ba_toList_length, hPosL]; simp
      rw [if_neg hNe0, if_neg hNotGt] at hOfNat
      dsimp only at hOfNat
      rw [hRevP] at hOfNat
      dsimp only at hOfNat
      rw [List.reverse_reverse, hStrip, hLenP] at hOfNat
      by_cases hPad0 : k + 1 - (bs.length + 1) = 0
      · rw [if_pos hPad0, if_neg hNN] at hOfNat
        have hInj := Option.some.inj hOfNat
        have hTL := congrArg ByteArray.toList hInj
        rw [ba_toList_mk, ba_toList_mk] at hTL
        simpa [hPad0] using hTL
      · rw [if_neg hPad0, if_neg hNN] at hOfNat
        have hInj := Option.some.inj hOfNat
        have hTL := congrArg ByteArray.toList hInj
        rw [ba_toList_mk, ba_toList_mk] at hTL
        have hDrop : (List.replicate (k + 1 - (bs.length + 1)) (0 : UInt8)).dropLast ++ [(0 : UInt8)] =
            List.replicate (k + 1 - (bs.length + 1)) (0 : UInt8) := by
          generalize hM : k + 1 - (bs.length + 1) = m at hPad0 ⊢
          cases m with | zero => exact absurd rfl hPad0 | succ m' => rw [List.replicate_succ', List.dropLast_concat]
        rw [List.append_assoc, List.append_assoc, hDrop, ← List.append_assoc] at hTL
        exact hTL
    rw [hEq]
    unfold num2binEncode?
    have hNeNeg : (-(Int.ofNat x.natAbs)) ≠ 0 := by rw [Int.ofNat_eq_natCast]; omega
    have hNotGtNeg : ¬ ((encodeMinimalLE (-(Int.ofNat x.natAbs))).size > k + 1) := by omega
    have hIsNeg : -(Int.ofNat x.natAbs) < 0 := by rw [Int.ofNat_eq_natCast]; omega
    have hRevN : (encodeMinimalLE (-(Int.ofNat x.natAbs))).toList.reverse = (last ||| 0x80) :: bs.reverse := by
      rw [hNegL, List.reverse_append, List.reverse_singleton, List.singleton_append]
    have hLenN : (encodeMinimalLE (-(Int.ofNat x.natAbs))).size = bs.length + 1 := by
      rw [← ba_toList_length, hNegL]; simp
    have hStripN : (last ||| 0x80) &&& 0x7f = last := uint8_or80_and7f last hLastLt
    have hTakeK : ∀ m n, (encodeLEList (m + 1) n).take m = encodeLEList m n := by
      intro m
      induction m with
      | zero => intro _; simp [encodeLEList]
      | succ m' ih =>
          intro n
          unfold encodeLEList
          rw [List.take_succ_cons, ih (n / 256)]
    have hAbsNegN : (-(Int.ofNat x.natAbs)).natAbs = x.natAbs := by
      rw [Int.ofNat_eq_natCast]; omega
    rw [if_neg hNeNeg, if_neg hNotGtNeg]
    dsimp only
    rw [hRevN]
    dsimp only
    rw [List.reverse_reverse, hStripN, hLenN]
    by_cases hPad0 : k + 1 - (bs.length + 1) = 0
    · rw [if_pos hPad0, if_pos hIsNeg]
      refine ⟨ByteArray.mk (bs ++ [last ||| 0x80]).toArray, rfl, ?_, ?_⟩
      · rw [ba_size_mk]; simp; omega
      · rw [ba_toList_extract, ba_toList_mk, Nat.sub_zero, List.drop_zero, hAbsNegN]
        have hBsLen : bs.length = k := by omega
        rw [List.take_append_of_le_length (by omega), List.take_of_length_le (by omega)]
        have hFromPos := congrArg (List.take k) hPosPad
        rw [hPad0, List.replicate_zero, List.append_nil, hTakeK,
            List.take_append_of_le_length (by omega), List.take_of_length_le (by omega)] at hFromPos
        exact hFromPos
    · rw [if_neg hPad0, if_pos hIsNeg]
      refine ⟨ByteArray.mk ((bs ++ [last] ++ (List.replicate (k + 1 - (bs.length + 1)) (0 : UInt8)).dropLast) ++ [0x80]).toArray, rfl, ?_, ?_⟩
      · rw [ba_size_mk]; simp; omega
      · rw [ba_toList_extract, ba_toList_mk, Nat.sub_zero, List.drop_zero, hAbsNegN]
        have hLenPre : (bs ++ [last] ++ (List.replicate (k + 1 - (bs.length + 1)) (0 : UInt8)).dropLast).length = k := by
          simp; omega
        rw [List.take_append_of_le_length (by omega), List.take_of_length_le (by omega)]
        have hFromPos := congrArg (List.take k) hPosPad
        rw [hTakeK] at hFromPos
        have hRepSplit : List.replicate (k + 1 - (bs.length + 1)) (0 : UInt8) =
            (List.replicate (k + 1 - (bs.length + 1)) (0 : UInt8)).dropLast ++ [(0 : UInt8)] := by
          generalize hM : k + 1 - (bs.length + 1) = m at hPad0 ⊢
          cases m with | zero => exact absurd rfl hPad0 | succ m' => rw [List.replicate_succ', List.dropLast_concat]
        rw [hRepSplit, ← List.append_assoc,
            List.take_append_of_le_length (by omega), List.take_of_length_le (by omega)] at hFromPos
        exact hFromPos

/-- When `x.natAbs ≥ 128 * 256^k`, `num2binEncode? x (k + 1)` returns `none`. -/
theorem num2binEncode?_signed_none (k : Nat) (x : Int) (hGe : ¬ (x.natAbs < 128 * 256 ^ k)) :
    num2binEncode? x (k + 1) = none := by
  have hPos : x.natAbs > 0 := by
    have : 128 * 256 ^ k > 0 := Nat.mul_pos (by omega) (Nat.pow_pos (by omega))
    omega
  have hNe0 : x ≠ 0 := by omega
  have hDecodeBound : ∀ (xs : List UInt8) (hNe : xs ≠ []),
      (xs.getLast hNe).toNat < 128 →
      decodeMagnitudeLE xs < 128 * 256 ^ (xs.length - 1) := by
    intro xs hNe hLast
    induction xs with
    | nil => exact absurd rfl hNe
    | cons b rest ih =>
        cases rest with
        | nil =>
            simp only [List.getLast_singleton] at hLast
            simp [decodeMagnitudeLE]; omega
        | cons b2 r2 =>
            have hRNe : (b2 :: r2) ≠ [] := by simp
            have hLast' : ((b2 :: r2).getLast hRNe).toNat < 128 := by
              simpa [List.getLast_cons hRNe] using hLast
            have hRec := ih hRNe hLast'
            simp only [decodeMagnitudeLE, List.length_cons] at hRec ⊢
            have hBLt := UInt8.toNat_lt b
            have hPow : 256 ^ (r2.length + 1) = 256 * 256 ^ r2.length := by
              rw [Nat.pow_succ, Nat.mul_comm]
            have hSub : r2.length + 1 + 1 - 1 = r2.length + 1 := by omega
            have hSub2 : r2.length + 1 - 1 = r2.length := by omega
            rw [hSub, hPow]; rw [hSub2] at hRec
            omega
  have hAbsDec : ∀ n, decodeMagnitudeLE (absToBytesLE n) = n := by
    intro n
    induction n using Nat.strongRecOn with
    | ind m ih =>
        by_cases hm : m = 0
        · subst hm; rw [absToBytesLE]; simp [decodeMagnitudeLE]
        · rw [absToBytesLE]
          simp only [hm, ↓reduceDIte, decodeMagnitudeLE]
          have hShr : m >>> 8 = m / 256 := by
            rw [Nat.shiftRight_eq_div_pow]
          have hAnd : m &&& 0xff = m % 256 := by
            have : (0xff : Nat) = 2 ^ 8 - 1 := by decide
            rw [this, Nat.and_two_pow_sub_one_eq_mod]
          rw [hShr, hAnd, ih (m / 256) (Nat.div_lt_self (by omega) (by omega))]
          have hMod : (UInt8.ofNat (m % 256)).toNat = m % 256 := by
            simp
          rw [hMod]; omega
  have hSzGt : (encodeMinimalLE x).size > k + 1 := by
    have hSzAbs : (encodeMinimalLE x).size = (encodeMinimalLE (Int.ofNat x.natAbs)).size := by
      by_cases hx : 0 ≤ x
      · have hEqX : x = Int.ofNat x.natAbs := by rw [Int.ofNat_eq_natCast]; omega
        conv => lhs; rw [hEqX]
      · have hEqX : x = -(Int.ofNat x.natAbs) := by rw [Int.ofNat_eq_natCast]; omega
        conv => lhs; rw [hEqX]
        obtain ⟨bs, last, hP, hN, _⟩ := encodeMinimalLE_neg_eq x.natAbs hPos
        rw [← ba_toList_length, ← ba_toList_length, hP, hN]; simp
    rw [hSzAbs]
    unfold encodeMinimalLE
    have hNeN : (Int.ofNat x.natAbs) ≠ 0 := Int.ofNat_ne_zero.mpr (by omega)
    have hNN : ¬ ((Int.ofNat x.natAbs) < 0) := by rw [Int.ofNat_eq_natCast]; omega
    have hAbsId : (Int.ofNat x.natAbs).natAbs = x.natAbs := rfl
    simp only [hNeN, hNN, hAbsId, ↓reduceIte]
    have hAbsNe : absToBytesLE x.natAbs ≠ [] := by
      rw [absToBytesLE]; simp [show x.natAbs ≠ 0 by omega]
    cases hRev : (absToBytesLE x.natAbs).reverse with
    | nil =>
        have hLen0 : (absToBytesLE x.natAbs).length = 0 := by
          have := congrArg List.length hRev; simpa using this
        exact absurd (List.length_eq_zero_iff.mp hLen0) hAbsNe
    | cons b revRest =>
        have hEqOrig : absToBytesLE x.natAbs = revRest.reverse ++ [b] := by
          have := congrArg List.reverse hRev; simpa using this
        dsimp only
        by_cases hHigh : (b &&& 0x80) ≠ 0
        · rw [if_pos hHigh]
          simp only [ba_size_mk, List.length_append, List.length_reverse, List.length_cons, List.length_nil]
          have hBound256 : ∀ (xs : List UInt8), decodeMagnitudeLE xs < 256 ^ xs.length := by
            intro xs
            induction xs with
            | nil => simp [decodeMagnitudeLE]
            | cons c rs ihr =>
                simp only [decodeMagnitudeLE, List.length_cons]
                have hPow : 256 ^ (rs.length + 1) = 256 * 256 ^ rs.length := by
                  rw [Nat.pow_succ, Nat.mul_comm]
                have hCLt := UInt8.toNat_lt c
                rw [hPow]; omega
          have hLt256 := hBound256 (absToBytesLE x.natAbs)
          rw [hAbsDec, hEqOrig] at hLt256
          simp only [List.length_append, List.length_reverse, List.length_singleton] at hLt256
          by_cases hLe : revRest.length + 1 ≤ k
          · have hPowLe : 256 ^ (revRest.length + 1) ≤ 256 ^ k :=
              Nat.pow_le_pow_right (by omega) hLe
            have : 128 * 256 ^ k ≤ x.natAbs := by omega
            omega
          · omega
        · rw [if_neg hHigh]
          simp only [ba_size_mk, hEqOrig, List.length_append, List.length_reverse, List.length_singleton]
          have hLastLt : b.toNat < 128 := uint8_lt128_of_and80_zero b (Classical.not_not.mp hHigh)
          have hLtB := hDecodeBound (absToBytesLE x.natAbs) hAbsNe (by
            have hGL : (absToBytesLE x.natAbs).getLast hAbsNe = b := by simp [hEqOrig]
            rw [hGL]; exact hLastLt)
          rw [hAbsDec, hEqOrig] at hLtB
          simp only [List.length_append, List.length_reverse, List.length_singleton, Nat.add_sub_cancel] at hLtB
          by_cases hLe : revRest.length ≤ k
          · have hPowLe : 256 ^ revRest.length ≤ 256 ^ k :=
              Nat.pow_le_pow_right (by omega) hLe
            have : 128 * 256 ^ k ≤ x.natAbs := by omega
            omega
          · omega
  unfold num2binEncode?
  simp [hNe0, hSzGt]

private theorem encodeLEList_getElem :
    ∀ (k n i : Nat) (hi : i < k),
      (encodeLEList k n)[i]'(by rw [encodeLEList_length]; exact hi) =
      ((n / 256 ^ i) % 256).toUInt8
  | 0, _, _, hi => by omega
  | k + 1, n, 0, _ => by simp [encodeLEList, UInt8.ofNat]
  | k + 1, n, i + 1, hi => by
      simp only [encodeLEList, List.getElem_cons_succ]
      rw [encodeLEList_getElem k (n / 256) i (by omega), Nat.div_div_eq_div_mul]
      have hPow : 256 * 256 ^ i = 256 ^ (i + 1) := by rw [Nat.pow_succ, Nat.mul_comm]
      rw [hPow]

theorem revBytes_encodeLEList_32 (n : Nat) :
    revBytes (ByteArray.mk (encodeLEList 32 n).toArray) = Secp256k1.be32OfNat n := by
  apply byteArray_eq_of_toList_eq
  rw [revBytes_toList, ba_toList_mk]
  unfold Secp256k1.be32OfNat
  rw [ba_toList_mk]
  apply List.ext_getElem
  · simp [encodeLEList_length]
  · intro i hi1 hi2
    have hLt32 : i < 32 := by simpa using hi2
    rw [List.getElem_reverse]
    have hLen : (encodeLEList 32 n).length = 32 := encodeLEList_length 32 n
    have hIdx : (encodeLEList 32 n).length - 1 - i = 31 - i := by omega
    simp only [hIdx]
    rw [encodeLEList_getElem 32 n (31 - i) (by omega)]
    have hPowEq : 256 ^ (31 - i) = 2 ^ (8 * (31 - i)) := by
      rw [Nat.pow_mul]
    rw [hPowEq]
    rcases (show i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨
                 i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 ∨ i = 12 ∨ i = 13 ∨ i = 14 ∨ i = 15 ∨
                 i = 16 ∨ i = 17 ∨ i = 18 ∨ i = 19 ∨ i = 20 ∨ i = 21 ∨ i = 22 ∨ i = 23 ∨
                 i = 24 ∨ i = 25 ∨ i = 26 ∨ i = 27 ∨ i = 28 ∨ i = 29 ∨ i = 30 ∨ i = 31 by omega) with
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl

theorem be32OfNat_eq_intToBE32 (a : Int) (hLo : 0 ≤ a) (hHi : a < Secp256k1.FIELD_P) :
    Secp256k1.be32OfNat a.natAbs = Secp256k1.intToBE32 a := by
  have hMod : Secp256k1.fieldMod a = a := by
    unfold Secp256k1.FIELD_P at hHi
    unfold Secp256k1.fieldMod Secp256k1.FIELD_P
    omega
  have hEq : a = Int.ofNat a.natAbs := by rw [Int.ofNat_eq_natCast]; omega
  unfold Secp256k1.be32OfNat Secp256k1.intToBE32
  rw [hMod]
  have hByte : ∀ shift, ((a / (2 ^ shift : Int)) % 256).toNat = (a.natAbs / (2 ^ shift)) % 256 := by
    intro shift
    rw [hEq]
    have hPow : (2 ^ shift : Int) = Int.ofNat (2 ^ shift) := by
      simp [Int.ofNat_eq_natCast]
    rw [hPow]
    have hDiv : Int.ofNat a.natAbs / Int.ofNat (2 ^ shift) = Int.ofNat (a.natAbs / 2 ^ shift) := rfl
    rw [hDiv]
    have hMod256 : Int.ofNat (a.natAbs / 2 ^ shift) % (256 : Int) =
        Int.ofNat ((a.natAbs / 2 ^ shift) % 256) := rfl
    rw [hMod256]; rfl
  simp only [hByte]

set_option exponentiation.threshold 512 in
private theorem pow2_263_eq : 128 * 256 ^ 32 = 2 ^ 263 := by decide

set_option exponentiation.threshold 512 in
private theorem field_p_lt_pow263 : Secp256k1.FIELD_P < (2 ^ 263 : Int) := by decide

/-- Shared operational lemma for encoding a single integer `x` into 32-byte BE:
`[push 33, OP_NUM2BIN, push 32, OP_SPLIT, drop] ++ emitReverse32Ops`. -/
theorem runOps_intToBE32Ops_valid (s : StackState) (x : Int) (rest : List Value)
    (hLt : x.natAbs < 2 ^ 263)
    (hStk : s.stack = .vBigint x :: rest) :
    runOps ([.push (.bigint 33), .opcode "OP_NUM2BIN", .push (.bigint 32), .opcode "OP_SPLIT", .drop]
            ++ emitReverse32Ops) s =
      .ok { s with stack := .vBytes (Secp256k1.be32OfNat x.natAbs) :: rest } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  rw [Stack.Eval.runOps_append]
  have hLt' : x.natAbs < 128 * 256 ^ 32 := by
    have hEq := pow2_263_eq
    omega
  obtain ⟨enc, hEnc, hEncSz, hExt32⟩ := num2binEncode?_signed_ok 32 x hLt'
  have h33NN : ¬ ((33 : Int) < 0) := by decide
  have h33TN : (33 : Int).toNat = 33 := rfl
  have h32NN : ¬ ((32 : Int) < 0) := by decide
  have h32TN : (32 : Int).toNat = 32 := rfl
  have hNotGt : ¬ (32 > enc.size) := by omega
  have hPre :
      runOps [.push (.bigint 33), .opcode "OP_NUM2BIN", .push (.bigint 32), .opcode "OP_SPLIT", .drop]
        { stack := .vBigint x :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes (enc.extract 0 32) :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, applyDrop,
      asNum?, asInt?, asBytes?, asBytesNum?, asNonNegativeNatNum?,
      h33NN, h33TN, h32NN, h32TN, hEnc, hNotGt]
  rw [hPre]; simp only []
  have hSz32 : 32 ≤ (enc.extract 0 32).size := by
    rw [ba_size_extract enc 0 32 (by omega) (by omega)]; omega
  rw [runOps_emitReverse32Ops_valid _ (enc.extract 0 32) rest hSz32 rfl]
  have hEqEnc : (enc.extract 0 32).extract 0 32 = ByteArray.mk (encodeLEList 32 x.natAbs).toArray := by
    apply byteArray_eq_of_toList_eq
    rw [ba_toList_extract, hExt32, ba_toList_mk]
    simp only [Nat.sub_zero, List.drop_zero]
    rw [List.take_of_length_le (by rw [encodeLEList_length]; exact Nat.le_refl _)]
  rw [hEqEnc, revBytes_encodeLEList_32]

theorem runOps_intToBE32Ops_abort (s : StackState) (x : Int) (rest : List Value)
    (hGe : ¬ (x.natAbs < 2 ^ 263))
    (hStk : s.stack = .vBigint x :: rest) :
    ∃ e, runOps ([.push (.bigint 33), .opcode "OP_NUM2BIN", .push (.bigint 32), .opcode "OP_SPLIT", .drop]
                 ++ emitReverse32Ops) s = .error e := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  rw [Stack.Eval.runOps_append]
  have hGe' : ¬ (x.natAbs < 128 * 256 ^ 32) := by
    have hEq := pow2_263_eq
    omega
  have hNone := num2binEncode?_signed_none 32 x hGe'
  have h33NN : ¬ ((33 : Int) < 0) := by decide
  have h33TN : (33 : Int).toNat = 33 := rfl
  have hPre :
      runOps [.push (.bigint 33), .opcode "OP_NUM2BIN", .push (.bigint 32), .opcode "OP_SPLIT", .drop]
        { stack := .vBigint x :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .error (.unsupported "OP_NUM2BIN: value does not fit target size") := by
    simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
      asNum?, asInt?, h33NN, h33TN, hNone]
  rw [hPre]; exact ⟨_, rfl⟩

/-! ## 2. Modular Exponentiation Algebra (`fieldPowNat` & `fieldInv`) -/

theorem fieldP_eq : Ec.fieldP = Secp256k1.FIELD_P := rfl
theorem curveN_eq : Ec.curveN = Secp256k1.CURVE_N := rfl

theorem fieldMod_bounds (a : Int) :
    0 ≤ Secp256k1.fieldMod a ∧ Secp256k1.fieldMod a < Secp256k1.FIELD_P := by
  unfold Secp256k1.fieldMod Secp256k1.FIELD_P
  omega

theorem fieldMod_idem (a : Int) :
    Secp256k1.fieldMod (Secp256k1.fieldMod a) = Secp256k1.fieldMod a := by
  have ⟨hLo, hHi⟩ := fieldMod_bounds a
  unfold Secp256k1.fieldMod Secp256k1.FIELD_P at hLo hHi ⊢
  omega

theorem fieldMod_eq_emod (a : Int) :
    Secp256k1.fieldMod a = a % Secp256k1.FIELD_P := by
  unfold Secp256k1.fieldMod Secp256k1.FIELD_P
  omega

theorem fieldMul_mod_left (a b : Int) :
    Secp256k1.fieldMul (Secp256k1.fieldMod a) b = Secp256k1.fieldMul a b := by
  unfold Secp256k1.fieldMul
  rw [fieldMod_eq_emod, fieldMod_eq_emod, fieldMod_eq_emod, Int.mul_emod, Int.emod_emod, ← Int.mul_emod]

theorem fieldMul_mod_right (a b : Int) :
    Secp256k1.fieldMul a (Secp256k1.fieldMod b) = Secp256k1.fieldMul a b := by
  unfold Secp256k1.fieldMul
  rw [fieldMod_eq_emod, fieldMod_eq_emod, fieldMod_eq_emod, Int.mul_emod, Int.emod_emod, ← Int.mul_emod]

theorem fieldMul_assoc (a b c : Int) :
    Secp256k1.fieldMul (Secp256k1.fieldMul a b) c =
    Secp256k1.fieldMul a (Secp256k1.fieldMul b c) := by
  unfold Secp256k1.fieldMul
  rw [fieldMod_eq_emod, fieldMod_eq_emod, fieldMod_eq_emod, fieldMod_eq_emod]
  rw [Int.mul_emod (a * b % FIELD_P), Int.emod_emod, ← Int.mul_emod]
  rw [Int.mul_emod a (b * c % FIELD_P), Int.emod_emod, ← Int.mul_emod, Int.mul_assoc]

theorem fieldPowNat_add (a : Int) (m n : Nat) :
    Secp256k1.fieldPowNat a (m + n) =
    if m + n = 0 then 1
    else Secp256k1.fieldMul (Secp256k1.fieldPowNat a m) (Secp256k1.fieldPowNat a n) := by
  induction m with
  | zero =>
      simp only [Nat.zero_add, Secp256k1.fieldPowNat]
      cases n with
      | zero => simp [Secp256k1.fieldPowNat]
      | succ k =>
          simp only [Nat.succ_ne_zero, ↓reduceIte,
            Secp256k1.fieldPowNat, Secp256k1.fieldMul, Int.one_mul, fieldMod_idem]
  | succ m' ih =>
      simp only [Nat.succ_add, Nat.succ_ne_zero, ↓reduceIte,
        Secp256k1.fieldPowNat]
      rw [ih]
      by_cases h0 : m' + n = 0
      · have hm0 : m' = 0 := by omega
        have hn0 : n = 0 := by omega
        subst hm0; subst hn0
        simp [Secp256k1.fieldPowNat, Secp256k1.fieldMul, fieldMod_idem]
      · simp only [h0, ↓reduceIte, fieldMul_assoc]

theorem fieldPowNat_double (a : Int) (e : Nat) (he : e ≥ 1) :
    Secp256k1.fieldMul (Secp256k1.fieldPowNat a e) (Secp256k1.fieldPowNat a e) =
    Secp256k1.fieldPowNat a (2 * e) := by
  have h := fieldPowNat_add a e e
  have hNe : e + e ≠ 0 := by omega
  simp only [hNe, ↓reduceIte] at h
  rw [show 2 * e = e + e by omega, h]

theorem fieldPowNat_succ_mul (a : Int) (e : Nat) :
    Secp256k1.fieldMul (Secp256k1.fieldPowNat a e) a = Secp256k1.fieldPowNat a (e + 1) := by
  have hComm : Secp256k1.fieldMul (Secp256k1.fieldPowNat a e) a =
      Secp256k1.fieldMul a (Secp256k1.fieldPowNat a e) := by
    unfold Secp256k1.fieldMul; rw [Int.mul_comm]
  rw [hComm]; rfl

theorem fieldPowNat_one (a : Int) :
    Secp256k1.fieldPowNat (Secp256k1.fieldMod a) 1 = Secp256k1.fieldMod a := by
  simp [Secp256k1.fieldPowNat, Secp256k1.fieldMul, fieldMod_idem]

/-! ## 3. Field Arithmetic Operations over `TrackerSim` -/

private theorem tmod_add_tmod_eq_emod (a m : Int) (hm : 0 < m) :
    Int.tmod (Int.tmod a m + m) m = a % m := by
  by_cases ha : 0 ≤ a
  · rw [Int.tmod_eq_emod_of_nonneg ha]
    have hGe : 0 ≤ a % m := Int.emod_nonneg a (by omega)
    rw [Int.tmod_eq_emod_of_nonneg (by omega), Int.add_emod_right, Int.emod_emod]
  · have hNeg : 0 ≤ -a := by omega
    have hT : a.tmod m = -((-a) % m) := by
      have := Int.neg_tmod (-a) m
      rw [Int.neg_neg] at this
      rw [this, Int.tmod_eq_emod_of_nonneg hNeg]
    rw [hT]
    have hLt : (-a) % m < m := Int.emod_lt_of_pos (-a) hm
    have hGe : 0 ≤ (-a) % m := Int.emod_nonneg (-a) (by omega)
    rw [Int.tmod_eq_emod_of_nonneg (by omega), Int.add_emod_right]
    have h1 := Int.emod_add_mul_ediv (-a) m
    by_cases hZ : (-a) % m = 0
    · rw [hZ] at h1 ⊢
      have hDiv : a % m = 0 := by
        have hEq : a = m * -((-a) / m) := by rw [Int.mul_neg]; omega
        rw [hEq, Int.mul_emod_right]
      simp [hDiv]
    · have hLhs : (-((-a) % m)) % m = m - (-a) % m := by
        rw [← Int.add_emod_right, show -((-a) % m) + m = m - (-a) % m by omega,
            Int.emod_eq_of_lt (by omega) (by omega)]
      have hRhs : a % m = m - (-a) % m := by
        have hEq : a = m * (-((-a) / m) - 1) + (m - (-a) % m) := by
          rw [Int.mul_sub, Int.mul_neg, Int.mul_one]; omega
        calc a % m = (m * (-((-a) / m) - 1) + (m - (-a) % m)) % m := congrArg (· % m) hEq
          _ = (m - (-a) % m) % m := Int.mul_add_emod_self_left _ _ _
          _ = m - (-a) % m := Int.emod_eq_of_lt (by omega) (by omega)
      rw [hLhs, hRhs]

private theorem tmod2_ne_zero_iff_emod2_ne_zero (q : Int) :
    Int.tmod q 2 ≠ 0 ↔ q % 2 ≠ 0 := by
  cases q with
  | ofNat n =>
      simp only [Int.ofNat_eq_natCast, Int.tmod_eq_emod_of_nonneg (Int.natCast_nonneg n)]
  | negSucc n =>
      rw [Int.negSucc_eq]
      have hT : Int.tmod (-((n : Int) + 1)) 2 = -(((n : Int) + 1) % 2) := by
        rw [Int.neg_tmod, Int.tmod_eq_emod_of_nonneg (by omega)]
      rw [hT]
      omega

theorem runOps_fieldModOps_raw (s : StackState) (a m : Int) (rest : List Value)
    (hm : m ≠ 0)
    (hStk : s.stack = .vBigint m :: .vBigint a :: rest) :
    runOps fieldModOps s =
      .ok { s with stack := .vBigint (Int.tmod (Int.tmod a m + m) m) :: rest } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hmB : (m == 0) = false := beq_false_of_ne hm
  simp [fieldModOps, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
    applyOver, applyRot, applyDrop, applySwap, liftIntBinNum, asNum?, asInt?, hmB]

theorem runOps_fieldModOps (s : StackState) (a m : Int) (rest : List Value)
    (hm : 0 < m)
    (hStk : s.stack = .vBigint m :: .vBigint a :: rest) :
    runOps fieldModOps s =
      .ok { s with stack := .vBigint (((a % m) + m) % m) :: rest } := by
  rw [runOps_fieldModOps_raw s a m rest (by omega) hStk, tmod_add_tmod_eq_emod a m hm,
      Int.add_emod_right, Int.emod_emod]

theorem runOps_fieldModOps_zero (s : StackState) (a : Int) (rest : List Value)
    (hStk : s.stack = .vBigint 0 :: .vBigint a :: rest) :
    runOps fieldModOps s = .error .divByZero := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  simp [fieldModOps, runOps, stepNonIf, runOpcode, popN, StackState.pop?,
    applyOver, asNum?, asInt?]

theorem trackerRun_fieldMod {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {aName resultName : String} {d : Nat} {a : Int}
    (hRun : TrackerRun t s0 vals rest)
    (hF : Tracker.findDepthAux aName t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBigint a)) :
    TrackerRun (Ec.fieldMod t aName resultName) s0
      (.vBigint (Secp256k1.fieldMod a) :: vals.eraseIdx d) rest ∧
    (Ec.fieldMod t aName resultName).nm.toList.reverse =
      some resultName :: t.nm.toList.reverse.eraseIdx d := by
  have ⟨hTop, hNmTop⟩ := trackerRun_toTop hRun hF hGet
  have hPush := trackerRun_pushInt "_fmod_p" Ec.fieldP hTop
  have hNmPush : (t.toTop aName |>.pushInt "_fmod_p" Ec.fieldP).nm.toList.reverse =
      some "_fmod_p" :: some aName :: t.nm.toList.reverse.eraseIdx d := by
    simp [Tracker.pushInt, Tracker.emit, hNmTop]
  have hLt : d < vals.length := by
    cases h : vals[d]? with
    | none => rw [h] at hGet; cases hGet
    | some _ => exact (List.getElem?_eq_some_iff.mp h).1
  have hLenEr : (vals.eraseIdx d).length = t.nm.size - 1 := by
    rw [List.length_eraseIdx_of_lt hLt, hRun.1]
  have hSzPush : (t.toTop aName |>.pushInt "_fmod_p" Ec.fieldP).nm.size = t.nm.size + 1 := by
    have hL := congrArg List.length hNmPush
    simp only [List.length_reverse, Array.length_toList, List.length_cons] at hL
    have hRevLen : t.nm.toList.reverse.length = t.nm.size := by simp
    have hLtRev : d < t.nm.toList.reverse.length := by rw [hRevLen, ← hRun.1]; exact hLt
    rw [List.length_eraseIdx_of_lt hLtRev, hRevLen] at hL
    have : t.nm.size ≥ 1 := by rw [← hRun.1]; omega
    omega
  have hPPos : 0 < Ec.fieldP := by decide
  refine ⟨?_, ?_⟩
  · unfold Ec.fieldMod Ec.pushFieldP
    apply trackerRun_rawBlock hPush (by simp [hLenEr, hSzPush]; omega)
    exact runOps_fieldModOps _ a Ec.fieldP (vals.eraseIdx d ++ rest) hPPos rfl
  · unfold Ec.fieldMod Ec.pushFieldP
    rw [rawBlock_nm_reverse, hNmPush]; rfl

theorem trackerRun_fieldBinOp {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {aName bName tmpName resultName opcode : String} {da db : Nat} {a b : Int}
    (opFn : Int → Int → Int)
    (hOp : ∀ (st : StackState) (tl : List Value),
      st.stack = .vBigint b :: .vBigint a :: tl →
      runOps [.opcode opcode] st = .ok { st with stack := .vBigint (opFn a b) :: tl })
    (hRun : TrackerRun t s0 vals rest)
    (hFa : Tracker.findDepthAux aName t.nm.toList.reverse = some da)
    (hGa : vals[da]? = some (.vBigint a))
    (hFb : Tracker.findDepthAux bName (some aName :: t.nm.toList.reverse.eraseIdx da) = some db)
    (hGb : (.vBigint a :: vals.eraseIdx da)[db]? = some (.vBigint b))
    (hNeAB : db ≠ 0) :
    let t1 := t.toTop aName
    let t2 := t1.toTop bName
    let t3 := t2.rawBlock 2 (some tmpName) [.opcode opcode]
    let t4 := Ec.fieldMod t3 tmpName resultName
    let remVals := (vals.eraseIdx da).eraseIdx (db - 1)
    let remNm := (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1)
    TrackerRun t4 s0 (.vBigint (Secp256k1.fieldMod (opFn a b)) :: remVals) rest ∧
    t4.nm.toList.reverse = some resultName :: remNm := by
  have ⟨hTop1, hNm1⟩ := trackerRun_toTop hRun hFa hGa
  rw [← hNm1] at hFb
  have ⟨hTop2, hNm2⟩ := trackerRun_toTop hTop1 hFb hGb
  have hDbPos : db = (db - 1) + 1 := by omega
  have hVals2 : (.vBigint b :: (.vBigint a :: vals.eraseIdx da).eraseIdx db) =
      .vBigint b :: .vBigint a :: (vals.eraseIdx da).eraseIdx (db - 1) := by
    conv => lhs; rw [hDbPos]
    rfl
  have hNm2' : (t.toTop aName |>.toTop bName).nm.toList.reverse =
      some bName :: some aName :: (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1) := by
    rw [hNm2, hNm1]
    conv => lhs; rw [hDbPos]
    rfl
  rw [hVals2] at hTop2
  have hLen2 := hTop2.1
  have hRaw : TrackerRun ((t.toTop aName |>.toTop bName).rawBlock 2 (some tmpName) [.opcode opcode]) s0
      (.vBigint (opFn a b) :: (vals.eraseIdx da).eraseIdx (db - 1)) rest := by
    apply trackerRun_rawBlock hTop2 (by simp at hLen2 ⊢; omega)
    exact hOp _ _ rfl
  have hNmRaw : ((t.toTop aName |>.toTop bName).rawBlock 2 (some tmpName) [.opcode opcode]).nm.toList.reverse =
      some tmpName :: (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1) := by
    rw [rawBlock_nm_reverse, hNm2']; rfl
  have hFm := trackerRun_fieldMod hRaw (aName := tmpName) (resultName := resultName) (d := 0)
    (by rw [hNmRaw]; exact findDepthAux_cons_eq _ _) rfl
  simpa [hNmRaw] using hFm

theorem trackerRun_fieldAdd {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {aName bName resultName : String} {da db : Nat} {a b : Int}
    (hRun : TrackerRun t s0 vals rest)
    (hFa : Tracker.findDepthAux aName t.nm.toList.reverse = some da)
    (hGa : vals[da]? = some (.vBigint a))
    (hFb : Tracker.findDepthAux bName (some aName :: t.nm.toList.reverse.eraseIdx da) = some db)
    (hGb : (.vBigint a :: vals.eraseIdx da)[db]? = some (.vBigint b))
    (hNeAB : db ≠ 0) :
    TrackerRun (Ec.fieldAdd t aName bName resultName) s0
      (.vBigint (Secp256k1.fieldAdd a b) :: (vals.eraseIdx da).eraseIdx (db - 1)) rest ∧
    (Ec.fieldAdd t aName bName resultName).nm.toList.reverse =
      some resultName :: (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1) :=
  trackerRun_fieldBinOp (· + ·)
    (fun st tl hs => by cases st; simp only at hs; subst hs; simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
    hRun hFa hGa hFb hGb hNeAB

theorem trackerRun_fieldSub {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {aName bName resultName : String} {da db : Nat} {a b : Int}
    (hRun : TrackerRun t s0 vals rest)
    (hFa : Tracker.findDepthAux aName t.nm.toList.reverse = some da)
    (hGa : vals[da]? = some (.vBigint a))
    (hFb : Tracker.findDepthAux bName (some aName :: t.nm.toList.reverse.eraseIdx da) = some db)
    (hGb : (.vBigint a :: vals.eraseIdx da)[db]? = some (.vBigint b))
    (hNeAB : db ≠ 0) :
    TrackerRun (Ec.fieldSub t aName bName resultName) s0
      (.vBigint (Secp256k1.fieldSub a b) :: (vals.eraseIdx da).eraseIdx (db - 1)) rest ∧
    (Ec.fieldSub t aName bName resultName).nm.toList.reverse =
      some resultName :: (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1) :=
  trackerRun_fieldBinOp (· - ·)
    (fun st tl hs => by cases st; simp only at hs; subst hs; simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
    hRun hFa hGa hFb hGb hNeAB

theorem trackerRun_fieldMul {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {aName bName resultName : String} {da db : Nat} {a b : Int}
    (hRun : TrackerRun t s0 vals rest)
    (hFa : Tracker.findDepthAux aName t.nm.toList.reverse = some da)
    (hGa : vals[da]? = some (.vBigint a))
    (hFb : Tracker.findDepthAux bName (some aName :: t.nm.toList.reverse.eraseIdx da) = some db)
    (hGb : (.vBigint a :: vals.eraseIdx da)[db]? = some (.vBigint b))
    (hNeAB : db ≠ 0) :
    TrackerRun (Ec.fieldMul t aName bName resultName) s0
      (.vBigint (Secp256k1.fieldMul a b) :: (vals.eraseIdx da).eraseIdx (db - 1)) rest ∧
    (Ec.fieldMul t aName bName resultName).nm.toList.reverse =
      some resultName :: (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1) :=
  trackerRun_fieldBinOp (· * ·)
    (fun st tl hs => by cases st; simp only at hs; subst hs; simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
    hRun hFa hGa hFb hGb hNeAB

theorem trackerRun_fieldMulConst2 {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {aName resultName : String} {d : Nat} {a : Int}
    (hRun : TrackerRun t s0 vals rest)
    (hF : Tracker.findDepthAux aName t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBigint a)) :
    TrackerRun (Ec.fieldMulConst t aName 2 resultName) s0
      (.vBigint (Secp256k1.fieldMul a 2) :: vals.eraseIdx d) rest ∧
    (Ec.fieldMulConst t aName 2 resultName).nm.toList.reverse =
      some resultName :: t.nm.toList.reverse.eraseIdx d := by
  have ⟨hTop, hNmTop⟩ := trackerRun_toTop hRun hF hGet
  have hLen := hTop.1
  have hRaw : TrackerRun ((t.toTop aName).rawBlock 1 (some "_fmc_prod") [.opcode "OP_2MUL"]) s0
      (.vBigint (2 * a) :: vals.eraseIdx d) rest := by
    apply trackerRun_rawBlock hTop (by simp at hLen ⊢; omega)
    simp [runOps, stepNonIf, runOpcode, liftIntUnary, StackState.pop?, StackState.push]
  have hNmRaw : ((t.toTop aName).rawBlock 1 (some "_fmc_prod") [.opcode "OP_2MUL"]).nm.toList.reverse =
      some "_fmc_prod" :: t.nm.toList.reverse.eraseIdx d := by
    rw [rawBlock_nm_reverse, hNmTop]; rfl
  have hFm := trackerRun_fieldMod hRaw (aName := "_fmc_prod") (resultName := resultName) (d := 0)
    (by rw [hNmRaw]; exact findDepthAux_cons_eq _ _) rfl
  have hComm : Secp256k1.fieldMod (2 * a) = Secp256k1.fieldMul a 2 := by
    unfold Secp256k1.fieldMul; rw [Int.mul_comm]
  rw [hComm] at hFm
  simpa [Ec.fieldMulConst, hNmRaw] using hFm

theorem trackerRun_fieldMulConst3 {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {aName resultName : String} {d : Nat} {a : Int}
    (hRun : TrackerRun t s0 vals rest)
    (hF : Tracker.findDepthAux aName t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBigint a)) :
    TrackerRun (Ec.fieldMulConst t aName 3 resultName) s0
      (.vBigint (Secp256k1.fieldMul a 3) :: vals.eraseIdx d) rest ∧
    (Ec.fieldMulConst t aName 3 resultName).nm.toList.reverse =
      some resultName :: t.nm.toList.reverse.eraseIdx d := by
  have ⟨hTop, hNmTop⟩ := trackerRun_toTop hRun hF hGet
  have hLen := hTop.1
  have hRaw : TrackerRun ((t.toTop aName).rawBlock 1 (some "_fmc_prod") [.push (.bigint 3), .opcode "OP_MUL"]) s0
      (.vBigint (a * 3) :: vals.eraseIdx d) rest := by
    apply trackerRun_rawBlock hTop (by simp at hLen ⊢; omega)
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  have hNmRaw : ((t.toTop aName).rawBlock 1 (some "_fmc_prod") [.push (.bigint 3), .opcode "OP_MUL"]).nm.toList.reverse =
      some "_fmc_prod" :: t.nm.toList.reverse.eraseIdx d := by
    rw [rawBlock_nm_reverse, hNmTop]; rfl
  have hFm := trackerRun_fieldMod hRaw (aName := "_fmc_prod") (resultName := resultName) (d := 0)
    (by rw [hNmRaw]; exact findDepthAux_cons_eq _ _) rfl
  simpa [Ec.fieldMulConst, Secp256k1.fieldMul, hNmRaw] using hFm

theorem trackerRun_fieldMulBool {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {aName bName resultName : String} {da db : Nat} {a : Int} {b : Bool}
    (hRun : TrackerRun t s0 vals rest)
    (hFa : Tracker.findDepthAux aName t.nm.toList.reverse = some da)
    (hGa : vals[da]? = some (.vBigint a))
    (hFb : Tracker.findDepthAux bName (some aName :: t.nm.toList.reverse.eraseIdx da) = some db)
    (hGb : (.vBigint a :: vals.eraseIdx da)[db]? = some (.vBool b))
    (hNeAB : db ≠ 0) :
    TrackerRun (Ec.fieldMul t aName bName resultName) s0
      (.vBigint (Secp256k1.fieldMul a (if b then 1 else 0)) :: (vals.eraseIdx da).eraseIdx (db - 1)) rest ∧
    (Ec.fieldMul t aName bName resultName).nm.toList.reverse =
      some resultName :: (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1) := by
  have ⟨hTop1, hNm1⟩ := trackerRun_toTop hRun hFa hGa
  rw [← hNm1] at hFb
  have ⟨hTop2, hNm2⟩ := trackerRun_toTop hTop1 hFb hGb
  have hDbPos : db = (db - 1) + 1 := by omega
  have hVals2 : (.vBool b :: (.vBigint a :: vals.eraseIdx da).eraseIdx db) =
      .vBool b :: .vBigint a :: (vals.eraseIdx da).eraseIdx (db - 1) := by
    conv => lhs; rw [hDbPos]
    rfl
  have hNm2' : (t.toTop aName |>.toTop bName).nm.toList.reverse =
      some bName :: some aName :: (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1) := by
    rw [hNm2, hNm1]
    conv => lhs; rw [hDbPos]
    rfl
  rw [hVals2] at hTop2
  have hLen2 := hTop2.1
  have hRaw : TrackerRun ((t.toTop aName |>.toTop bName).rawBlock 2 (some "_fmul_prod") [.opcode "OP_MUL"]) s0
      (.vBigint (a * (if b then 1 else 0)) :: (vals.eraseIdx da).eraseIdx (db - 1)) rest := by
    apply trackerRun_rawBlock hTop2 (by simp at hLen2 ⊢; omega)
    cases b <;> simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  have hNmRaw : ((t.toTop aName |>.toTop bName).rawBlock 2 (some "_fmul_prod") [.opcode "OP_MUL"]).nm.toList.reverse =
      some "_fmul_prod" :: (t.nm.toList.reverse.eraseIdx da).eraseIdx (db - 1) := by
    rw [rawBlock_nm_reverse, hNm2']; rfl
  have hFm := trackerRun_fieldMod hRaw (aName := "_fmul_prod") (resultName := resultName) (d := 0)
    (by rw [hNmRaw]; exact findDepthAux_cons_eq _ _) rfl
  simpa [Ec.fieldMul, Secp256k1.fieldMul, hNmRaw] using hFm

theorem trackerRun_fieldSqr {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {aName resultName : String} {d : Nat} {a : Int}
    (hRun : TrackerRun t s0 vals rest)
    (hF : Tracker.findDepthAux aName t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBigint a))
    (hNe : aName ≠ "_fsqr_copy") :
    TrackerRun (Ec.fieldSqr t aName resultName) s0
      (.vBigint (Secp256k1.fieldMul a a) :: vals.eraseIdx d) rest ∧
    (Ec.fieldSqr t aName resultName).nm.toList.reverse =
      some resultName :: t.nm.toList.reverse.eraseIdx d := by
  have hLk : lookupSlot t.nm.toList.reverse vals aName = some (.vBigint a) := by
    simp [lookupSlot, hF, hGet]
  have ⟨hCopy, hNmCopy⟩ := trackerRun_copyToTop (newName := "_fsqr_copy") hRun hLk
  have hFa : Tracker.findDepthAux aName (t.copyToTop aName "_fsqr_copy").nm.toList.reverse = some (d + 1) := by
    rw [hNmCopy, findDepthAux_cons_ne _ (by simp [Ne.symm hNe]), hF]; rfl
  have hGa : (.vBigint a :: vals)[d + 1]? = some (.vBigint a) := hGet
  have hFb : Tracker.findDepthAux "_fsqr_copy"
      (some aName :: (t.copyToTop aName "_fsqr_copy").nm.toList.reverse.eraseIdx (d + 1)) = some 1 := by
    rw [hNmCopy, List.eraseIdx_cons_succ, findDepthAux_cons_ne _ (by simp [hNe]), findDepthAux_cons_eq]
    rfl
  have hMul := trackerRun_fieldMul (resultName := resultName) hCopy hFa hGa hFb rfl (by omega)
  simpa [Ec.fieldSqr, hNmCopy] using hMul

-- Helper for `t.drop` on TrackerRun + nm
private theorem tracker_nm_drop {t : Tracker} {x : Option String} {xs : List (Option String)}
    (hNm : t.nm.toList.reverse = x :: xs) :
    t.drop.nm.toList.reverse = xs := by
  have hOrig : t.nm.toList = xs.reverse ++ [x] := by
    have := congrArg List.reverse hNm; simpa using this
  simp only [Tracker.drop, Tracker.emit, Array.toList_pop, hOrig, List.dropLast_concat, List.reverse_reverse]

private theorem tracker_nm_rename {t : Tracker} {x : Option String} {xs : List (Option String)} (n : String)
    (hNm : t.nm.toList.reverse = x :: xs) :
    (t.rename n).nm.toList.reverse = some n :: xs := by
  have hSzPos : t.nm.size > 0 := by have hL := congrArg List.length hNm; simp at hL; omega
  unfold Tracker.rename
  simp only [hSzPos, ↓reduceIte, Array.set!_eq_setIfInBounds, Array.toList_setIfInBounds]
  have hEqL : t.nm.toList = xs.reverse ++ [x] := by
    have := congrArg List.reverse hNm; simpa using this
  have hSzE : t.nm.size - 1 = xs.length := by
    have := congrArg List.length hNm; simp at this; omega
  rw [hSzE, hEqL, List.set_append, if_neg (by simp)]
  simp

private theorem tracker_nm_pushInt {t : Tracker} {xs : List (Option String)} (n : String) (v : Int)
    (hNm : t.nm.toList.reverse = xs) :
    (t.pushInt n v).nm.toList.reverse = some n :: xs := by
  simp [Tracker.pushInt, Tracker.emit, hNm]

/-! ### `fieldInvHighLoop`, `fieldInvLowLoop`, `fieldInv` -/

private theorem trackerRun_fieldInvStepSqr {t : Tracker} {s0 : StackState} {rest tailVals : List Value}
    {tailNm : List (Option String)} {a : Int} {e : Nat} (he : e ≥ 1)
    (hRun : TrackerRun t s0 (.vBigint (Secp256k1.fieldPowNat (Secp256k1.fieldMod a) e) :: tailVals) rest)
    (hNm : t.nm.toList.reverse = some "_inv_r" :: tailNm) :
    let t' := (Ec.fieldSqr t "_inv_r" "_inv_r2").rename "_inv_r"
    TrackerRun t' s0 (.vBigint (Secp256k1.fieldPowNat (Secp256k1.fieldMod a) (2 * e)) :: tailVals) rest ∧
    t'.nm.toList.reverse = some "_inv_r" :: tailNm := by
  have hSqr := trackerRun_fieldSqr hRun (aName := "_inv_r") (resultName := "_inv_r2") (d := 0)
    (by rw [hNm]; exact findDepthAux_cons_eq _ _) rfl (by decide)
  rw [fieldPowNat_double _ e he] at hSqr
  have hRen := trackerRun_rename "_inv_r" hSqr.1
  refine ⟨hRen, ?_⟩
  have hNm1 : (Ec.fieldSqr t "_inv_r" "_inv_r2").nm.toList.reverse = some "_inv_r2" :: tailNm := by
    simpa [hNm] using hSqr.2
  have hSzPos : (Ec.fieldSqr t "_inv_r" "_inv_r2").nm.size > 0 := by
    have hL := congrArg List.length hNm1; simp at hL; omega
  unfold Tracker.rename
  simp only [hSzPos, ↓reduceIte, Array.set!_eq_setIfInBounds, Array.toList_setIfInBounds]
  have hRev : ((Ec.fieldSqr t "_inv_r" "_inv_r2").nm.toList.set
      ((Ec.fieldSqr t "_inv_r" "_inv_r2").nm.size - 1) (some "_inv_r")).reverse =
      some "_inv_r" :: tailNm := by
    have hEqL : (Ec.fieldSqr t "_inv_r" "_inv_r2").nm.toList = tailNm.reverse ++ [some "_inv_r2"] := by
      have := congrArg List.reverse hNm1; simpa using this
    have hSzE : (Ec.fieldSqr t "_inv_r" "_inv_r2").nm.size - 1 = tailNm.length := by
      have := congrArg List.length hNm1; simp at this; omega
    rw [hSzE, hEqL, List.set_append, if_neg (by simp)]
    simp
  exact hRev

private theorem trackerRun_fieldInvStepMul {t : Tracker} {s0 : StackState} {rest tailVals : List Value}
    {tailNm : List (Option String)} {aName : String} {a : Int} {e : Nat}
    (hNe1 : aName ≠ "_inv_r") (_hNe2 : aName ≠ "_inv_a")
    (hLkA : lookupSlot tailNm tailVals aName = some (.vBigint a))
    (hRun : TrackerRun t s0 (.vBigint (Secp256k1.fieldPowNat (Secp256k1.fieldMod a) e) :: tailVals) rest)
    (hNm : t.nm.toList.reverse = some "_inv_r" :: tailNm) :
    let t1 := t.copyToTop aName "_inv_a"
    let t2 := (Ec.fieldMul t1 "_inv_r" "_inv_a" "_inv_m").rename "_inv_r"
    TrackerRun t2 s0 (.vBigint (Secp256k1.fieldPowNat (Secp256k1.fieldMod a) (e + 1)) :: tailVals) rest ∧
    t2.nm.toList.reverse = some "_inv_r" :: tailNm := by
  have hLkFull : lookupSlot t.nm.toList.reverse
      (.vBigint (Secp256k1.fieldPowNat (Secp256k1.fieldMod a) e) :: tailVals) aName = some (.vBigint a) := by
    rw [hNm, lookupSlot_cons_ne _ _ _ (by simp [Ne.symm hNe1])]; exact hLkA
  have ⟨hCopy, hNmCopy⟩ := trackerRun_copyToTop (newName := "_inv_a") hRun hLkFull
  rw [hNm] at hNmCopy
  have hFa : Tracker.findDepthAux "_inv_r" (t.copyToTop aName "_inv_a").nm.toList.reverse = some 1 := by
    rw [hNmCopy, findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl
  have hFb : Tracker.findDepthAux "_inv_a"
      (some "_inv_r" :: (t.copyToTop aName "_inv_a").nm.toList.reverse.eraseIdx 1) = some 1 := by
    rw [hNmCopy, List.eraseIdx_cons_succ, List.eraseIdx_zero,
        findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl
  have hMul := trackerRun_fieldMul (resultName := "_inv_m") hCopy hFa rfl hFb rfl (by omega)
  have hPowEq : Secp256k1.fieldMul (Secp256k1.fieldPowNat (Secp256k1.fieldMod a) e) a =
      Secp256k1.fieldPowNat (Secp256k1.fieldMod a) (e + 1) := by
    rw [← fieldMul_mod_right, fieldPowNat_succ_mul]
  rw [hPowEq] at hMul
  have hRen := trackerRun_rename "_inv_r" hMul.1
  have hNm1 : (Ec.fieldMul (t.copyToTop aName "_inv_a") "_inv_r" "_inv_a" "_inv_m").nm.toList.reverse =
      some "_inv_m" :: tailNm := by
    simpa [hNmCopy] using hMul.2
  refine ⟨by simpa using hRen, ?_⟩
  have hSzPos : (Ec.fieldMul (t.copyToTop aName "_inv_a") "_inv_r" "_inv_a" "_inv_m").nm.size > 0 := by
    have hL := congrArg List.length hNm1; simp at hL; omega
  unfold Tracker.rename
  simp only [hSzPos, ↓reduceIte, Array.set!_eq_setIfInBounds, Array.toList_setIfInBounds]
  have hEqL : (Ec.fieldMul (t.copyToTop aName "_inv_a") "_inv_r" "_inv_a" "_inv_m").nm.toList =
      tailNm.reverse ++ [some "_inv_m"] := by
    have := congrArg List.reverse hNm1; simpa using this
  have hSzE : (Ec.fieldMul (t.copyToTop aName "_inv_a") "_inv_r" "_inv_a" "_inv_m").nm.size - 1 = tailNm.length := by
    have := congrArg List.length hNm1; simp at this; omega
  rw [hSzE, hEqL, List.set_append, if_neg (by simp)]
  simp

private theorem trackerRun_fieldInvHighLoop :
    ∀ (n : Nat) (t : Tracker) (s0 : StackState) (rest tailVals : List Value)
      (tailNm : List (Option String)) (aName : String) (a : Int) (e : Nat),
      e ≥ 1 →
      aName ≠ "_inv_r" → aName ≠ "_inv_a" →
      lookupSlot tailNm tailVals aName = some (.vBigint a) →
      TrackerRun t s0 (.vBigint (Secp256k1.fieldPowNat (Secp256k1.fieldMod a) e) :: tailVals) rest →
      t.nm.toList.reverse = some "_inv_r" :: tailNm →
      TrackerRun (Ec.fieldInvHighLoop n t aName) s0
        (.vBigint (Secp256k1.fieldPowNat (Secp256k1.fieldMod a) (e * 2 ^ n + (2 ^ n - 1))) :: tailVals) rest ∧
      (Ec.fieldInvHighLoop n t aName).nm.toList.reverse = some "_inv_r" :: tailNm
  | 0, t, s0, rest, tailVals, tailNm, aName, a, e, _, _, _, _, hRun, hNm => by
      simpa [Ec.fieldInvHighLoop] using And.intro hRun hNm
  | n + 1, t, s0, rest, tailVals, tailNm, aName, a, e, he, hNe1, hNe2, hLkA, hRun, hNm => by
      unfold Ec.fieldInvHighLoop
      have ⟨hSqr, hNmSqr⟩ := trackerRun_fieldInvStepSqr he hRun hNm
      have ⟨hMul, hNmMul⟩ := trackerRun_fieldInvStepMul hNe1 hNe2 hLkA hSqr hNmSqr
      have hRec := trackerRun_fieldInvHighLoop n _ s0 rest tailVals tailNm aName a (2 * e + 1)
        (by omega) hNe1 hNe2 hLkA hMul hNmMul
      have hExp : (2 * e + 1) * 2 ^ n + (2 ^ n - 1) = e * 2 ^ (n + 1) + (2 ^ (n + 1) - 1) := by
        have hP : 2 ^ (n + 1) = 2 * 2 ^ n := by rw [Nat.pow_succ, Nat.mul_comm]
        have hPos : 2 ^ n ≥ 1 := Nat.pow_pos (by omega)
        rw [hP, Nat.add_mul, Nat.one_mul, Nat.mul_comm 2 e, Nat.mul_assoc]
        omega
      rw [hExp] at hRec
      exact hRec

private theorem trackerRun_fieldInvLowLoop :
    ∀ (steps : Nat) (lowBits : Int) (t : Tracker) (s0 : StackState) (rest tailVals : List Value)
      (tailNm : List (Option String)) (aName : String) (a : Int) (e : Nat),
      0 ≤ lowBits → e ≥ 1 →
      aName ≠ "_inv_r" → aName ≠ "_inv_a" →
      lookupSlot tailNm tailVals aName = some (.vBigint a) →
      TrackerRun t s0 (.vBigint (Secp256k1.fieldPowNat (Secp256k1.fieldMod a) e) :: tailVals) rest →
      t.nm.toList.reverse = some "_inv_r" :: tailNm →
      TrackerRun (Ec.fieldInvLowLoop steps lowBits t aName) s0
        (.vBigint (Secp256k1.fieldPowNat (Secp256k1.fieldMod a) (e * 2 ^ steps + lowBits.toNat % 2 ^ steps)) :: tailVals) rest ∧
      (Ec.fieldInvLowLoop steps lowBits t aName).nm.toList.reverse = some "_inv_r" :: tailNm
  | 0, lowBits, t, s0, rest, tailVals, tailNm, aName, a, e, _, _, _, _, _, hRun, hNm => by
      simpa [Ec.fieldInvLowLoop, Nat.mod_one] using And.intro hRun hNm
  | k + 1, lowBits, t, s0, rest, tailVals, tailNm, aName, a, e, hLowNN, he, hNe1, hNe2, hLkA, hRun, hNm => by
      unfold Ec.fieldInvLowLoop
      have ⟨hSqr, hNmSqr⟩ := trackerRun_fieldInvStepSqr he hRun hNm
      have hLowEq : lowBits = Int.ofNat lowBits.toNat := by rw [Int.ofNat_eq_natCast]; omega
      have hBitEq : ((lowBits / (2 ^ k : Int)) % 2) = Int.ofNat ((lowBits.toNat / 2 ^ k) % 2) := by
        rw [hLowEq]
        have hP : (2 ^ k : Int) = Int.ofNat (2 ^ k) := by simp [Int.ofNat_eq_natCast]
        rw [hP]; rfl
      have hModSplit : lowBits.toNat % 2 ^ (k + 1) =
          ((lowBits.toNat / 2 ^ k) % 2) * 2 ^ k + lowBits.toNat % 2 ^ k := by
        have hP : 2 ^ (k + 1) = 2 * 2 ^ k := by rw [Nat.pow_succ, Nat.mul_comm]
        have hPos : 2 ^ k > 0 := Nat.pow_pos (by omega)
        have hDM := Nat.div_add_mod lowBits.toNat (2 ^ k)
        have hDM2 := Nat.div_add_mod (lowBits.toNat / 2 ^ k) 2
        have hQ : lowBits.toNat = (lowBits.toNat / 2 ^ k / 2) * (2 * 2 ^ k) +
            ((lowBits.toNat / 2 ^ k) % 2 * 2 ^ k + lowBits.toNat % 2 ^ k) := by
          have : 2 ^ k * (lowBits.toNat / 2 ^ k) =
              (lowBits.toNat / 2 ^ k / 2) * (2 * 2 ^ k) + (lowBits.toNat / 2 ^ k) % 2 * 2 ^ k := by
            have hM : (2 * (lowBits.toNat / 2 ^ k / 2) + (lowBits.toNat / 2 ^ k) % 2) * 2 ^ k =
                (lowBits.toNat / 2 ^ k) * 2 ^ k := congrArg (· * 2 ^ k) hDM2
            rw [Nat.add_mul, Nat.mul_comm (lowBits.toNat / 2 ^ k) (2 ^ k)] at hM
            rw [Nat.mul_comm 2, Nat.mul_assoc] at hM
            omega
          omega
        have hLt : (lowBits.toNat / 2 ^ k) % 2 * 2 ^ k + lowBits.toNat % 2 ^ k < 2 * 2 ^ k := by
          have h1 : (lowBits.toNat / 2 ^ k) % 2 ≤ 1 := by omega
          have h2 : lowBits.toNat % 2 ^ k < 2 ^ k := Nat.mod_lt _ hPos
          calc (lowBits.toNat / 2 ^ k) % 2 * 2 ^ k + lowBits.toNat % 2 ^ k
              ≤ 1 * 2 ^ k + lowBits.toNat % 2 ^ k := Nat.add_le_add_right (Nat.mul_le_mul_right _ h1) _
            _ < 2 * 2 ^ k := by omega
        conv => lhs; rw [hP, hQ, Nat.mul_add_mod_self_right, Nat.mod_eq_of_lt hLt]
      by_cases hBit : (lowBits.toNat / 2 ^ k) % 2 = 1
      · have hBTrue : decide (((lowBits / (2 ^ k : Int)) % 2) = 1) = true := by
          rw [hBitEq, hBit]; decide
        simp only [hBTrue, ↓reduceIte]
        have ⟨hMul, hNmMul⟩ := trackerRun_fieldInvStepMul hNe1 hNe2 hLkA hSqr hNmSqr
        have hRec := trackerRun_fieldInvLowLoop k lowBits _ s0 rest tailVals tailNm aName a (2 * e + 1)
          hLowNN (by omega) hNe1 hNe2 hLkA hMul hNmMul
        have hExp : (2 * e + 1) * 2 ^ k + lowBits.toNat % 2 ^ k =
            e * 2 ^ (k + 1) + lowBits.toNat % 2 ^ (k + 1) := by
          rw [hModSplit, hBit, Nat.one_mul, Nat.add_mul, Nat.one_mul]
          have hP : 2 ^ (k + 1) = 2 * 2 ^ k := by rw [Nat.pow_succ, Nat.mul_comm]
          rw [hP, Nat.mul_comm 2 e, Nat.mul_assoc]; omega
        rw [hExp] at hRec; exact hRec
      · have hB0 : (lowBits.toNat / 2 ^ k) % 2 = 0 := by omega
        have hBFalse : decide (((lowBits / (2 ^ k : Int)) % 2) = 1) = false := by
          rw [hBitEq, hB0]; decide
        simp only [hBFalse, Bool.false_eq_true, ↓reduceIte]
        have hRec := trackerRun_fieldInvLowLoop k lowBits _ s0 rest tailVals tailNm aName a (2 * e)
          hLowNN (by omega) hNe1 hNe2 hLkA hSqr hNmSqr
        have hExp : 2 * e * 2 ^ k + lowBits.toNat % 2 ^ k =
            e * 2 ^ (k + 1) + lowBits.toNat % 2 ^ (k + 1) := by
          rw [hModSplit, hB0, Nat.zero_mul, Nat.zero_add]
          have hP : 2 ^ (k + 1) = 2 * 2 ^ k := by rw [Nat.pow_succ, Nat.mul_comm]
          rw [hP, Nat.mul_comm 2 e, Nat.mul_assoc]
        rw [hExp] at hRec; exact hRec

theorem trackerRun_fieldInv {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {aName resultName : String} {d : Nat} {a : Int}
    (hNe1 : aName ≠ "_inv_r") (hNe2 : aName ≠ "_inv_a")
    (hRun : TrackerRun t s0 vals rest)
    (hF : Tracker.findDepthAux aName t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBigint a))
    (_hNoInvR : Tracker.findDepthAux "_inv_r" t.nm.toList.reverse = none) :
    TrackerRun (Ec.fieldInv t aName resultName) s0
      (.vBigint (Secp256k1.fieldInv a) :: vals.eraseIdx d) rest ∧
    (Ec.fieldInv t aName resultName).nm.toList.reverse =
      some resultName :: t.nm.toList.reverse.eraseIdx d := by
  have hLkA : lookupSlot t.nm.toList.reverse vals aName = some (.vBigint a) := by
    simp [lookupSlot, hF, hGet]
  -- Initial copy: _inv_r = a; we note after 1st square, fieldMul a a = fieldMul (fieldMod a) (fieldMod a)
  -- Actually let's step iteration 1 of fieldInvHighLoop explicitly OR start from `fieldMod a`?
  -- Wait: fieldInv starts with `_inv_r = a`, NOT `fieldMod a`!
  -- Look at the first step of fieldInvHighLoop 222: `fieldSqr` computes `fieldMul a a = fieldMul (fieldMod a) (fieldMod a) = fieldPowNat (fieldMod a) 2`!
  -- Then `fieldMul` computes `fieldPowNat (fieldMod a) 3`!
  unfold Ec.fieldInv
  dsimp only
  have ⟨hCopy0, hNmCopy0⟩ := trackerRun_copyToTop (newName := "_inv_r") hRun hLkA
  -- Step 1 of fieldInvHighLoop 222 (= 221 + 1): square a → a^2 mod p, mul a → a^3 mod p
  have hHigh222 : Ec.fieldInvHighLoop 222 (t.copyToTop aName "_inv_r") aName =
      Ec.fieldInvHighLoop 221
        (((Ec.fieldMul (((Ec.fieldSqr (t.copyToTop aName "_inv_r") "_inv_r" "_inv_r2").rename "_inv_r").copyToTop aName "_inv_a")
            "_inv_r" "_inv_a" "_inv_m").rename "_inv_r")) aName := rfl
  rw [hHigh222]
  have hSqr0 := trackerRun_fieldSqr hCopy0 (aName := "_inv_r") (resultName := "_inv_r2") (d := 0)
    (by rw [hNmCopy0]; exact findDepthAux_cons_eq _ _) rfl (by decide)
  have hA2 : Secp256k1.fieldMul a a = Secp256k1.fieldPowNat (Secp256k1.fieldMod a) 2 := by
    conv => lhs; rw [← fieldMul_mod_left, ← fieldMul_mod_right, ← fieldPowNat_one a, fieldPowNat_double _ 1 (by omega)]
  rw [hA2] at hSqr0
  have hRen0 := trackerRun_rename "_inv_r" hSqr0.1
  have hNmRen0 : ((Ec.fieldSqr (t.copyToTop aName "_inv_r") "_inv_r" "_inv_r2").rename "_inv_r").nm.toList.reverse =
      some "_inv_r" :: t.nm.toList.reverse := by
    have hNmS : (Ec.fieldSqr (t.copyToTop aName "_inv_r") "_inv_r" "_inv_r2").nm.toList.reverse =
        some "_inv_r2" :: t.nm.toList.reverse := by simpa [hNmCopy0] using hSqr0.2
    have hSzPos : (Ec.fieldSqr (t.copyToTop aName "_inv_r") "_inv_r" "_inv_r2").nm.size > 0 := by
      have hL := congrArg List.length hNmS; simp at hL; omega
    unfold Tracker.rename
    simp only [hSzPos, ↓reduceIte, Array.set!_eq_setIfInBounds, Array.toList_setIfInBounds]
    have hEqL : (Ec.fieldSqr (t.copyToTop aName "_inv_r") "_inv_r" "_inv_r2").nm.toList =
        t.nm.toList ++ [some "_inv_r2"] := by
      have := congrArg List.reverse hNmS; simpa using this
    have hSzE : (Ec.fieldSqr (t.copyToTop aName "_inv_r") "_inv_r" "_inv_r2").nm.size - 1 = t.nm.size := by
      have := congrArg List.length hNmS; simp at this; omega
    rw [hSzE, hEqL, List.set_append, if_neg (by simp)]
    simp
  have ⟨hMul0, hNmMul0⟩ := trackerRun_fieldInvStepMul (s0 := s0) (rest := rest) (e := 2) hNe1 hNe2 hLkA (by simpa [hNmCopy0] using hRen0) hNmRen0
  have ⟨hHigh, hNmHigh⟩ := trackerRun_fieldInvHighLoop 221 _ s0 rest vals t.nm.toList.reverse aName a 3
    (by omega) hNe1 hNe2 hLkA hMul0 hNmMul0
  have ⟨hBit32, hNmBit32⟩ := trackerRun_fieldInvStepSqr (by omega) hHigh hNmHigh
  have ⟨hLow, hNmLow⟩ := trackerRun_fieldInvLowLoop 32 0xFFFFFC2D _ s0 rest vals t.nm.toList.reverse aName a _
    (by decide) (by omega) hNe1 hNe2 hLkA hBit32 hNmBit32
  -- Exponent arithmetic: equals (FIELD_P - 2).toNat!
  have hExpEq : (2 * (3 * 2 ^ 221 + (2 ^ 221 - 1))) * 2 ^ 32 + (0xFFFFFC2D : Int).toNat % 2 ^ 32 =
      (Secp256k1.FIELD_P - 2).toNat := by decide
  rw [hExpEq] at hLow
  -- Cleanup: toTop aName, drop, toTop "_inv_r", rename resultName
  let tLow := Ec.fieldInvLowLoop 32 0xFFFFFC2D
    ((Ec.fieldSqr
      (Ec.fieldInvHighLoop 221
        ((Ec.fieldMul
          (((Ec.fieldSqr (t.copyToTop aName "_inv_r") "_inv_r" "_inv_r2").rename "_inv_r").copyToTop aName "_inv_a")
          "_inv_r" "_inv_a" "_inv_m").rename "_inv_r") aName)
      "_inv_r" "_inv_r2").rename "_inv_r") aName
  have hFaEnd : Tracker.findDepthAux aName tLow.nm.toList.reverse = some (d + 1) := by
    rw [hNmLow, findDepthAux_cons_ne _ (by simp [Ne.symm hNe1]), hF]; rfl
  have ⟨hTopA, hNmTopA⟩ := trackerRun_toTop (t := tLow) hLow hFaEnd hGet
  have hDropA := trackerRun_drop hTopA
  have hNmDropA : (tLow.toTop aName).drop.nm.toList.reverse =
      some "_inv_r" :: t.nm.toList.reverse.eraseIdx d := by
    rw [hNmLow] at hNmTopA
    exact tracker_nm_drop (by simpa using hNmTopA)
  have ⟨hTopR, hNmTopR⟩ := trackerRun_toTop hDropA (name := "_inv_r") (d := 0)
    (by rw [hNmDropA]; exact findDepthAux_cons_eq _ _) rfl
  have hRenEnd := trackerRun_rename resultName hTopR
  refine ⟨by simpa [Secp256k1.fieldInv] using hRenEnd, ?_⟩
  have hNmTopR' : ((tLow.toTop aName).drop.toTop "_inv_r").nm.toList.reverse =
      some "_inv_r" :: t.nm.toList.reverse.eraseIdx d := by
    simpa [hNmDropA] using hNmTopR
  exact tracker_nm_rename resultName hNmTopR'

/-! ## 4. Hardening Gates, `decomposePoint` & `composePoint` over `TrackerSim` -/

theorem runOps_emitPointLenVerify_valid (s : StackState) (pt : ByteArray) (want : Nat) (rest : List Value)
    (hSz : pt.size = want) (hStk : s.stack = .vBytes pt :: rest) :
    runOps (Ec.emitPointLenVerify want) s = .ok s := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  simp [Ec.emitPointLenVerify, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
    asNum?, asInt?, asBytes?, asBytesNum?, hSz]

private theorem trackerRun_nm_rawBlock {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {k : Nat} {prod : Option String} {extras : List StackOp}
    (_ : TrackerRun (t.rawBlock k prod extras) s0 vals rest)
    {l : List (Option String)} (hNm : t.nm.toList.reverse = l) :
    (t.rawBlock k prod extras).nm.toList.reverse =
      (match prod with | some p => some p :: l.drop k | none => l.drop k) := by
  cases prod <;> simp [rawBlock_nm_reverse, hNm]

theorem runOps_emitPointLenVerify_abort (s : StackState) (pt : ByteArray) (want : Nat) (rest : List Value)
    (hNe : pt.size ≠ want) (hStk : s.stack = .vBytes pt :: rest) :
    runOps (Ec.emitPointLenVerify want) s = .error .assertFailed := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hNeI : (pt.size : Int) ≠ (want : Int) := by omega
  simp [Ec.emitPointLenVerify, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
    asNum?, asInt?, asBytes?, asBytesNum?, hNeI]

theorem runOps_emitFieldElementVerify_valid (s : StackState) (v : Int) (rest : List Value)
    (hLo : 0 ≤ v) (hHi : v < Secp256k1.FIELD_P) (hStk : s.stack = .vBigint v :: rest) :
    runOps Ec.emitFieldElementVerify s = .ok s := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hHi' : v < Ec.fieldP := by rw [fieldP_eq]; exact hHi
  simp [Ec.emitFieldElementVerify, runOps, stepNonIf, runOpcode, applyDup, popN, StackState.pop?,
    StackState.push, asNum?, asInt?, asBool?, hLo, hHi']

theorem runOps_emitFieldElementVerify_abort (s : StackState) (v : Int) (rest : List Value)
    (hBad : ¬ (0 ≤ v ∧ v < Secp256k1.FIELD_P)) (hStk : s.stack = .vBigint v :: rest) :
    runOps Ec.emitFieldElementVerify s = .error .assertFailed := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hBad' : ¬ (0 ≤ v ∧ v < Ec.fieldP) := by rw [fieldP_eq]; exact hBad
  simp [Ec.emitFieldElementVerify, runOps, stepNonIf, runOpcode, applyDup, popN, StackState.pop?,
    StackState.push, asNum?, asInt?, asBool?, hBad']

theorem clampBytes64_size (b : ByteArray) : (Secp256k1.clampBytes64 b).size = 64 := by
  unfold Secp256k1.clampBytes64
  have hCat : (b ++ ByteArray.mk (Array.replicate 64 0)).size = b.size + 64 := by
    rw [← ba_toList_length, ba_toList_append, List.length_append, ba_toList_length,
        RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
    simp
  rw [ba_size_extract _ 0 64 (by omega) (by omega)]

theorem clampBytes64_of_size_eq (b : ByteArray) (hSz : b.size = 64) :
    Secp256k1.clampBytes64 b = b := by
  apply byteArray_eq_of_toList_eq
  unfold Secp256k1.clampBytes64
  rw [ba_toList_extract, ba_toList_append]
  simp only [Nat.sub_zero, List.drop_zero]
  have hL : b.toList.length = 64 := by rw [ba_toList_length, hSz]
  rw [List.take_append_of_le_length (by omega), ← hL, List.take_length]

theorem trackerRun_emitPointLengthGate {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {name flagName : String} {d : Nat} {pt : ByteArray}
    (hRun : TrackerRun t s0 vals rest)
    (hF : Tracker.findDepthAux name t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBytes pt)) :
    TrackerRun (Ec.emitPointLengthGate t name 64 flagName) s0
      (.vBytes (Secp256k1.clampBytes64 pt) :: .vBool (decide (pt.size = 64)) :: vals.eraseIdx d) rest ∧
    (Ec.emitPointLengthGate t name 64 flagName).nm.toList.reverse =
      some name :: some flagName :: t.nm.toList.reverse.eraseIdx d := by
  unfold Ec.emitPointLengthGate
  have ⟨hTop, hNmTop⟩ := trackerRun_toTop hRun hF hGet
  have h64NN : ¬ ((64 : Int) < 0) := by decide
  have h64TN : (64 : Int).toNat = 64 := rfl
  have hCatGe : ¬ (pt.size + (ByteArray.mk (Array.replicate 64 0)).size < 64) := by
    have h64 : (ByteArray.mk (Array.replicate 64 0)).size = 64 := by
      rw [← ba_toList_length, RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; simp
    omega
  have hGateExec :
      runOps
        [ .opcode "OP_SIZE", .push (.bigint 64), .opcode "OP_NUMEQUAL", .swap,
          .push (.bytes (ByteArray.mk (Array.replicate 64 0))), .opcode "OP_CAT",
          .push (.bigint 64), .opcode "OP_SPLIT", .drop ]
        { s0 with stack := .vBytes pt :: vals.eraseIdx d ++ rest } =
      .ok { s0 with stack := .vBytes (Secp256k1.clampBytes64 pt) :: .vBool (decide (pt.size = 64)) ::
                             vals.eraseIdx d ++ rest } := by
    have hDecEq : decide ((pt.size : Int) = 64) = decide (pt.size = 64) :=
      decide_eq_decide.mpr (by omega)
    simp [Secp256k1.clampBytes64, runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
      applySwap, applyDrop, liftIntBinNum, liftBytesBin, asNum?, asInt?, asBytes?, asBytesNum?,
      asNonNegativeNatNum?, h64NN, h64TN, hCatGe, hDecEq]
  let t1 := (t.toTop name).rawBlock 1 none
    [ .opcode "OP_SIZE", .push (.bigint (Int.ofNat 64)), .opcode "OP_NUMEQUAL", .swap,
      .push (.bytes (ByteArray.mk (Array.replicate 64 0))), .opcode "OP_CAT",
      .push (.bigint (Int.ofNat 64)), .opcode "OP_SPLIT", .drop ]
  have hRun1 : runOps t1.ops.toList s0 =
      .ok { s0 with stack := .vBytes (Secp256k1.clampBytes64 pt) :: .vBool (decide (pt.size = 64)) ::
                             vals.eraseIdx d ++ rest } := by
    rw [rawBlock_ops_toList, Stack.Eval.runOps_append, hTop.2]; exact hGateExec
  have hNm1 : t1.nm.toList.reverse = t.nm.toList.reverse.eraseIdx d := by
    rw [rawBlock_nm_reverse, hNmTop]; rfl
  have hLenEr : (vals.eraseIdx d).length = (t.nm.toList.reverse.eraseIdx d).length := by
    have h1 := hTop.1
    have h2 := congrArg List.length hNmTop
    simp at h1 h2; omega
  have hNmOut : ((t1.nm.push (some flagName)).push (some name)).toList.reverse =
      some name :: some flagName :: t.nm.toList.reverse.eraseIdx d := by
    simp [hNm1]
  refine ⟨⟨?_, hRun1⟩, hNmOut⟩
  have hL := congrArg List.length hNmOut
  simp only [List.length_reverse, Array.length_toList, Array.size_push, List.length_cons] at hL
  simp only [List.length_cons, Array.size_push]
  change (vals.eraseIdx d).length + 1 + 1 = t1.nm.size + 1 + 1
  omega

theorem trackerRun_emitCoordCanonVerify_valid {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {xName yName : String} {dx dy : Nat} {x y : Int}
    (hxLt : x < Secp256k1.FIELD_P) (hyLt : y < Secp256k1.FIELD_P)
    (hRun : TrackerRun t s0 vals rest)
    (hFx : Tracker.findDepthAux xName t.nm.toList.reverse = some dx)
    (hGx : vals[dx]? = some (.vBigint x))
    (hFy : Tracker.findDepthAux yName t.nm.toList.reverse = some dy)
    (hGy : vals[dy]? = some (.vBigint y))
    (hNeY : yName ≠ "_cc_xok") :
    TrackerRun (Ec.emitCoordCanonVerify t xName yName) s0 vals rest ∧
    (Ec.emitCoordCanonVerify t xName yName).nm.toList.reverse = t.nm.toList.reverse := by
  unfold Ec.emitCoordCanonVerify Ec.pushFieldP
  have hLkX : lookupSlot t.nm.toList.reverse vals xName = some (.vBigint x) := by
    simp [lookupSlot, hFx, hGx]
  have ⟨h1, n1⟩ := trackerRun_copyToTop (newName := "_cc_x") hRun hLkX
  have h2 := trackerRun_pushInt "_cc_px" Ec.fieldP h1
  have n2 := tracker_nm_pushInt "_cc_px" Ec.fieldP n1
  have hxLt' : x < Ec.fieldP := by rw [fieldP_eq]; exact hxLt
  have h3 := trackerRun_rawBlock h2 (k := 2) (prod := some "_cc_xok") (extras := [.opcode "OP_LESSTHAN"])
      (vals' := .vBool true :: vals)
      (by have hL := h2.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, hxLt'])
  have n3 : (((t.copyToTop xName "_cc_x").pushInt "_cc_px" Ec.fieldP).rawBlock 2 (some "_cc_xok") [.opcode "OP_LESSTHAN"]).nm.toList.reverse =
      some "_cc_xok" :: t.nm.toList.reverse := by
    rw [rawBlock_nm_reverse, n2]; rfl
  have hLkY : lookupSlot (((t.copyToTop xName "_cc_x").pushInt "_cc_px" Ec.fieldP).rawBlock 2 (some "_cc_xok") [.opcode "OP_LESSTHAN"]).nm.toList.reverse
      (.vBool true :: vals) yName = some (.vBigint y) := by
    rw [n3, lookupSlot_cons_ne _ _ _ (by simp [Ne.symm hNeY])]
    simp [lookupSlot, hFy, hGy]
  have ⟨h4, n4⟩ := trackerRun_copyToTop (newName := "_cc_y") h3 hLkY
  rw [n3] at n4
  have h5 := trackerRun_pushInt "_cc_py" Ec.fieldP h4
  have n5 := tracker_nm_pushInt "_cc_py" Ec.fieldP n4
  have hyLt' : y < Ec.fieldP := by rw [fieldP_eq]; exact hyLt
  have h6 := trackerRun_rawBlock h5 (k := 2) (prod := some "_cc_yok") (extras := [.opcode "OP_LESSTHAN"])
      (vals' := .vBool true :: .vBool true :: vals)
      (by have hL := h5.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, hyLt'])
  have n6 : ((((t.copyToTop xName "_cc_x").pushInt "_cc_px" Ec.fieldP).rawBlock 2 (some "_cc_xok") [.opcode "OP_LESSTHAN"]).copyToTop yName "_cc_y" |>.pushInt "_cc_py" Ec.fieldP |>.rawBlock 2 (some "_cc_yok") [.opcode "OP_LESSTHAN"]).nm.toList.reverse =
      some "_cc_yok" :: some "_cc_xok" :: t.nm.toList.reverse := by
    rw [rawBlock_nm_reverse, n5]; rfl
  refine ⟨?_, ?_⟩
  · apply trackerRun_rawBlock h6 (by have hL := h6.1; simp at hL ⊢; omega)
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, asBool?]
  · rw [rawBlock_nm_reverse, n6]; rfl

theorem trackerRun_emitCoordCanonVerify_abort {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {xName yName : String} {dx dy : Nat} {x y : Int}
    (hBad : ¬ (x < Secp256k1.FIELD_P ∧ y < Secp256k1.FIELD_P))
    (hRun : TrackerRun t s0 vals rest)
    (hFx : Tracker.findDepthAux xName t.nm.toList.reverse = some dx)
    (hGx : vals[dx]? = some (.vBigint x))
    (hFy : Tracker.findDepthAux yName t.nm.toList.reverse = some dy)
    (hGy : vals[dy]? = some (.vBigint y))
    (hNeY : yName ≠ "_cc_xok") :
    runOps (Ec.emitCoordCanonVerify t xName yName).ops.toList s0 = .error .assertFailed := by
  unfold Ec.emitCoordCanonVerify Ec.pushFieldP
  have hLkX : lookupSlot t.nm.toList.reverse vals xName = some (.vBigint x) := by
    simp [lookupSlot, hFx, hGx]
  have ⟨h1, n1⟩ := trackerRun_copyToTop (newName := "_cc_x") hRun hLkX
  have h2 := trackerRun_pushInt "_cc_px" Ec.fieldP h1
  have n2 := tracker_nm_pushInt "_cc_px" Ec.fieldP n1
  have h3 := trackerRun_rawBlock h2 (k := 2) (prod := some "_cc_xok") (extras := [.opcode "OP_LESSTHAN"])
      (vals' := .vBool (decide (x < Ec.fieldP)) :: vals)
      (by have hL := h2.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n3 : (((t.copyToTop xName "_cc_x").pushInt "_cc_px" Ec.fieldP).rawBlock 2 (some "_cc_xok") [.opcode "OP_LESSTHAN"]).nm.toList.reverse =
      some "_cc_xok" :: t.nm.toList.reverse := by
    rw [rawBlock_nm_reverse, n2]; rfl
  have hLkY : lookupSlot (((t.copyToTop xName "_cc_x").pushInt "_cc_px" Ec.fieldP).rawBlock 2 (some "_cc_xok") [.opcode "OP_LESSTHAN"]).nm.toList.reverse
      (.vBool (decide (x < Ec.fieldP)) :: vals) yName = some (.vBigint y) := by
    rw [n3, lookupSlot_cons_ne _ _ _ (by simp [Ne.symm hNeY])]
    simp [lookupSlot, hFy, hGy]
  have ⟨h4, n4⟩ := trackerRun_copyToTop (newName := "_cc_y") h3 hLkY
  rw [n3] at n4
  have h5 := trackerRun_pushInt "_cc_py" Ec.fieldP h4
  have h6 := trackerRun_rawBlock h5 (k := 2) (prod := some "_cc_yok") (extras := [.opcode "OP_LESSTHAN"])
      (vals' := .vBool (decide (y < Ec.fieldP)) :: .vBool (decide (x < Ec.fieldP)) :: vals)
      (by have hL := h5.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  rw [rawBlock_ops_toList, Stack.Eval.runOps_append, h6.2]
  simp only []
  have hFalse : (decide (x < Ec.fieldP) && decide (y < Ec.fieldP)) = false := by
    rw [fieldP_eq]
    by_cases hx : x < Secp256k1.FIELD_P
    · have hy : ¬ (y < Secp256k1.FIELD_P) := fun hy => hBad ⟨hx, hy⟩
      simp [hx, hy]
    · simp [hx]
  cases hxB : decide (x < Ec.fieldP) <;> cases hyB : decide (y < Ec.fieldP) <;>
    simp [hxB, hyB] at hFalse <;>
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, asBool?]

theorem trackerRun_emitScalarReduce {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {kName resultName : String} {k : Int} {nmTail : List (Option String)}
    (hRun : TrackerRun t s0 (.vBigint k :: vals) rest)
    (hNm : t.nm.toList.reverse = some kName :: nmTail) :
    TrackerRun (Ec.emitScalarReduce t kName resultName) s0
      (.vBigint (((k % Secp256k1.CURVE_N) + Secp256k1.CURVE_N) % Secp256k1.CURVE_N) :: vals) rest ∧
    (Ec.emitScalarReduce t kName resultName).nm.toList.reverse = some resultName :: nmTail := by
  unfold Ec.emitScalarReduce
  have hP := trackerRun_pushInt "_n_red" Ec.curveN hRun
  have hNmP := tracker_nm_pushInt "_n_red" Ec.curveN hNm
  have hNPos : 0 < Ec.curveN := by decide
  refine ⟨?_, ?_⟩
  · apply trackerRun_rawBlock hP (by have hL := hP.1; simp at hL ⊢; omega)
    simp only [List.cons_append]
    rw [runOps_fieldModOps _ k Ec.curveN (vals ++ rest) hNPos rfl, curveN_eq]
  · rw [rawBlock_nm_reverse, hNmP]; rfl

theorem trackerRun_decomposePoint {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {ptName xName yName : String} {d : Nat} {pt : ByteArray}
    (hSz : pt.size = 64)
    (hNeY : yName ≠ "_dp_xb")
    (hRun : TrackerRun t s0 vals rest)
    (hF : Tracker.findDepthAux ptName t.nm.toList.reverse = some d)
    (hGet : vals[d]? = some (.vBytes pt)) :
    TrackerRun (Ec.decomposePoint t ptName xName yName) s0
      (.vBigint (Secp256k1.pointY pt) :: .vBigint (Secp256k1.pointX pt) :: vals.eraseIdx d) rest ∧
    (Ec.decomposePoint t ptName xName yName).nm.toList.reverse =
      some yName :: some xName :: t.nm.toList.reverse.eraseIdx d := by
  unfold Ec.decomposePoint
  have ⟨hTop, hNmTop⟩ := trackerRun_toTop hRun hF hGet
  have h32NN : ¬ ((32 : Int) < 0) := by decide
  have h32TN : (32 : Int).toNat = 32 := rfl
  have hNotGt32 : ¬ (32 > pt.size) := by omega
  -- Gate width 64 then split at 32: produces xb (below) and yb (top)
  let tSplit := (t.toTop ptName).rawBlock 1 none (Ec.emitPointLenVerify 64 ++ [.push (.bigint 32), .opcode "OP_SPLIT"])
  have hSplitExec :
      runOps (Ec.emitPointLenVerify 64 ++ [.push (.bigint 32), .opcode "OP_SPLIT"])
        { s0 with stack := .vBytes pt :: vals.eraseIdx d ++ rest } =
      .ok { s0 with stack := .vBytes (pt.extract 32 pt.size) :: .vBytes (pt.extract 0 32) ::
                             vals.eraseIdx d ++ rest } := by
    rw [Stack.Eval.runOps_append, runOps_emitPointLenVerify_valid _ pt 64 _ hSz rfl]
    simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
      asNum?, asInt?, asBytes?, asBytesNum?, asNonNegativeNatNum?, h32NN, h32TN, hNotGt32]
  have hRunSplit :
      runOps tSplit.ops.toList s0 =
        .ok { s0 with stack := .vBytes (pt.extract 32 pt.size) :: .vBytes (pt.extract 0 32) ::
                               vals.eraseIdx d ++ rest } := by
    rw [rawBlock_ops_toList, Stack.Eval.runOps_append, hTop.2]; exact hSplitExec
  have hNmSplit : tSplit.nm.toList.reverse = t.nm.toList.reverse.eraseIdx d := by
    rw [rawBlock_nm_reverse, hNmTop]; rfl
  let tPush2 : Tracker := { tSplit with nm := (tSplit.nm.push (some "_dp_xb")).push (some "_dp_yb") }
  have hNmPush2 : tPush2.nm.toList.reverse =
      some "_dp_yb" :: some "_dp_xb" :: t.nm.toList.reverse.eraseIdx d := by
    simp [tPush2, hNmSplit]
  have hLenEr : (vals.eraseIdx d).length = (t.nm.toList.reverse.eraseIdx d).length := by
    have h1 := hTop.1
    have h2 := congrArg List.length hNmTop
    simp at h1 h2; omega
  have hRunPush2 : TrackerRun tPush2 s0
      (.vBytes (pt.extract 32 pt.size) :: .vBytes (pt.extract 0 32) :: vals.eraseIdx d) rest := by
    refine ⟨?_, hRunSplit⟩
    have hL := congrArg List.length hNmPush2; simp at hL ⊢; omega
  -- Convert y_bytes → pointY pt
  have hYExec :
      runOps (emitReverse32Ops ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])
        { s0 with stack := .vBytes (pt.extract 32 pt.size) :: .vBytes (pt.extract 0 32) :: vals.eraseIdx d ++ rest } =
      .ok { s0 with stack := .vBigint (Secp256k1.pointY pt) :: .vBytes (pt.extract 0 32) :: vals.eraseIdx d ++ rest } := by
    rw [Stack.Eval.runOps_append]
    have hYSz : 32 ≤ (pt.extract 32 pt.size).size := by
      rw [ba_size_extract pt 32 pt.size (Nat.le_refl _) (by omega)]; omega
    rw [runOps_emitReverse32Ops_valid _ (pt.extract 32 pt.size) _ hYSz rfl]
    simp only []
    have hExtY : (pt.extract 32 pt.size).extract 0 32 = pt.extract 32 64 := by
      apply byteArray_eq_of_toList_eq
      rw [ba_toList_extract, ba_toList_extract, ba_toList_extract]
      rw [Nat.sub_zero, List.drop_zero, List.take_take, show min 32 (pt.size - 32) = 32 by omega]
    rw [hExtY]
    have hCatDec :
        runOps [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]
          { s0 with stack := .vBytes (revBytes (pt.extract 32 64)) :: .vBytes (pt.extract 0 32) :: vals.eraseIdx d ++ rest } =
        .ok { s0 with stack := .vBigint (decodeMinimalLE (revBytes (pt.extract 32 64) ++ ByteArray.mk #[0x00])) ::
                               .vBytes (pt.extract 0 32) :: vals.eraseIdx d ++ rest } := by
      simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
        liftBytesBin, asBytes?, asBytesNum?]
    change runOps [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]
        { s0 with stack := .vBytes (revBytes (pt.extract 32 64)) :: .vBytes (pt.extract 0 32) :: vals.eraseIdx d ++ rest } = _
    rw [hCatDec, decodeMinimalLE_rev32_zero_eq_be32At pt 32 (by omega)]; rfl
  let tY := tPush2.rawBlock 1 (some yName)
    (emitReverse32Ops ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])
  have hRunY : TrackerRun tY s0
      (.vBigint (Secp256k1.pointY pt) :: .vBytes (pt.extract 0 32) :: vals.eraseIdx d) rest := by
    apply trackerRun_rawBlock hRunPush2 (by have hL := hRunPush2.1; simp at hL ⊢; omega) hYExec
  have hNmY : tY.nm.toList.reverse = some yName :: some "_dp_xb" :: t.nm.toList.reverse.eraseIdx d := by
    rw [rawBlock_nm_reverse, hNmPush2]; rfl
  -- Bring _dp_xb to top (depth 1)
  have hFxb : Tracker.findDepthAux "_dp_xb" tY.nm.toList.reverse = some 1 := by
    rw [hNmY, findDepthAux_cons_ne _ (by simp [hNeY]), findDepthAux_cons_eq]; rfl
  have ⟨hTopX, hNmTopX⟩ := trackerRun_toTop hRunY hFxb rfl
  -- Convert x_bytes → pointX pt
  have hXExec :
      runOps (emitReverse32Ops ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])
        { s0 with stack := .vBytes (pt.extract 0 32) :: .vBigint (Secp256k1.pointY pt) :: vals.eraseIdx d ++ rest } =
      .ok { s0 with stack := .vBigint (Secp256k1.pointX pt) :: .vBigint (Secp256k1.pointY pt) :: vals.eraseIdx d ++ rest } := by
    rw [Stack.Eval.runOps_append]
    have hXSz : 32 ≤ (pt.extract 0 32).size := by
      rw [ba_size_extract pt 0 32 (by omega) (by omega)]; omega
    rw [runOps_emitReverse32Ops_valid _ (pt.extract 0 32) _ hXSz rfl]
    simp only []
    have hExtX : (pt.extract 0 32).extract 0 32 = pt.extract 0 32 := by
      apply byteArray_eq_of_toList_eq
      rw [ba_toList_extract, ba_toList_extract]
      simp only [Nat.sub_zero, List.drop_zero, List.take_take, Nat.min_self]
    rw [hExtX]
    have hCatDec :
        runOps [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]
          { s0 with stack := .vBytes (revBytes (pt.extract 0 32)) :: .vBigint (Secp256k1.pointY pt) :: vals.eraseIdx d ++ rest } =
        .ok { s0 with stack := .vBigint (decodeMinimalLE (revBytes (pt.extract 0 32) ++ ByteArray.mk #[0x00])) ::
                               .vBigint (Secp256k1.pointY pt) :: vals.eraseIdx d ++ rest } := by
      simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
        liftBytesBin, asBytes?, asBytesNum?]
    change runOps [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]
        { s0 with stack := .vBytes (revBytes (pt.extract 0 32)) :: .vBigint (Secp256k1.pointY pt) :: vals.eraseIdx d ++ rest } = _
    rw [hCatDec, decodeMinimalLE_rev32_zero_eq_be32At pt 0 (by omega)]; rfl
  let tX := (tY.toTop "_dp_xb").rawBlock 1 (some xName)
    (emitReverse32Ops ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])
  have hRunX : TrackerRun tX s0
      (.vBigint (Secp256k1.pointX pt) :: .vBigint (Secp256k1.pointY pt) :: vals.eraseIdx d) rest := by
    apply trackerRun_rawBlock hTopX (by have hL := hTopX.1; simp at hL ⊢; omega) hXExec
  have hNmX : tX.nm.toList.reverse = some xName :: some yName :: t.nm.toList.reverse.eraseIdx d := by
    rw [rawBlock_nm_reverse, hNmTopX, hNmY]; rfl
  -- Swap to [yName, xName]
  have hSwap := trackerRun_swap hRunX
  refine ⟨hSwap, ?_⟩
  have hSzX : tX.nm.size ≥ 2 := by have hL := congrArg List.length hNmX; simp at hL; omega
  have hSwNm := tracker_nm_roll tX 1 (by omega)
  have hRoll1 : tX.roll 1 = tX.swap := rfl
  rw [hRoll1] at hSwNm
  rw [hSwNm, hNmX]; rfl

theorem trackerRun_composePoint {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {xName yName resultName : String} {dx dy : Nat} {x y : Int}
    (hx : x.natAbs < 2 ^ 263) (hy : y.natAbs < 2 ^ 263)
    (_hNeY : yName ≠ "_cp_xb")
    (hRun : TrackerRun t s0 vals rest)
    (hFx : Tracker.findDepthAux xName t.nm.toList.reverse = some dx)
    (hGx : vals[dx]? = some (.vBigint x))
    (hFy : Tracker.findDepthAux yName (some "_cp_xb" :: t.nm.toList.reverse.eraseIdx dx) = some dy)
    (hGy : (.vBytes (Secp256k1.be32OfNat x.natAbs) :: vals.eraseIdx dx)[dy]? = some (.vBigint y))
    (hDyNe : dy ≠ 0) :
    TrackerRun (Ec.composePoint t xName yName resultName) s0
      (.vBytes (Secp256k1.be32OfNat x.natAbs ++ Secp256k1.be32OfNat y.natAbs) ::
        (vals.eraseIdx dx).eraseIdx (dy - 1)) rest ∧
    (Ec.composePoint t xName yName resultName).nm.toList.reverse =
      some resultName :: (t.nm.toList.reverse.eraseIdx dx).eraseIdx (dy - 1) := by
  unfold Ec.composePoint
  have ⟨hTopX, hNmTopX⟩ := trackerRun_toTop hRun hFx hGx
  let tX := (t.toTop xName).rawBlock 1 (some "_cp_xb")
    ([.push (.bigint 33), .opcode "OP_NUM2BIN", .push (.bigint 32), .opcode "OP_SPLIT", .drop] ++ emitReverse32Ops)
  have hRunX : TrackerRun tX s0 (.vBytes (Secp256k1.be32OfNat x.natAbs) :: vals.eraseIdx dx) rest := by
    apply trackerRun_rawBlock hTopX (by have hL := hTopX.1; simp at hL ⊢; omega)
    exact runOps_intToBE32Ops_valid _ x _ hx rfl
  have hNmX : tX.nm.toList.reverse = some "_cp_xb" :: t.nm.toList.reverse.eraseIdx dx := by
    rw [rawBlock_nm_reverse, hNmTopX]; rfl
  rw [← hNmX] at hFy
  have ⟨hTopY, hNmTopY⟩ := trackerRun_toTop hRunX hFy hGy
  have hDyPos : dy = (dy - 1) + 1 := by omega
  have hValsY : (.vBigint y :: (.vBytes (Secp256k1.be32OfNat x.natAbs) :: vals.eraseIdx dx).eraseIdx dy) =
      .vBigint y :: .vBytes (Secp256k1.be32OfNat x.natAbs) :: (vals.eraseIdx dx).eraseIdx (dy - 1) := by
    conv => lhs; rw [hDyPos]
    rfl
  rw [hValsY] at hTopY
  have hNmTopY' : (tX.toTop yName).nm.toList.reverse =
      some yName :: some "_cp_xb" :: (t.nm.toList.reverse.eraseIdx dx).eraseIdx (dy - 1) := by
    rw [hNmTopY, hNmX]
    conv => lhs; rw [hDyPos]
    rfl
  let tY := (tX.toTop yName).rawBlock 1 (some "_cp_yb")
    ([.push (.bigint 33), .opcode "OP_NUM2BIN", .push (.bigint 32), .opcode "OP_SPLIT", .drop] ++ emitReverse32Ops)
  have hRunY : TrackerRun tY s0
      (.vBytes (Secp256k1.be32OfNat y.natAbs) :: .vBytes (Secp256k1.be32OfNat x.natAbs) ::
       (vals.eraseIdx dx).eraseIdx (dy - 1)) rest := by
    apply trackerRun_rawBlock hTopY (by have hL := hTopY.1; simp at hL ⊢; omega)
    exact runOps_intToBE32Ops_valid _ y _ hy rfl
  have hNmY : tY.nm.toList.reverse =
      some "_cp_yb" :: some "_cp_xb" :: (t.nm.toList.reverse.eraseIdx dx).eraseIdx (dy - 1) := by
    rw [rawBlock_nm_reverse, hNmTopY']; rfl
  -- toTop "_cp_xb" (depth 1), toTop "_cp_yb" (depth 1), OP_CAT
  have ⟨hT1, hNm1⟩ := trackerRun_toTop hRunY (name := "_cp_xb") (d := 1)
    (by rw [hNmY, findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl) rfl
  have hNm1' : (tY.toTop "_cp_xb").nm.toList.reverse =
      some "_cp_xb" :: some "_cp_yb" :: (t.nm.toList.reverse.eraseIdx dx).eraseIdx (dy - 1) := by
    simpa [hNmY] using hNm1
  have ⟨hT2, hNm2⟩ := trackerRun_toTop hT1 (name := "_cp_yb") (d := 1)
    (by rw [hNm1', findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl) rfl
  have hNm2' : ((tY.toTop "_cp_xb").toTop "_cp_yb").nm.toList.reverse =
      some "_cp_yb" :: some "_cp_xb" :: (t.nm.toList.reverse.eraseIdx dx).eraseIdx (dy - 1) := by
    simpa [hNm1'] using hNm2
  refine ⟨?_, ?_⟩
  · apply trackerRun_rawBlock hT2 (by have hL := hT2.1; simp at hL ⊢; omega)
    simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, liftBytesBin, asBytes?, asBytesNum?]
  · rw [rawBlock_nm_reverse, hNm2']; rfl

/-! ## 5. `affineAdd`, `jacobianDouble`, `jacobianToAffine`, `buildJacobianAddAffineBody`, `ecMulIter` -/

private theorem copyToTop_at {t : Tracker} {s0 : StackState} {vals rest : List Value}
    {name newName : String} (d : Nat)
    (hRun : TrackerRun t s0 vals rest)
    (hF : Tracker.findDepthAux name t.nm.toList.reverse = some d)
    (hLt : d < vals.length) :
    TrackerRun (t.copyToTop name newName) s0 (vals[d]'hLt :: vals) rest ∧
    (t.copyToTop name newName).nm.toList.reverse = some newName :: t.nm.toList.reverse := by
  apply trackerRun_copyToTop (name := name) (newName := newName) (v := vals[d]'hLt) hRun
  simp [lookupSlot, hF, List.getElem?_eq_getElem hLt]

set_option maxHeartbeats 400000 in
/-- `Ec.emitAffineInfinitySelect` starting from `[ry, rx, _notinf, qy, qx, py, px]`
produces `[ry', rx']` matching the CL-BUG-096 formula in `Secp256k1.affineAddDirect`. -/
theorem trackerRun_emitAffineInfinitySelect {t : Tracker} {s0 : StackState} {rest : List Value}
    {px py qx qy rx ry : Int} {notinf : Bool}
    (hRun : TrackerRun t s0 [.vBigint ry, .vBigint rx, .vBool notinf, .vBigint qy, .vBigint qx, .vBigint py, .vBigint px] rest)
    (hNm : t.nm.toList.reverse = [some "ry", some "rx", some "_notinf", some "qy", some "qx", some "py", some "px"]) :
    let pinf := decide (px = 0) && decide (py = 0)
    let qinf := decide (qx = 0) && decide (qy = 0)
    let usep : Int := if (qinf && !pinf) then 1 else 0
    let useq : Int := if pinf then 1 else 0
    let user : Int := if (notinf && !(pinf || qinf)) then 1 else 0
    TrackerRun (Ec.emitAffineInfinitySelect t) s0
      [.vBigint (py * usep + (qy * useq + ry * user)), .vBigint (px * usep + (qx * useq + rx * user))] rest ∧
    (Ec.emitAffineInfinitySelect t).nm.toList.reverse = [some "ry", some "rx"] := by
  unfold Ec.emitAffineInfinitySelect
  dsimp only
  -- pinf = (px == 0) AND (py == 0)
  have ⟨h1, n1⟩ := trackerRun_copyToTop (name := "px") (newName := "_px_z") (v := .vBigint px) hRun (by rw [hNm]; rfl); rw [hNm] at n1
  have h2 := trackerRun_pushInt "_zero_px" 0 h1; have n2 := tracker_nm_pushInt "_zero_px" 0 n1
  have h3 := trackerRun_rawBlock h2 (k := 2) (prod := some "_pxz") (extras := [.opcode "OP_NUMEQUAL"])
      (vals' := [.vBool (decide (px = 0)), .vBigint ry, .vBigint rx, .vBool notinf, .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h2.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n3 := trackerRun_nm_rawBlock h3 n2; dsimp only [List.drop] at n3
  have ⟨h4, n4⟩ := trackerRun_copyToTop (name := "py") (newName := "_py_z") (v := .vBigint py) h3 (by rw [n3]; rfl); rw [n3] at n4
  have h5 := trackerRun_pushInt "_zero_py" 0 h4; have n5 := tracker_nm_pushInt "_zero_py" 0 n4
  have h6 := trackerRun_rawBlock h5 (k := 2) (prod := some "_pyz") (extras := [.opcode "OP_NUMEQUAL"])
      (vals' := [.vBool (decide (py = 0)), .vBool (decide (px = 0)), .vBigint ry, .vBigint rx, .vBool notinf, .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h5.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n6 := trackerRun_nm_rawBlock h6 n5; dsimp only [List.drop] at n6
  have h7 := trackerRun_rawBlock h6 (k := 2) (prod := some "_pinf") (extras := [.opcode "OP_BOOLAND"])
      (vals' := [.vBool (decide (px = 0) && decide (py = 0)), .vBigint ry, .vBigint rx, .vBool notinf, .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h6.1; simp at hL ⊢; omega)
      (by cases decide (px = 0) <;> cases decide (py = 0) <;>
            simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n7 := trackerRun_nm_rawBlock h7 n6; dsimp only [List.drop] at n7
  generalize (decide (px = 0) && decide (py = 0)) = pinf at h7 ⊢
  -- qinf = (qx == 0) AND (qy == 0)
  have ⟨h8, n8⟩ := trackerRun_copyToTop (name := "qx") (newName := "_qx_z") (v := .vBigint qx) h7 (by rw [n7]; rfl); rw [n7] at n8
  have h9 := trackerRun_pushInt "_zero_qx" 0 h8; have n9 := tracker_nm_pushInt "_zero_qx" 0 n8
  have h10 := trackerRun_rawBlock h9 (k := 2) (prod := some "_qxz") (extras := [.opcode "OP_NUMEQUAL"])
      (vals' := [.vBool (decide (qx = 0)), .vBool pinf, .vBigint ry, .vBigint rx, .vBool notinf, .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h9.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n10 := trackerRun_nm_rawBlock h10 n9; dsimp only [List.drop] at n10
  have ⟨h11, n11⟩ := trackerRun_copyToTop (name := "qy") (newName := "_qy_z") (v := .vBigint qy) h10 (by rw [n10]; rfl); rw [n10] at n11
  have h12 := trackerRun_pushInt "_zero_qy" 0 h11; have n12 := tracker_nm_pushInt "_zero_qy" 0 n11
  have h13 := trackerRun_rawBlock h12 (k := 2) (prod := some "_qyz") (extras := [.opcode "OP_NUMEQUAL"])
      (vals' := [.vBool (decide (qy = 0)), .vBool (decide (qx = 0)), .vBool pinf, .vBigint ry, .vBigint rx, .vBool notinf, .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h12.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n13 := trackerRun_nm_rawBlock h13 n12; dsimp only [List.drop] at n13
  have h14 := trackerRun_rawBlock h13 (k := 2) (prod := some "_qinf") (extras := [.opcode "OP_BOOLAND"])
      (vals' := [.vBool (decide (qx = 0) && decide (qy = 0)), .vBool pinf, .vBigint ry, .vBigint rx, .vBool notinf, .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h13.1; simp at hL ⊢; omega)
      (by cases decide (qx = 0) <;> cases decide (qy = 0) <;>
            simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n14 := trackerRun_nm_rawBlock h14 n13; dsimp only [List.drop] at n14
  generalize (decide (qx = 0) && decide (qy = 0)) = qinf at h14 ⊢
  -- usep = qinf AND NOT pinf
  have ⟨h15, n15⟩ := trackerRun_copyToTop (name := "_qinf") (newName := "_usep_q") (v := .vBool qinf) h14 (by rw [n14]; rfl); rw [n14] at n15
  have ⟨h16, n16⟩ := trackerRun_copyToTop (name := "_pinf") (newName := "_usep_p") (v := .vBool pinf) h15 (by rw [n15]; rfl); rw [n15] at n16
  have h17 := trackerRun_rawBlock h16 (k := 2) (prod := some "_usep") (extras := [.opcode "OP_NOT", .opcode "OP_BOOLAND"])
      (vals' := [.vBool (qinf && !pinf), .vBool qinf, .vBool pinf, .vBigint ry, .vBigint rx, .vBool notinf, .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h16.1; simp at hL ⊢; omega)
      (by cases pinf <;> cases qinf <;>
            simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, asBool?])
  have n17 := trackerRun_nm_rawBlock h17 n16; dsimp only [List.drop] at n17
  -- useq = pinf
  have ⟨h18, n18⟩ := trackerRun_copyToTop (name := "_pinf") (newName := "_useq") (v := .vBool pinf) h17 (by rw [n17]; rfl); rw [n17] at n18
  -- anyinf = pinf OR qinf
  have ⟨h19, n19⟩ := trackerRun_toTop h18 (name := "_pinf") (d := 3) (by rw [n18]; rfl) rfl; rw [n18] at n19; dsimp only [List.eraseIdx] at h19 n19
  have ⟨h20, n20⟩ := trackerRun_toTop h19 (name := "_qinf") (d := 3) (by rw [n19]; rfl) rfl; rw [n19] at n20; dsimp only [List.eraseIdx] at h20 n20
  have h21 := trackerRun_rawBlock h20 (k := 2) (prod := some "_anyinf") (extras := [.opcode "OP_BOOLOR"])
      (vals' := [.vBool (pinf || qinf), .vBool pinf, .vBool (qinf && !pinf), .vBigint ry, .vBigint rx, .vBool notinf, .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h20.1; simp at hL ⊢; omega)
      (by cases pinf <;> cases qinf <;>
            simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n21 := trackerRun_nm_rawBlock h21 n20; dsimp only [List.drop] at n21
  -- user = notinf AND NOT anyinf
  have ⟨h22, n22⟩ := trackerRun_toTop h21 (name := "_notinf") (d := 5) (by rw [n21]; rfl) rfl; rw [n21] at n22; dsimp only [List.eraseIdx] at h22 n22
  have ⟨h23, n23⟩ := trackerRun_toTop h22 (name := "_anyinf") (d := 1) (by rw [n22]; rfl) rfl; rw [n22] at n23; dsimp only [List.eraseIdx] at h23 n23
  have h24 := trackerRun_rawBlock h23 (k := 2) (prod := some "_user") (extras := [.opcode "OP_NOT", .opcode "OP_BOOLAND"])
      (vals' := [.vBool (notinf && !(pinf || qinf)), .vBool pinf, .vBool (qinf && !pinf), .vBigint ry, .vBigint rx, .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h23.1; simp at hL ⊢; omega)
      (by cases notinf <;> cases (pinf || qinf) <;>
            simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, asBool?])
  have n24 := trackerRun_nm_rawBlock h24 n23; dsimp only [List.drop] at n24
  generalize (qinf && !pinf) = bUsep at h24 ⊢
  generalize (notinf && !(pinf || qinf)) = bUser at h24 ⊢
  -- rx = px*usep + qx*useq + rx*user
  have ⟨h25, n25⟩ := trackerRun_toTop h24 (name := "px") (d := 8) (by rw [n24]; rfl) rfl; rw [n24] at n25; dsimp only [List.eraseIdx] at h25 n25
  have ⟨h26, n26⟩ := trackerRun_copyToTop (name := "_usep") (newName := "_usep_x") (v := .vBool bUsep) h25 (by rw [n25]; rfl); rw [n25] at n26
  have h27 := trackerRun_rawBlock h26 (k := 2) (prod := some "_selx_p") (extras := [.opcode "OP_MUL"])
      (vals' := [.vBigint (px * (if bUsep then 1 else 0)), .vBool bUser, .vBool pinf, .vBool bUsep, .vBigint ry, .vBigint rx, .vBigint qy, .vBigint qx, .vBigint py])
      (by have hL := h26.1; simp at hL ⊢; omega)
      (by cases bUsep <;> simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n27 := trackerRun_nm_rawBlock h27 n26; dsimp only [List.drop] at n27
  have ⟨h28, n28⟩ := trackerRun_toTop h27 (name := "qx") (d := 7) (by rw [n27]; rfl) rfl; rw [n27] at n28; dsimp only [List.eraseIdx] at h28 n28
  have ⟨h29, n29⟩ := trackerRun_copyToTop (name := "_useq") (newName := "_useq_x") (v := .vBool pinf) h28 (by rw [n28]; rfl); rw [n28] at n29
  have h30 := trackerRun_rawBlock h29 (k := 2) (prod := some "_selx_q") (extras := [.opcode "OP_MUL"])
      (vals' := [.vBigint (qx * (if pinf then 1 else 0)), .vBigint (px * (if bUsep then 1 else 0)), .vBool bUser, .vBool pinf, .vBool bUsep, .vBigint ry, .vBigint rx, .vBigint qy, .vBigint py])
      (by have hL := h29.1; simp at hL ⊢; omega)
      (by cases pinf <;> simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n30 := trackerRun_nm_rawBlock h30 n29; dsimp only [List.drop] at n30
  have ⟨h31, n31⟩ := trackerRun_toTop h30 (name := "rx") (d := 6) (by rw [n30]; rfl) rfl; rw [n30] at n31; dsimp only [List.eraseIdx] at h31 n31
  have ⟨h32, n32⟩ := trackerRun_copyToTop (name := "_user") (newName := "_user_x") (v := .vBool bUser) h31 (by rw [n31]; rfl); rw [n31] at n32
  have h33 := trackerRun_rawBlock h32 (k := 2) (prod := some "_selx_r") (extras := [.opcode "OP_MUL"])
      (vals' := [.vBigint (rx * (if bUser then 1 else 0)), .vBigint (qx * (if pinf then 1 else 0)), .vBigint (px * (if bUsep then 1 else 0)), .vBool bUser, .vBool pinf, .vBool bUsep, .vBigint ry, .vBigint qy, .vBigint py])
      (by have hL := h32.1; simp at hL ⊢; omega)
      (by cases bUser <;> simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n33 := trackerRun_nm_rawBlock h33 n32; dsimp only [List.drop] at n33
  have h34 := trackerRun_rawBlock h33 (k := 2) (prod := some "_selx_qr") (extras := [.opcode "OP_ADD"])
      (vals' := [.vBigint (qx * (if pinf then 1 else 0) + rx * (if bUser then 1 else 0)), .vBigint (px * (if bUsep then 1 else 0)), .vBool bUser, .vBool pinf, .vBool bUsep, .vBigint ry, .vBigint qy, .vBigint py])
      (by have hL := h33.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n34 := trackerRun_nm_rawBlock h34 n33; dsimp only [List.drop] at n34
  have h35 := trackerRun_rawBlock h34 (k := 2) (prod := some "rx") (extras := [.opcode "OP_ADD"])
      (vals' := [.vBigint (px * (if bUsep then 1 else 0) + (qx * (if pinf then 1 else 0) + rx * (if bUser then 1 else 0))), .vBool bUser, .vBool pinf, .vBool bUsep, .vBigint ry, .vBigint qy, .vBigint py])
      (by have hL := h34.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n35 := trackerRun_nm_rawBlock h35 n34; dsimp only [List.drop] at n35
  generalize (px * (if bUsep then 1 else 0) + (qx * (if pinf then 1 else 0) + rx * (if bUser then 1 else 0))) = rxFin at h35 ⊢
  -- ry = py*usep + qy*useq + ry*user
  have ⟨h36, n36⟩ := trackerRun_toTop h35 (name := "py") (d := 6) (by rw [n35]; rfl) rfl; rw [n35] at n36; dsimp only [List.eraseIdx] at h36 n36
  have ⟨h37, n37⟩ := trackerRun_toTop h36 (name := "_usep") (d := 4) (by rw [n36]; rfl) rfl; rw [n36] at n37; dsimp only [List.eraseIdx] at h37 n37
  have h38 := trackerRun_rawBlock h37 (k := 2) (prod := some "_sely_p") (extras := [.opcode "OP_MUL"])
      (vals' := [.vBigint (py * (if bUsep then 1 else 0)), .vBigint rxFin, .vBool bUser, .vBool pinf, .vBigint ry, .vBigint qy])
      (by have hL := h37.1; simp at hL ⊢; omega)
      (by cases bUsep <;> simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n38 := trackerRun_nm_rawBlock h38 n37; dsimp only [List.drop] at n38
  have ⟨h39, n39⟩ := trackerRun_toTop h38 (name := "qy") (d := 5) (by rw [n38]; rfl) rfl; rw [n38] at n39; dsimp only [List.eraseIdx] at h39 n39
  have ⟨h40, n40⟩ := trackerRun_toTop h39 (name := "_useq") (d := 4) (by rw [n39]; rfl) rfl; rw [n39] at n40; dsimp only [List.eraseIdx] at h40 n40
  have h41 := trackerRun_rawBlock h40 (k := 2) (prod := some "_sely_q") (extras := [.opcode "OP_MUL"])
      (vals' := [.vBigint (qy * (if pinf then 1 else 0)), .vBigint (py * (if bUsep then 1 else 0)), .vBigint rxFin, .vBool bUser, .vBigint ry])
      (by have hL := h40.1; simp at hL ⊢; omega)
      (by cases pinf <;> simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n41 := trackerRun_nm_rawBlock h41 n40; dsimp only [List.drop] at n41
  have ⟨h42, n42⟩ := trackerRun_toTop h41 (name := "ry") (d := 4) (by rw [n41]; rfl) rfl; rw [n41] at n42; dsimp only [List.eraseIdx] at h42 n42
  have ⟨h43, n43⟩ := trackerRun_toTop h42 (name := "_user") (d := 4) (by rw [n42]; rfl) rfl; rw [n42] at n43; dsimp only [List.eraseIdx] at h43 n43
  have h44 := trackerRun_rawBlock h43 (k := 2) (prod := some "_sely_r") (extras := [.opcode "OP_MUL"])
      (vals' := [.vBigint (ry * (if bUser then 1 else 0)), .vBigint (qy * (if pinf then 1 else 0)), .vBigint (py * (if bUsep then 1 else 0)), .vBigint rxFin])
      (by have hL := h43.1; simp at hL ⊢; omega)
      (by cases bUser <;> simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n44 := trackerRun_nm_rawBlock h44 n43; dsimp only [List.drop] at n44
  have h45 := trackerRun_rawBlock h44 (k := 2) (prod := some "_sely_qr") (extras := [.opcode "OP_ADD"])
      (vals' := [.vBigint (qy * (if pinf then 1 else 0) + ry * (if bUser then 1 else 0)), .vBigint (py * (if bUsep then 1 else 0)), .vBigint rxFin])
      (by have hL := h44.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n45 := trackerRun_nm_rawBlock h45 n44; dsimp only [List.drop] at n45
  refine ⟨?_, ?_⟩
  · apply trackerRun_rawBlock h45 (by have hL := h45.1; simp at hL ⊢; omega)
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  · rw [rawBlock_nm_reverse, n45]; rfl

theorem affineAddDirect_bounds {px py qx qy : Int}
    (hpx : 0 ≤ px ∧ px < Secp256k1.FIELD_P) (hpy : 0 ≤ py ∧ py < Secp256k1.FIELD_P)
    (hqx : 0 ≤ qx ∧ qx < Secp256k1.FIELD_P) (hqy : 0 ≤ qy ∧ qy < Secp256k1.FIELD_P) :
    let (rx, ry) := Secp256k1.affineAddDirect px py qx qy
    (0 ≤ rx ∧ rx < Secp256k1.FIELD_P) ∧ (0 ≤ ry ∧ ry < Secp256k1.FIELD_P) := by
  unfold Secp256k1.affineAddDirect
  dsimp only
  have hrx0 : 0 ≤ Secp256k1.fieldSub (Secp256k1.fieldSub (Secp256k1.fieldMul (Secp256k1.fieldMul (Secp256k1.fieldAdd (Secp256k1.fieldSub qy py) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul (Secp256k1.fieldMul px px) 3) (Secp256k1.fieldSub qy py)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0))) (Secp256k1.fieldInv (Secp256k1.fieldAdd (Secp256k1.fieldSub qx px) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul py 2) (Secp256k1.fieldSub qx px)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0))))) (Secp256k1.fieldMul (Secp256k1.fieldAdd (Secp256k1.fieldSub qy py) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul (Secp256k1.fieldMul px px) 3) (Secp256k1.fieldSub qy py)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0))) (Secp256k1.fieldInv (Secp256k1.fieldAdd (Secp256k1.fieldSub qx px) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul py 2) (Secp256k1.fieldSub qx px)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0)))))) px) qx ∧
      Secp256k1.fieldSub (Secp256k1.fieldSub (Secp256k1.fieldMul (Secp256k1.fieldMul (Secp256k1.fieldAdd (Secp256k1.fieldSub qy py) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul (Secp256k1.fieldMul px px) 3) (Secp256k1.fieldSub qy py)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0))) (Secp256k1.fieldInv (Secp256k1.fieldAdd (Secp256k1.fieldSub qx px) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul py 2) (Secp256k1.fieldSub qx px)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0))))) (Secp256k1.fieldMul (Secp256k1.fieldAdd (Secp256k1.fieldSub qy py) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul (Secp256k1.fieldMul px px) 3) (Secp256k1.fieldSub qy py)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0))) (Secp256k1.fieldInv (Secp256k1.fieldAdd (Secp256k1.fieldSub qx px) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul py 2) (Secp256k1.fieldSub qx px)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0)))))) px) qx < Secp256k1.FIELD_P :=
    fieldMod_bounds _
  have hry0 : 0 ≤ Secp256k1.fieldSub (Secp256k1.fieldMul (Secp256k1.fieldMul (Secp256k1.fieldAdd (Secp256k1.fieldSub qy py) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul (Secp256k1.fieldMul px px) 3) (Secp256k1.fieldSub qy py)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0))) (Secp256k1.fieldInv (Secp256k1.fieldAdd (Secp256k1.fieldSub qx px) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul py 2) (Secp256k1.fieldSub qx px)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0))))) (Secp256k1.fieldSub px (Secp256k1.fieldSub (Secp256k1.fieldSub (Secp256k1.fieldMul (Secp256k1.fieldMul (Secp256k1.fieldAdd (Secp256k1.fieldSub qy py) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul (Secp256k1.fieldMul px px) 3) (Secp256k1.fieldSub qy py)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0))) (Secp256k1.fieldInv (Secp256k1.fieldAdd (Secp256k1.fieldSub qx px) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul py 2) (Secp256k1.fieldSub qx px)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0))))) (Secp256k1.fieldMul (Secp256k1.fieldAdd (Secp256k1.fieldSub qy py) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul (Secp256k1.fieldMul px px) 3) (Secp256k1.fieldSub qy py)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0))) (Secp256k1.fieldInv (Secp256k1.fieldAdd (Secp256k1.fieldSub qx px) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul py 2) (Secp256k1.fieldSub qx px)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0)))))) px) qx))) py ∧
      Secp256k1.fieldSub (Secp256k1.fieldMul (Secp256k1.fieldMul (Secp256k1.fieldAdd (Secp256k1.fieldSub qy py) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul (Secp256k1.fieldMul px px) 3) (Secp256k1.fieldSub qy py)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0))) (Secp256k1.fieldInv (Secp256k1.fieldAdd (Secp256k1.fieldSub qx px) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul py 2) (Secp256k1.fieldSub qx px)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0))))) (Secp256k1.fieldSub px (Secp256k1.fieldSub (Secp256k1.fieldSub (Secp256k1.fieldMul (Secp256k1.fieldMul (Secp256k1.fieldAdd (Secp256k1.fieldSub qy py) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul (Secp256k1.fieldMul px px) 3) (Secp256k1.fieldSub qy py)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0))) (Secp256k1.fieldInv (Secp256k1.fieldAdd (Secp256k1.fieldSub qx px) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul py 2) (Secp256k1.fieldSub qx px)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0))))) (Secp256k1.fieldMul (Secp256k1.fieldAdd (Secp256k1.fieldSub qy py) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul (Secp256k1.fieldMul px px) 3) (Secp256k1.fieldSub qy py)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0))) (Secp256k1.fieldInv (Secp256k1.fieldAdd (Secp256k1.fieldSub qx px) (Secp256k1.fieldMul (Secp256k1.fieldSub (Secp256k1.fieldMul py 2) (Secp256k1.fieldSub qx px)) (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0)))))) px) qx))) py < Secp256k1.FIELD_P :=
    fieldMod_bounds _
  have hPPos : 0 < Secp256k1.FIELD_P := by decide
  cases hpi : (decide (px = 0) && decide (py = 0)) <;>
  cases hqi : (decide (qx = 0) && decide (qy = 0)) <;>
  cases hni : decide ((if decide (px = qx) = true then (1 : Int) else 0) - (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0) = 0) <;>
  simp only [Bool.and_true, Bool.and_false, Bool.not_true, Bool.not_false, Bool.or_true, Bool.or_false, Bool.false_eq_true, ↓reduceIte,
    Int.mul_one, Int.mul_zero, Int.add_zero, Int.zero_add] <;>
  exact ⟨⟨by omega, by omega⟩, ⟨by omega, by omega⟩⟩

private theorem runOps_n110Guard_valid (s : StackState) (c : Bool) (px py : Int) (rest : List Value)
    (hSafe : ¬ (c = true ∧ px ≠ 0 ∧ py = 0))
    (hStk : s.stack = .vBool c :: .vBigint py :: .vBigint px :: rest) :
    runOps [.opcode "OP_SWAP", .opcode "OP_NOT", .opcode "OP_BOOLAND", .opcode "OP_BOOLAND", .opcode "OP_NOT", .opcode "OP_VERIFY"] s =
      .ok { s with stack := rest } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hSplit : ([.opcode "OP_SWAP", .opcode "OP_NOT", .opcode "OP_BOOLAND", .opcode "OP_BOOLAND", .opcode "OP_NOT", .opcode "OP_VERIFY"] : List StackOp) =
      [.opcode "OP_SWAP", .opcode "OP_NOT"] ++ [.opcode "OP_BOOLAND"] ++ [.opcode "OP_BOOLAND"] ++ [.opcode "OP_NOT", .opcode "OP_VERIFY"] := rfl
  rw [hSplit, Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  have h1 : runOps [.opcode "OP_SWAP", .opcode "OP_NOT"]
      { stack := .vBool c :: .vBigint py :: .vBigint px :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBool (decide (py = 0)) :: .vBool c :: .vBigint px :: rest, altstack := alt, outputs := o, props := p, preimage := pre } := by
    by_cases hpy : py = 0 <;> simp [runOps, stepNonIf, runOpcode, applySwap, StackState.pop?, StackState.push, asBool?, hpy]
  rw [h1]; simp only []
  have h2 : runOps [.opcode "OP_BOOLAND"]
      { stack := .vBool (decide (py = 0)) :: .vBool c :: .vBigint px :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBool (c && decide (py = 0)) :: .vBigint px :: rest, altstack := alt, outputs := o, props := p, preimage := pre } := by
    cases c <;> cases decide (py = 0) <;>
      simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  rw [h2]; simp only []
  have h3 : runOps [.opcode "OP_BOOLAND"]
      { stack := .vBool (c && decide (py = 0)) :: .vBigint px :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBool (decide (px ≠ 0) && (c && decide (py = 0))) :: rest, altstack := alt, outputs := o, props := p, preimage := pre } := by
    cases (c && decide (py = 0)) <;> by_cases hpx : px = 0 <;>
      simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, hpx]
  rw [h3]; simp only []
  have hFalse : (decide (px ≠ 0) && (c && decide (py = 0))) = false := by
    cases c <;> by_cases hpx : px = 0 <;> by_cases hpy : py = 0 <;> simp_all
  rw [hFalse]
  simp [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, asBool?]

private theorem runOps_n110Guard_abort (s : StackState) (px : Int) (rest : List Value)
    (hpx : px ≠ 0)
    (hStk : s.stack = .vBool true :: .vBigint 0 :: .vBigint px :: rest) :
    runOps [.opcode "OP_SWAP", .opcode "OP_NOT", .opcode "OP_BOOLAND", .opcode "OP_BOOLAND", .opcode "OP_NOT", .opcode "OP_VERIFY"] s =
      .error .assertFailed := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hSplit : ([.opcode "OP_SWAP", .opcode "OP_NOT", .opcode "OP_BOOLAND", .opcode "OP_BOOLAND", .opcode "OP_NOT", .opcode "OP_VERIFY"] : List StackOp) =
      [.opcode "OP_SWAP", .opcode "OP_NOT"] ++ [.opcode "OP_BOOLAND"] ++ [.opcode "OP_BOOLAND"] ++ [.opcode "OP_NOT", .opcode "OP_VERIFY"] := rfl
  rw [hSplit, Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  have h1 : runOps [.opcode "OP_SWAP", .opcode "OP_NOT"]
      { stack := .vBool true :: .vBigint 0 :: .vBigint px :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBool true :: .vBool true :: .vBigint px :: rest, altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [runOps, stepNonIf, runOpcode, applySwap, StackState.pop?, StackState.push, asBool?]
  rw [h1]; simp only []
  have h2 : runOps [.opcode "OP_BOOLAND"]
      { stack := .vBool true :: .vBool true :: .vBigint px :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBool true :: .vBigint px :: rest, altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  rw [h2]; simp only []
  have h3 : runOps [.opcode "OP_BOOLAND"]
      { stack := .vBool true :: .vBigint px :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBool true :: rest, altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, hpx]
  rw [h3]; simp only []
  simp [runOps, stepNonIf, runOpcode, StackState.pop?, StackState.push, asBool?]

/-- `Ec.affineAdd` starting from `[qy, qx, py, px]` (top-first) with no vertical tangent
produces `[ry, rx]` matching `Secp256k1.affineAddDirect`. -/
theorem trackerRun_affineAdd {t : Tracker} {s0 : StackState} {rest : List Value}
    {px py qx qy : Int}
    (hNoTanY0 : ¬ (px = qx ∧ py = qy ∧ px ≠ 0 ∧ py = 0))
    (hRun : TrackerRun t s0 [.vBigint qy, .vBigint qx, .vBigint py, .vBigint px] rest)
    (hNm : t.nm.toList.reverse = [some "qy", some "qx", some "py", some "px"]) :
    let (rx, ry) := Secp256k1.affineAddDirect px py qx qy
    TrackerRun (Ec.affineAdd t) s0 [.vBigint ry, .vBigint rx] rest ∧
    (Ec.affineAdd t).nm.toList.reverse = [some "ry", some "rx"] := by
  unfold Ec.affineAdd Secp256k1.affineAddDirect
  dsimp only
  -- xeq = (px == qx), yeq = (py == qy), cond = xeq && yeq, notinf = NOT(xeq - cond)
  have ⟨h1, n1⟩ := trackerRun_copyToTop (name := "px") (newName := "_px_eq") (v := .vBigint px) hRun (by rw [hNm]; rfl); rw [hNm] at n1
  have ⟨h2, n2⟩ := trackerRun_copyToTop (name := "qx") (newName := "_qx_eq") (v := .vBigint qx) h1 (by rw [n1]; rfl); rw [n1] at n2
  have h3 := trackerRun_rawBlock h2 (k := 2) (prod := some "_xeq") (extras := [.opcode "OP_NUMEQUAL"])
      (vals' := [.vBool (decide (px = qx)), .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h2.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n3 := trackerRun_nm_rawBlock h3 n2; dsimp only [List.drop] at n3
  have ⟨h4, n4⟩ := trackerRun_copyToTop (name := "py") (newName := "_py_eq") (v := .vBigint py) h3 (by rw [n3]; rfl); rw [n3] at n4
  have ⟨h5, n5⟩ := trackerRun_copyToTop (name := "qy") (newName := "_qy_eq") (v := .vBigint qy) h4 (by rw [n4]; rfl); rw [n4] at n5
  have h6 := trackerRun_rawBlock h5 (k := 2) (prod := some "_yeq") (extras := [.opcode "OP_NUMEQUAL"])
      (vals' := [.vBool (decide (py = qy)), .vBool (decide (px = qx)), .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h5.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n6 := trackerRun_nm_rawBlock h6 n5; dsimp only [List.drop] at n6
  have ⟨h7, n7⟩ := trackerRun_copyToTop (name := "_xeq") (newName := "_xeq_c") (v := .vBool (decide (px = qx))) h6 (by rw [n6]; rfl); rw [n6] at n7
  have ⟨h8, n8⟩ := trackerRun_toTop h7 (name := "_yeq") (d := 1) (by rw [n7]; rfl) rfl; rw [n7] at n8; dsimp only [List.eraseIdx] at h8 n8
  have h9 := trackerRun_rawBlock h8 (k := 2) (prod := some "_cond") (extras := [.opcode "OP_BOOLAND"])
      (vals' := [.vBool (decide (px = qx) && decide (py = qy)), .vBool (decide (px = qx)), .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h8.1; simp at hL ⊢; omega)
      (by cases decide (px = qx) <;> cases decide (py = qy) <;>
            simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n9 := trackerRun_nm_rawBlock h9 n8; dsimp only [List.drop] at n9
  have ⟨h10, n10⟩ := trackerRun_toTop h9 (name := "_xeq") (d := 1) (by rw [n9]; rfl) rfl; rw [n9] at n10; dsimp only [List.eraseIdx] at h10 n10
  have ⟨h11, n11⟩ := trackerRun_copyToTop (name := "_cond") (newName := "_cond_c") (v := .vBool (decide (px = qx) && decide (py = qy))) h10 (by rw [n10]; rfl); rw [n10] at n11
  have h12 := trackerRun_rawBlock h11 (k := 2) (prod := some "_notinf") (extras := [.opcode "OP_SUB", .opcode "OP_NOT"])
      (vals' := [.vBool (decide ((if decide (px = qx) = true then (1 : Int) else 0) - (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0) = 0)),
        .vBool (decide (px = qx) && decide (py = qy)), .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h11.1; simp at hL ⊢; omega)
      (by cases decide (px = qx) <;> cases decide (py = qy) <;>
            simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, asBool?])
  have n12 := trackerRun_nm_rawBlock h12 n11; dsimp only [List.drop] at n12
  generalize (decide ((if decide (px = qx) = true then (1 : Int) else 0) - (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0) = 0)) = vNotinf at h12 ⊢
  -- N-110 guard: NOT(cond AND px != 0 AND py == 0)
  have ⟨h13, n13⟩ := trackerRun_copyToTop (name := "px") (newName := "_px_g") (v := .vBigint px) h12 (by rw [n12]; rfl); rw [n12] at n13
  have ⟨h14, n14⟩ := trackerRun_copyToTop (name := "py") (newName := "_py_g") (v := .vBigint py) h13 (by rw [n13]; rfl); rw [n13] at n14
  have ⟨h15, n15⟩ := trackerRun_copyToTop (name := "_cond") (newName := "_cond_g") (v := .vBool (decide (px = qx) && decide (py = qy))) h14 (by rw [n14]; rfl); rw [n14] at n15
  have h16 := trackerRun_rawBlock h15 (k := 3) (prod := none)
      (extras := [.opcode "OP_SWAP", .opcode "OP_NOT", .opcode "OP_BOOLAND", .opcode "OP_BOOLAND", .opcode "OP_NOT", .opcode "OP_VERIFY"])
      (vals' := [.vBool vNotinf, .vBool (decide (px = qx) && decide (py = qy)), .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h15.1; simp at hL ⊢; omega)
      (runOps_n110Guard_valid _ (decide (px = qx) && decide (py = qy)) px py
        (.vBool vNotinf :: .vBool (decide (px = qx) && decide (py = qy)) :: .vBigint qy :: .vBigint qx :: .vBigint py :: .vBigint px :: rest)
        (by rintro ⟨hC, hpx, hpy⟩
            simp only [Bool.and_eq_true, decide_eq_true_eq] at hC
            exact hNoTanY0 ⟨hC.1, hC.2, hpx, hpy⟩)
        rfl)
  have n16 := trackerRun_nm_rawBlock h16 n15; dsimp only [List.drop] at n16
  generalize (decide (px = qx) && decide (py = qy)) = vCond at h16 ⊢
  -- chord numerator / denominator
  have ⟨h17, n17⟩ := trackerRun_copyToTop (name := "qy") (newName := "_qy1") (v := .vBigint qy) h16 (by rw [n16]; rfl); rw [n16] at n17
  have ⟨h18, n18⟩ := trackerRun_copyToTop (name := "py") (newName := "_py1") (v := .vBigint py) h17 (by rw [n17]; rfl); rw [n17] at n18
  have ⟨h19, n19⟩ := trackerRun_fieldSub h18 (aName := "_qy1") (bName := "_py1") (resultName := "_num_chord")
    (da := 1) (db := 1) (by rw [n18]; rfl) rfl (by rw [n18]; rfl) rfl (by omega); rw [n18] at n19; dsimp at h19 n19
  have ⟨h20, n20⟩ := trackerRun_copyToTop (name := "qx") (newName := "_qx1") (v := .vBigint qx) h19 (by rw [n19]; rfl); rw [n19] at n20
  have ⟨h21, n21⟩ := trackerRun_copyToTop (name := "px") (newName := "_px1") (v := .vBigint px) h20 (by rw [n20]; rfl); rw [n20] at n21
  have ⟨h22, n22⟩ := trackerRun_fieldSub h21 (aName := "_qx1") (bName := "_px1") (resultName := "_den_chord")
    (da := 1) (db := 1) (by rw [n21]; rfl) rfl (by rw [n21]; rfl) rfl (by omega); rw [n21] at n22; dsimp at h22 n22
  -- tangent numerator / denominator: 3*px^2 and 2*py
  have ⟨h23, n23⟩ := trackerRun_copyToTop (name := "px") (newName := "_px_t") (v := .vBigint px) h22 (by rw [n22]; rfl); rw [n22] at n23
  have ⟨h24, n24⟩ := trackerRun_fieldSqr h23 (aName := "_px_t") (resultName := "_px_sq") (d := 0)
    (by rw [n23]; rfl) rfl (by decide); rw [n23] at n24; dsimp at h24 n24
  have ⟨h25, n25⟩ := trackerRun_fieldMulConst3 h24 (aName := "_px_sq") (resultName := "_num_tan") (d := 0)
    (by rw [n24]; rfl) rfl; rw [n24] at n25; dsimp at h25 n25
  have ⟨h26, n26⟩ := trackerRun_copyToTop (name := "py") (newName := "_py_t") (v := .vBigint py) h25 (by rw [n25]; rfl); rw [n25] at n26
  have ⟨h27, n27⟩ := trackerRun_fieldMulConst2 h26 (aName := "_py_t") (resultName := "_den_tan") (d := 0)
    (by rw [n26]; rfl) rfl; rw [n26] at n27; dsimp at h27 n27
  generalize Secp256k1.fieldSub qy py = vNumC at h27 ⊢
  generalize Secp256k1.fieldSub qx px = vDenC at h27 ⊢
  generalize Secp256k1.fieldMul (Secp256k1.fieldMul px px) 3 = vNumT at h27 ⊢
  generalize Secp256k1.fieldMul py 2 = vDenT at h27 ⊢
  -- num = num_chord + cond*(num_tan - num_chord)
  have ⟨h28, n28⟩ := trackerRun_copyToTop (name := "_num_chord") (newName := "_num_chord_c") (v := .vBigint vNumC) h27 (by rw [n27]; rfl); rw [n27] at n28
  have ⟨h29, n29⟩ := trackerRun_fieldSub h28 (aName := "_num_tan") (bName := "_num_chord_c") (resultName := "_num_diff")
    (da := 2) (db := 1) (by rw [n28]; rfl) rfl (by rw [n28]; rfl) rfl (by omega); rw [n28] at n29; dsimp at h29 n29
  have ⟨h30, n30⟩ := trackerRun_copyToTop (name := "_cond") (newName := "_cond_n") (v := .vBool vCond) h29 (by rw [n29]; rfl); rw [n29] at n30
  have ⟨h31, n31⟩ := trackerRun_fieldMulBool h30 (aName := "_num_diff") (bName := "_cond_n") (resultName := "_num_sel")
    (da := 1) (db := 1) (by rw [n30]; rfl) rfl (by rw [n30]; rfl) rfl (by omega); rw [n30] at n31; dsimp at h31 n31
  have ⟨h32, n32⟩ := trackerRun_fieldAdd h31 (aName := "_num_chord") (bName := "_num_sel") (resultName := "_s_num")
    (da := 3) (db := 1) (by rw [n31]; rfl) rfl (by rw [n31]; rfl) rfl (by omega); rw [n31] at n32; dsimp at h32 n32
  -- den = den_chord + cond*(den_tan - den_chord)
  have ⟨h33, n33⟩ := trackerRun_copyToTop (name := "_den_chord") (newName := "_den_chord_c") (v := .vBigint vDenC) h32 (by rw [n32]; rfl); rw [n32] at n33
  have ⟨h34, n34⟩ := trackerRun_fieldSub h33 (aName := "_den_tan") (bName := "_den_chord_c") (resultName := "_den_diff")
    (da := 2) (db := 1) (by rw [n33]; rfl) rfl (by rw [n33]; rfl) rfl (by omega); rw [n33] at n34; dsimp at h34 n34
  have ⟨h35, n35⟩ := trackerRun_toTop h34 (name := "_cond") (d := 4) (by rw [n34]; rfl) rfl; rw [n34] at n35; dsimp at h35 n35
  have h35r := trackerRun_rename "_cond_d" h35; have n35r := tracker_nm_rename "_cond_d" n35
  have ⟨h36, n36⟩ := trackerRun_fieldMulBool h35r (aName := "_den_diff") (bName := "_cond_d") (resultName := "_den_sel")
    (da := 1) (db := 1) (by rw [n35r]; rfl) rfl (by rw [n35r]; rfl) rfl (by omega); rw [n35r] at n36; dsimp at h36 n36
  have ⟨h37, n37⟩ := trackerRun_fieldAdd h36 (aName := "_den_chord") (bName := "_den_sel") (resultName := "_s_den")
    (da := 2) (db := 1) (by rw [n36]; rfl) rfl (by rw [n36]; rfl) rfl (by omega); rw [n36] at n37; dsimp at h37 n37
  generalize Secp256k1.fieldAdd vNumC (Secp256k1.fieldMul (Secp256k1.fieldSub vNumT vNumC) (if vCond = true then 1 else 0)) = vSNum at h37 ⊢
  generalize Secp256k1.fieldAdd vDenC (Secp256k1.fieldMul (Secp256k1.fieldSub vDenT vDenC) (if vCond = true then 1 else 0)) = vSDen at h37 ⊢
  -- s = s_num / s_den mod p
  have ⟨h38, n38⟩ := trackerRun_fieldInv (aName := "_s_den") (resultName := "_s_den_inv") (d := 0)
    (by decide) (by decide) h37 (by rw [n37]; rfl) rfl (by rw [n37]; rfl); rw [n37] at n38; dsimp at h38 n38
  have ⟨h39, n39⟩ := trackerRun_fieldMul h38 (aName := "_s_num") (bName := "_s_den_inv") (resultName := "_s")
    (da := 1) (db := 1) (by rw [n38]; rfl) rfl (by rw [n38]; rfl) rfl (by omega); rw [n38] at n39; dsimp at h39 n39
  generalize Secp256k1.fieldMul vSNum (Secp256k1.fieldInv vSDen) = vS at h39 ⊢
  -- rx = s^2 - px - qx mod p
  have ⟨h40, n40⟩ := copyToTop_at (name := "_s") (newName := "_s_keep") 0 h39 (by rw [n39]; rfl) (by simp); rw [n39] at n40; dsimp at h40 n40
  have ⟨h41, n41⟩ := trackerRun_fieldSqr h40 (aName := "_s") (resultName := "_s2") (d := 1)
    (by rw [n40]; rfl) rfl (by decide); rw [n40] at n41; dsimp at h41 n41
  have ⟨h42, n42⟩ := trackerRun_copyToTop (name := "px") (newName := "_px2") (v := .vBigint px) h41 (by rw [n41]; rfl); rw [n41] at n42
  have ⟨h43, n43⟩ := trackerRun_fieldSub h42 (aName := "_s2") (bName := "_px2") (resultName := "_rx1")
    (da := 1) (db := 1) (by rw [n42]; rfl) rfl (by rw [n42]; rfl) rfl (by omega); rw [n42] at n43; dsimp at h43 n43
  have ⟨h44, n44⟩ := trackerRun_copyToTop (name := "qx") (newName := "_qx2") (v := .vBigint qx) h43 (by rw [n43]; rfl); rw [n43] at n44
  have ⟨h45, n45⟩ := trackerRun_fieldSub h44 (aName := "_rx1") (bName := "_qx2") (resultName := "rx")
    (da := 1) (db := 1) (by rw [n44]; rfl) rfl (by rw [n44]; rfl) rfl (by omega); rw [n44] at n45; dsimp at h45 n45
  generalize Secp256k1.fieldSub (Secp256k1.fieldSub (Secp256k1.fieldMul vS vS) px) qx = vRx0 at h45 ⊢
  -- ry = s * (px - rx) - py mod p
  have ⟨h46, n46⟩ := trackerRun_copyToTop (name := "px") (newName := "_px3") (v := .vBigint px) h45 (by rw [n45]; rfl); rw [n45] at n46
  have ⟨h47, n47⟩ := copyToTop_at (name := "rx") (newName := "_rx2") 1 h46 (by rw [n46]; rfl) (by simp); rw [n46] at n47; dsimp at h47 n47
  have ⟨h48, n48⟩ := trackerRun_fieldSub h47 (aName := "_px3") (bName := "_rx2") (resultName := "_px_rx")
    (da := 1) (db := 1) (by rw [n47]; rfl) rfl (by rw [n47]; rfl) rfl (by omega); rw [n47] at n48; dsimp at h48 n48
  have ⟨h49, n49⟩ := trackerRun_fieldMul h48 (aName := "_s_keep") (bName := "_px_rx") (resultName := "_s_px_rx")
    (da := 2) (db := 1) (by rw [n48]; rfl) rfl (by rw [n48]; rfl) rfl (by omega); rw [n48] at n49; dsimp at h49 n49
  have ⟨h50, n50⟩ := trackerRun_copyToTop (name := "py") (newName := "_py2") (v := .vBigint py) h49 (by rw [n49]; rfl); rw [n49] at n50
  have ⟨h51, n51⟩ := trackerRun_fieldSub h50 (aName := "_s_px_rx") (bName := "_py2") (resultName := "ry")
    (da := 1) (db := 1) (by rw [n50]; rfl) rfl (by rw [n50]; rfl) rfl (by omega); rw [n50] at n51; dsimp at h51 n51
  exact trackerRun_emitAffineInfinitySelect h51 n51

/-- `Ec.jacobianDouble` preserves `[jz, jy, jx] ++ tail` for any tail. -/
theorem trackerRun_jacobianDouble {t : Tracker} {s0 : StackState} {rest tailVals : List Value}
    {tailNm : List (Option String)} {jx jy jz : Int}
    (hRun : TrackerRun t s0 ([.vBigint jz, .vBigint jy, .vBigint jx] ++ tailVals) rest)
    (hNm : t.nm.toList.reverse = [some "jz", some "jy", some "jx"] ++ tailNm) :
    let (nx, ny, nz) := Secp256k1.jacobianDouble jx jy jz
    TrackerRun (Ec.jacobianDouble t) s0
      ([.vBigint nz, .vBigint ny, .vBigint nx] ++ tailVals) rest ∧
    (Ec.jacobianDouble t).nm.toList.reverse =
      [some "jz", some "jy", some "jx"] ++ tailNm := by
  unfold Ec.jacobianDouble Secp256k1.jacobianDouble
  dsimp only
  -- Save jy, jx, jz
  have ⟨h1, n1⟩ := trackerRun_copyToTop (name := "jy") (newName := "_jy_save") (v := .vBigint jy) hRun (by rw [hNm]; rfl); rw [hNm] at n1
  have ⟨h2, n2⟩ := trackerRun_copyToTop (name := "jx") (newName := "_jx_save") (v := .vBigint jx) h1 (by rw [n1]; rfl); rw [n1] at n2
  have ⟨h3, n3⟩ := trackerRun_copyToTop (name := "jz") (newName := "_jz_save") (v := .vBigint jz) h2 (by rw [n2]; rfl); rw [n2] at n3
  -- A = jy^2
  have ⟨h4, n4⟩ := trackerRun_fieldSqr h3 (aName := "jy") (resultName := "_A") (d := 4)
    (by rw [n3]; rfl) rfl (by decide); rw [n3] at n4; dsimp at h4 n4
  -- B = 4 * jx * A
  have ⟨h5, n5⟩ := copyToTop_at (name := "_A") (newName := "_A_save") 0 h4 (by rw [n4]; rfl) (by simp); rw [n4] at n5; dsimp at h5 n5
  have ⟨h6, n6⟩ := trackerRun_fieldMul h5 (aName := "jx") (bName := "_A") (resultName := "_xA")
    (da := 6) (db := 2) (by rw [n5]; rfl) rfl (by rw [n5]; rfl) rfl (by omega); rw [n5] at n6; dsimp at h6 n6
  have h7 := trackerRun_pushInt "_four" 4 h6; have n7 := tracker_nm_pushInt "_four" 4 n6
  have ⟨h8, n8⟩ := trackerRun_fieldMul h7 (aName := "_xA") (bName := "_four") (resultName := "_B")
    (da := 1) (db := 1) (by rw [n7]; rfl) rfl (by rw [n7]; rfl) rfl (by omega); rw [n7] at n8; dsimp at h8 n8
  -- C = 8 * A^2
  have ⟨h9, n9⟩ := trackerRun_fieldSqr h8 (aName := "_A_save") (resultName := "_A2") (d := 1)
    (by rw [n8]; rfl) rfl (by decide); rw [n8] at n9; dsimp at h9 n9
  have h10 := trackerRun_pushInt "_eight" 8 h9; have n10 := tracker_nm_pushInt "_eight" 8 n9
  have ⟨h11, n11⟩ := trackerRun_fieldMul h10 (aName := "_A2") (bName := "_eight") (resultName := "_C")
    (da := 1) (db := 1) (by rw [n10]; rfl) rfl (by rw [n10]; rfl) rfl (by omega); rw [n10] at n11; dsimp at h11 n11
  -- D = 3 * X^2
  have ⟨h12, n12⟩ := trackerRun_fieldSqr h11 (aName := "_jx_save") (resultName := "_x2") (d := 3)
    (by rw [n11]; rfl) rfl (by decide); rw [n11] at n12; dsimp at h12 n12
  have h13 := trackerRun_pushInt "_three" 3 h12; have n13 := tracker_nm_pushInt "_three" 3 n12
  have ⟨h14, n14⟩ := trackerRun_fieldMul h13 (aName := "_x2") (bName := "_three") (resultName := "_D")
    (da := 1) (db := 1) (by rw [n13]; rfl) rfl (by rw [n13]; rfl) rfl (by omega); rw [n13] at n14; dsimp at h14 n14
  -- nx = D^2 - 2*B
  have ⟨h15, n15⟩ := copyToTop_at (name := "_D") (newName := "_D_save") 0 h14 (by rw [n14]; rfl) (by simp); rw [n14] at n15; dsimp at h15 n15
  have ⟨h16, n16⟩ := copyToTop_at (name := "_B") (newName := "_B_save") 3 h15 (by rw [n15]; rfl) (by simp); rw [n15] at n16; dsimp at h16 n16
  have ⟨h17, n17⟩ := trackerRun_fieldSqr h16 (aName := "_D") (resultName := "_D2") (d := 2)
    (by rw [n16]; rfl) rfl (by decide); rw [n16] at n17; dsimp at h17 n17
  have ⟨h18, n18⟩ := copyToTop_at (name := "_B") (newName := "_B1") 4 h17 (by rw [n17]; rfl) (by simp); rw [n17] at n18; dsimp at h18 n18
  have ⟨h19, n19⟩ := trackerRun_fieldMulConst2 h18 (aName := "_B1") (resultName := "_2B") (d := 0)
    (by rw [n18]; rfl) rfl; rw [n18] at n19; dsimp at h19 n19
  have ⟨h20, n20⟩ := trackerRun_fieldSub h19 (aName := "_D2") (bName := "_2B") (resultName := "_nx")
    (da := 1) (db := 1) (by rw [n19]; rfl) rfl (by rw [n19]; rfl) rfl (by omega); rw [n19] at n20; dsimp at h20 n20
  -- ny = D*(B - nx) - C
  have ⟨h21, n21⟩ := copyToTop_at (name := "_nx") (newName := "_nx_copy") 0 h20 (by rw [n20]; rfl) (by simp); rw [n20] at n21; dsimp at h21 n21
  have ⟨h22, n22⟩ := trackerRun_fieldSub h21 (aName := "_B_save") (bName := "_nx_copy") (resultName := "_B_nx")
    (da := 2) (db := 1) (by rw [n21]; rfl) rfl (by rw [n21]; rfl) rfl (by omega); rw [n21] at n22; dsimp at h22 n22
  have ⟨h23, n23⟩ := trackerRun_fieldMul h22 (aName := "_D_save") (bName := "_B_nx") (resultName := "_D_B_nx")
    (da := 2) (db := 1) (by rw [n22]; rfl) rfl (by rw [n22]; rfl) rfl (by omega); rw [n22] at n23; dsimp at h23 n23
  have ⟨h24, n24⟩ := trackerRun_fieldSub h23 (aName := "_D_B_nx") (bName := "_C") (resultName := "_ny")
    (da := 0) (db := 2) (by rw [n23]; rfl) rfl (by rw [n23]; rfl) rfl (by omega); rw [n23] at n24; dsimp at h24 n24
  -- nz = 2 * Y * Z
  have ⟨h25, n25⟩ := trackerRun_fieldMul h24 (aName := "_jy_save") (bName := "_jz_save") (resultName := "_yz")
    (da := 4) (db := 4) (by rw [n24]; rfl) rfl (by rw [n24]; rfl) rfl (by omega); rw [n24] at n25; dsimp at h25 n25
  have ⟨h26, n26⟩ := trackerRun_fieldMulConst2 h25 (aName := "_yz") (resultName := "_nz") (d := 0)
    (by rw [n25]; rfl) rfl; rw [n25] at n26; dsimp at h26 n26
  -- Cleanup: drop _B, drop jz, toTop/rename _nx→jx, _ny→jy, _nz→jz
  have ⟨h27, n27⟩ := trackerRun_toTop h26 (name := "_B") (d := 3) (by rw [n26]; rfl) rfl
  rw [n26] at n27; dsimp at h27 n27
  have h27d := trackerRun_drop h27; have n27d := tracker_nm_drop n27
  have ⟨h28, n28⟩ := trackerRun_toTop h27d (name := "jz") (d := 3) (by rw [n27d]; rfl) rfl
  rw [n27d] at n28; dsimp at h28 n28
  have h28d := trackerRun_drop h28; have n28d := tracker_nm_drop n28
  have ⟨h29, n29⟩ := trackerRun_toTop h28d (name := "_nx") (d := 2) (by rw [n28d]; rfl) rfl
  rw [n28d] at n29; dsimp at h29 n29
  have h29r := trackerRun_rename "jx" h29; have n29r := tracker_nm_rename "jx" n29
  have ⟨h30, n30⟩ := trackerRun_toTop h29r (name := "_ny") (d := 2) (by rw [n29r]; rfl) rfl
  rw [n29r] at n30; dsimp at h30 n30
  have h30r := trackerRun_rename "jy" h30; have n30r := tracker_nm_rename "jy" n30
  have ⟨h31, n31⟩ := trackerRun_toTop h30r (name := "_nz") (d := 2) (by rw [n30r]; rfl) rfl
  rw [n30r] at n31; dsimp at h31 n31
  exact ⟨trackerRun_rename "jz" h31, tracker_nm_rename "jz" n31⟩

/-- `Ec.buildJacobianAddAffineBody` preserves the 6-slot `[jz, jy, jx, _k, ay, ax]` layout. -/
theorem runOps_buildJacobianAddAffineBody (s0 : StackState) (rest : List Value)
    (jx jy jz k' ay ax : Int)
    (hStk : s0.stack = .vBigint jz :: .vBigint jy :: .vBigint jx ::
                       .vBigint k' :: .vBigint ay :: .vBigint ax :: rest) :
    let initNm : Array (Option String) := #[some "ax", some "ay", some "_k", some "jx", some "jy", some "jz"]
    let (x3, y3, z3) := Secp256k1.jacobianAddAffine jx jy jz ax ay
    runOps (Ec.buildJacobianAddAffineBody initNm) s0 =
      .ok { s0 with stack := .vBigint z3 :: .vBigint y3 :: .vBigint x3 ::
                             .vBigint k' :: .vBigint ay :: .vBigint ax :: rest } := by
  dsimp only
  have hNmEq : (#[some "ax", some "ay", some "_k", some "jx", some "jy", some "jz"] : Array (Option String)).toList.reverse =
      [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"] := rfl
  generalize (#[some "ax", some "ay", some "_k", some "jx", some "jy", some "jz"] : Array (Option String)) = initNm at hNmEq ⊢
  have hRun0 : TrackerRun ({ nm := initNm, ops := #[] } : Tracker) s0
      [.vBigint jz, .vBigint jy, .vBigint jx, .vBigint k', .vBigint ay, .vBigint ax] rest :=
    ⟨by have := congrArg List.length hNmEq; simp at this ⊢; omega,
     by cases s0; simp only at hStk; subst hStk; simp [runOps]⟩
  have hNm0 : ({ nm := initNm, ops := #[] } : Tracker).nm.toList.reverse =
      [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"] := hNmEq
  unfold Ec.buildJacobianAddAffineBody Ec.jacobianAddAffineBody Secp256k1.jacobianAddAffine
  simp only [Bool.false_eq_true, ↓reduceIte]
  generalize ({ nm := initNm, ops := #[] } : Tracker) = it0 at hRun0 hNm0 ⊢
  -- Save copies
  have ⟨h1, n1⟩ := trackerRun_copyToTop (name := "jz") (newName := "_jz_for_z1cu") (v := .vBigint jz) hRun0 (by rw [hNm0]; rfl); rw [hNm0] at n1
  have ⟨h2, n2⟩ := trackerRun_copyToTop (name := "jz") (newName := "_jz_for_z3") (v := .vBigint jz) h1 (by rw [n1]; rfl); rw [n1] at n2
  have ⟨h3, n3⟩ := trackerRun_copyToTop (name := "jy") (newName := "_jy_for_y3") (v := .vBigint jy) h2 (by rw [n2]; rfl); rw [n2] at n3
  have ⟨h4, n4⟩ := trackerRun_copyToTop (name := "jx") (newName := "_jx_for_u1h2") (v := .vBigint jx) h3 (by rw [n3]; rfl); rw [n3] at n4
  -- Z1sq = jz^2
  have ⟨h5, n5⟩ := trackerRun_fieldSqr h4 (aName := "jz") (resultName := "_Z1sq") (d := 4)
    (by rw [n4]; rfl) rfl (by decide); rw [n4] at n5; dsimp at h5 n5
  -- Z1cu = _jz_for_z1cu * Z1sq
  have ⟨h6, n6⟩ := copyToTop_at (name := "_Z1sq") (newName := "_Z1sq_for_u2") 0 h5 (by rw [n5]; rfl) (by simp); rw [n5] at n6; dsimp at h6 n6
  have ⟨h7, n7⟩ := trackerRun_fieldMul h6 (aName := "_jz_for_z1cu") (bName := "_Z1sq") (resultName := "_Z1cu")
    (da := 5) (db := 2) (by rw [n6]; rfl) rfl (by rw [n6]; rfl) rfl (by omega); rw [n6] at n7; dsimp at h7 n7
  -- U2 = ax * Z1sq_for_u2
  have ⟨h8, n8⟩ := trackerRun_copyToTop (name := "ax") (newName := "_ax_c") (v := .vBigint ax) h7 (by rw [n7]; rfl); rw [n7] at n8
  have ⟨h9, n9⟩ := trackerRun_fieldMul h8 (aName := "_ax_c") (bName := "_Z1sq_for_u2") (resultName := "_U2")
    (da := 0) (db := 2) (by rw [n8]; rfl) rfl (by rw [n8]; rfl) rfl (by omega); rw [n8] at n9; dsimp at h9 n9
  -- S2 = ay * Z1cu
  have ⟨h10, n10⟩ := trackerRun_copyToTop (name := "ay") (newName := "_ay_c") (v := .vBigint ay) h9 (by rw [n9]; rfl); rw [n9] at n10
  have ⟨h11, n11⟩ := trackerRun_fieldMul h10 (aName := "_ay_c") (bName := "_Z1cu") (resultName := "_S2")
    (da := 0) (db := 2) (by rw [n10]; rfl) rfl (by rw [n10]; rfl) rfl (by omega); rw [n10] at n11; dsimp at h11 n11
  -- H = U2 - jx, R = S2 - jy
  have ⟨h12, n12⟩ := trackerRun_fieldSub h11 (aName := "_U2") (bName := "jx") (resultName := "_H")
    (da := 1) (db := 6) (by rw [n11]; rfl) rfl (by rw [n11]; rfl) rfl (by omega); rw [n11] at n12; dsimp at h12 n12
  have ⟨h13, n13⟩ := trackerRun_fieldSub h12 (aName := "_S2") (bName := "jy") (resultName := "_R")
    (da := 1) (db := 5) (by rw [n12]; rfl) rfl (by rw [n12]; rfl) rfl (by omega); rw [n12] at n13; dsimp at h13 n13
  generalize Secp256k1.fieldSub (Secp256k1.fieldMul ax (Secp256k1.fieldMul jz jz)) jx = vH at h13 ⊢
  generalize Secp256k1.fieldSub (Secp256k1.fieldMul ay (Secp256k1.fieldMul jz (Secp256k1.fieldMul jz jz))) jy = vR at h13 ⊢
  -- Save H
  have ⟨h14, n14⟩ := copyToTop_at (name := "_H") (newName := "_H_for_h3") 1 h13 (by rw [n13]; rfl) (by simp); rw [n13] at n14; dsimp at h14 n14
  have ⟨h15, n15⟩ := copyToTop_at (name := "_H") (newName := "_H_for_z3") 2 h14 (by rw [n14]; rfl) (by simp); rw [n14] at n15; dsimp at h15 n15
  -- H2 = H^2
  have ⟨h16, n16⟩ := trackerRun_fieldSqr h15 (aName := "_H") (resultName := "_H2") (d := 3)
    (by rw [n15]; rfl) rfl (by decide); rw [n15] at n16; dsimp at h16 n16
  generalize Secp256k1.fieldMul vH vH = vH2 at h16 ⊢
  have ⟨h17, n17⟩ := copyToTop_at (name := "_H2") (newName := "_H2_for_u1h2") 0 h16 (by rw [n16]; rfl) (by simp); rw [n16] at n17; dsimp at h17 n17
  -- H3 = H_for_h3 * H2
  have ⟨h18, n18⟩ := trackerRun_fieldMul h17 (aName := "_H_for_h3") (bName := "_H2") (resultName := "_H3")
    (da := 3) (db := 2) (by rw [n17]; rfl) rfl (by rw [n17]; rfl) rfl (by omega); rw [n17] at n18; dsimp at h18 n18
  -- U1H2 = _jx_for_u1h2 * H2_for_u1h2
  have ⟨h19, n19⟩ := trackerRun_fieldMul h18 (aName := "_jx_for_u1h2") (bName := "_H2_for_u1h2") (resultName := "_U1H2")
    (da := 4) (db := 2) (by rw [n18]; rfl) rfl (by rw [n18]; rfl) rfl (by omega); rw [n18] at n19; dsimp at h19 n19
  generalize Secp256k1.fieldMul vH vH2 = vH3 at h19 ⊢
  generalize Secp256k1.fieldMul jx vH2 = vU1H2 at h19 ⊢
  -- Save R, U1H2, H3
  have ⟨h20, n20⟩ := copyToTop_at (name := "_R") (newName := "_R_for_y3") 3 h19 (by rw [n19]; rfl) (by simp); rw [n19] at n20; dsimp at h20 n20
  have ⟨h21, n21⟩ := copyToTop_at (name := "_U1H2") (newName := "_U1H2_for_y3") 1 h20 (by rw [n20]; rfl) (by simp); rw [n20] at n21; dsimp at h21 n21
  have ⟨h22, n22⟩ := copyToTop_at (name := "_H3") (newName := "_H3_for_y3") 3 h21 (by rw [n21]; rfl) (by simp); rw [n21] at n22; dsimp at h22 n22
  -- X3 = R^2 - H3 - 2*U1H2
  have ⟨h23, n23⟩ := trackerRun_fieldSqr h22 (aName := "_R") (resultName := "_R2") (d := 6)
    (by rw [n22]; rfl) rfl (by decide); rw [n22] at n23; dsimp at h23 n23
  have ⟨h24, n24⟩ := trackerRun_fieldSub h23 (aName := "_R2") (bName := "_H3") (resultName := "_x3_tmp")
    (da := 0) (db := 5) (by rw [n23]; rfl) rfl (by rw [n23]; rfl) rfl (by omega); rw [n23] at n24; dsimp at h24 n24
  have ⟨h25, n25⟩ := trackerRun_fieldMulConst2 h24 (aName := "_U1H2") (resultName := "_2U1H2") (d := 4)
    (by rw [n24]; rfl) rfl; rw [n24] at n25; dsimp at h25 n25
  have ⟨h26, n26⟩ := trackerRun_fieldSub h25 (aName := "_x3_tmp") (bName := "_2U1H2") (resultName := "_X3")
    (da := 1) (db := 1) (by rw [n25]; rfl) rfl (by rw [n25]; rfl) rfl (by omega); rw [n25] at n26; dsimp at h26 n26
  generalize Secp256k1.fieldSub (Secp256k1.fieldSub (Secp256k1.fieldMul vR vR) vH3) (Secp256k1.fieldMul vU1H2 2) = vX3 at h26 ⊢
  -- Y3 = R_for_y3*(U1H2_for_y3 - X3) - jy_for_y3*H3_for_y3
  have ⟨h27, n27⟩ := copyToTop_at (name := "_X3") (newName := "_X3_c") 0 h26 (by rw [n26]; rfl) (by simp); rw [n26] at n27; dsimp at h27 n27
  have ⟨h28, n28⟩ := trackerRun_fieldSub h27 (aName := "_U1H2_for_y3") (bName := "_X3_c") (resultName := "_u_minus_x")
    (da := 3) (db := 1) (by rw [n27]; rfl) rfl (by rw [n27]; rfl) rfl (by omega); rw [n27] at n28; dsimp at h28 n28
  have ⟨h29, n29⟩ := trackerRun_fieldMul h28 (aName := "_R_for_y3") (bName := "_u_minus_x") (resultName := "_r_tmp")
    (da := 3) (db := 1) (by rw [n28]; rfl) rfl (by rw [n28]; rfl) rfl (by omega); rw [n28] at n29; dsimp at h29 n29
  have ⟨h30, n30⟩ := trackerRun_fieldMul h29 (aName := "_jy_for_y3") (bName := "_H3_for_y3") (resultName := "_jy_h3")
    (da := 4) (db := 3) (by rw [n29]; rfl) rfl (by rw [n29]; rfl) rfl (by omega); rw [n29] at n30; dsimp at h30 n30
  have ⟨h31, n31⟩ := trackerRun_fieldSub h30 (aName := "_r_tmp") (bName := "_jy_h3") (resultName := "_Y3")
    (da := 1) (db := 1) (by rw [n30]; rfl) rfl (by rw [n30]; rfl) rfl (by omega); rw [n30] at n31; dsimp at h31 n31
  -- Z3 = _jz_for_z3 * _H_for_z3
  have ⟨h32, n32⟩ := trackerRun_fieldMul h31 (aName := "_jz_for_z3") (bName := "_H_for_z3") (resultName := "_Z3")
    (da := 3) (db := 3) (by rw [n31]; rfl) rfl (by rw [n31]; rfl) rfl (by omega); rw [n31] at n32; dsimp at h32 n32
  -- Rename _X3→jx, _Y3→jy, _Z3→jz
  have ⟨h33, n33⟩ := trackerRun_toTop h32 (name := "_X3") (d := 2) (by rw [n32]; rfl) rfl
  rw [n32] at n33; dsimp at h33 n33
  have h33r := trackerRun_rename "jx" h33; have n33r := tracker_nm_rename "jx" n33
  have ⟨h34, n34⟩ := trackerRun_toTop h33r (name := "_Y3") (d := 2) (by rw [n33r]; rfl) rfl
  rw [n33r] at n34; dsimp at h34 n34
  have h34r := trackerRun_rename "jy" h34; have n34r := tracker_nm_rename "jy" n34
  have ⟨h35, n35⟩ := trackerRun_toTop h34r (name := "_Z3") (d := 2) (by rw [n34r]; rfl) rfl
  rw [n34r] at n35; dsimp at h35 n35
  have h35r := trackerRun_rename "jz" h35
  exact h35r.2

/-- `Ec.buildJacobianAddOrDoubleBody` preserves the 6-slot `[jz, jy, jx, _k, ay, ax]` layout
and computes `Secp256k1.jacobianAddOrDouble`. -/
theorem runOps_buildJacobianAddOrDoubleBody (s0 : StackState) (rest : List Value)
    (jx jy jz k' ay ax : Int)
    (hStk : s0.stack = .vBigint jz :: .vBigint jy :: .vBigint jx ::
                       .vBigint k' :: .vBigint ay :: .vBigint ax :: rest) :
    let initNm : Array (Option String) := #[some "ax", some "ay", some "_k", some "jx", some "jy", some "jz"]
    let (x3, y3, z3) := Secp256k1.jacobianAddOrDouble jx jy jz ax ay
    runOps (Ec.buildJacobianAddOrDoubleBody initNm) s0 =
      .ok { s0 with stack := .vBigint z3 :: .vBigint y3 :: .vBigint x3 ::
                             .vBigint k' :: .vBigint ay :: .vBigint ax :: rest } := by
  dsimp only
  have hNmEq : (#[some "ax", some "ay", some "_k", some "jx", some "jy", some "jz"] : Array (Option String)).toList.reverse =
      [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"] := rfl
  generalize (#[some "ax", some "ay", some "_k", some "jx", some "jy", some "jz"] : Array (Option String)) = initNm at hNmEq ⊢
  have hRun0 : TrackerRun ({ nm := initNm, ops := #[] } : Tracker) s0
      [.vBigint jz, .vBigint jy, .vBigint jx, .vBigint k', .vBigint ay, .vBigint ax] rest :=
    ⟨by have := congrArg List.length hNmEq; simp at this ⊢; omega,
     by cases s0; simp only at hStk; subst hStk; simp [runOps]⟩
  have hNm0 : ({ nm := initNm, ops := #[] } : Tracker).nm.toList.reverse =
      [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"] := hNmEq
  unfold Ec.buildJacobianAddOrDoubleBody Ec.jacobianAddAffineBody Secp256k1.jacobianAddOrDouble Secp256k1.jacobianAddAffine
  dsimp only
  generalize ({ nm := initNm, ops := #[] } : Tracker) = it0 at hRun0 hNm0 ⊢
  -- Save _sx, _sy, _sz
  have ⟨hs1, ns1⟩ := trackerRun_copyToTop (name := "jx") (newName := "_sx") (v := .vBigint jx) hRun0 (by rw [hNm0]; rfl); rw [hNm0] at ns1
  have ⟨hs2, ns2⟩ := trackerRun_copyToTop (name := "jy") (newName := "_sy") (v := .vBigint jy) hs1 (by rw [ns1]; rfl); rw [ns1] at ns2
  have ⟨hs3, ns3⟩ := trackerRun_copyToTop (name := "jz") (newName := "_sz") (v := .vBigint jz) hs2 (by rw [ns2]; rfl); rw [ns2] at ns3
  -- jacobianAddAffineBody (keepHR := true)
  have ⟨h1, n1⟩ := trackerRun_copyToTop (name := "jz") (newName := "_jz_for_z1cu") (v := .vBigint jz) hs3 (by rw [ns3]; rfl); rw [ns3] at n1
  have ⟨h2, n2⟩ := trackerRun_copyToTop (name := "jz") (newName := "_jz_for_z3") (v := .vBigint jz) h1 (by rw [n1]; rfl); rw [n1] at n2
  have ⟨h3, n3⟩ := trackerRun_copyToTop (name := "jy") (newName := "_jy_for_y3") (v := .vBigint jy) h2 (by rw [n2]; rfl); rw [n2] at n3
  have ⟨h4, n4⟩ := trackerRun_copyToTop (name := "jx") (newName := "_jx_for_u1h2") (v := .vBigint jx) h3 (by rw [n3]; rfl); rw [n3] at n4
  have ⟨h5, n5⟩ := trackerRun_fieldSqr h4 (aName := "jz") (resultName := "_Z1sq") (d := 7)
    (by rw [n4]; rfl) rfl (by decide); rw [n4] at n5; dsimp at h5 n5
  have ⟨h6, n6⟩ := copyToTop_at (name := "_Z1sq") (newName := "_Z1sq_for_u2") 0 h5 (by rw [n5]; rfl) (by simp); rw [n5] at n6; dsimp at h6 n6
  have ⟨h7, n7⟩ := trackerRun_fieldMul h6 (aName := "_jz_for_z1cu") (bName := "_Z1sq") (resultName := "_Z1cu")
    (da := 5) (db := 2) (by rw [n6]; rfl) rfl (by rw [n6]; rfl) rfl (by omega); rw [n6] at n7; dsimp at h7 n7
  have ⟨h8, n8⟩ := trackerRun_copyToTop (name := "ax") (newName := "_ax_c") (v := .vBigint ax) h7 (by rw [n7]; rfl); rw [n7] at n8
  have ⟨h9, n9⟩ := trackerRun_fieldMul h8 (aName := "_ax_c") (bName := "_Z1sq_for_u2") (resultName := "_U2")
    (da := 0) (db := 2) (by rw [n8]; rfl) rfl (by rw [n8]; rfl) rfl (by omega); rw [n8] at n9; dsimp at h9 n9
  have ⟨h10, n10⟩ := trackerRun_copyToTop (name := "ay") (newName := "_ay_c") (v := .vBigint ay) h9 (by rw [n9]; rfl); rw [n9] at n10
  have ⟨h11, n11⟩ := trackerRun_fieldMul h10 (aName := "_ay_c") (bName := "_Z1cu") (resultName := "_S2")
    (da := 0) (db := 2) (by rw [n10]; rfl) rfl (by rw [n10]; rfl) rfl (by omega); rw [n10] at n11; dsimp at h11 n11
  have ⟨h12, n12⟩ := trackerRun_fieldSub h11 (aName := "_U2") (bName := "jx") (resultName := "_H")
    (da := 1) (db := 9) (by rw [n11]; rfl) rfl (by rw [n11]; rfl) rfl (by omega); rw [n11] at n12; dsimp at h12 n12
  have ⟨h13, n13⟩ := trackerRun_fieldSub h12 (aName := "_S2") (bName := "jy") (resultName := "_R")
    (da := 1) (db := 8) (by rw [n12]; rfl) rfl (by rw [n12]; rfl) rfl (by omega); rw [n12] at n13; dsimp at h13 n13
  generalize Secp256k1.fieldSub (Secp256k1.fieldMul ax (Secp256k1.fieldMul jz jz)) jx = vH at h13 ⊢
  generalize Secp256k1.fieldSub (Secp256k1.fieldMul ay (Secp256k1.fieldMul jz (Secp256k1.fieldMul jz jz))) jy = vR at h13 ⊢
  -- keepHR = true: copy _H → _H_keep, _R → _R_keep
  have ⟨hk1, nk1⟩ := copyToTop_at (name := "_H") (newName := "_H_keep") 1 h13 (by rw [n13]; rfl) (by simp); rw [n13] at nk1; dsimp at hk1 nk1
  have ⟨hk2, nk2⟩ := copyToTop_at (name := "_R") (newName := "_R_keep") 1 hk1 (by rw [nk1]; rfl) (by simp); rw [nk1] at nk2; dsimp at hk2 nk2
  -- rest of jacobianAddAffineBody
  have ⟨h14, n14⟩ := copyToTop_at (name := "_H") (newName := "_H_for_h3") 3 hk2 (by rw [nk2]; rfl) (by simp); rw [nk2] at n14; dsimp at h14 n14
  have ⟨h15, n15⟩ := copyToTop_at (name := "_H") (newName := "_H_for_z3") 4 h14 (by rw [n14]; rfl) (by simp); rw [n14] at n15; dsimp at h15 n15
  have ⟨h16, n16⟩ := trackerRun_fieldSqr h15 (aName := "_H") (resultName := "_H2") (d := 5)
    (by rw [n15]; rfl) rfl (by decide); rw [n15] at n16; dsimp at h16 n16
  generalize Secp256k1.fieldMul vH vH = vH2 at h16 ⊢
  have ⟨h17, n17⟩ := copyToTop_at (name := "_H2") (newName := "_H2_for_u1h2") 0 h16 (by rw [n16]; rfl) (by simp); rw [n16] at n17; dsimp at h17 n17
  have ⟨h18, n18⟩ := trackerRun_fieldMul h17 (aName := "_H_for_h3") (bName := "_H2") (resultName := "_H3")
    (da := 3) (db := 2) (by rw [n17]; rfl) rfl (by rw [n17]; rfl) rfl (by omega); rw [n17] at n18; dsimp at h18 n18
  have ⟨h19, n19⟩ := trackerRun_fieldMul h18 (aName := "_jx_for_u1h2") (bName := "_H2_for_u1h2") (resultName := "_U1H2")
    (da := 6) (db := 2) (by rw [n18]; rfl) rfl (by rw [n18]; rfl) rfl (by omega); rw [n18] at n19; dsimp at h19 n19
  generalize Secp256k1.fieldMul vH vH2 = vH3 at h19 ⊢
  generalize Secp256k1.fieldMul jx vH2 = vU1H2 at h19 ⊢
  have ⟨h20, n20⟩ := copyToTop_at (name := "_R") (newName := "_R_for_y3") 5 h19 (by rw [n19]; rfl) (by simp); rw [n19] at n20; dsimp at h20 n20
  have ⟨h21, n21⟩ := copyToTop_at (name := "_U1H2") (newName := "_U1H2_for_y3") 1 h20 (by rw [n20]; rfl) (by simp); rw [n20] at n21; dsimp at h21 n21
  have ⟨h22, n22⟩ := copyToTop_at (name := "_H3") (newName := "_H3_for_y3") 3 h21 (by rw [n21]; rfl) (by simp); rw [n21] at n22; dsimp at h22 n22
  have ⟨h23, n23⟩ := trackerRun_fieldSqr h22 (aName := "_R") (resultName := "_R2") (d := 8)
    (by rw [n22]; rfl) rfl (by decide); rw [n22] at n23; dsimp at h23 n23
  have ⟨h24, n24⟩ := trackerRun_fieldSub h23 (aName := "_R2") (bName := "_H3") (resultName := "_x3_tmp")
    (da := 0) (db := 5) (by rw [n23]; rfl) rfl (by rw [n23]; rfl) rfl (by omega); rw [n23] at n24; dsimp at h24 n24
  have ⟨h25, n25⟩ := trackerRun_fieldMulConst2 h24 (aName := "_U1H2") (resultName := "_2U1H2") (d := 4)
    (by rw [n24]; rfl) rfl; rw [n24] at n25; dsimp at h25 n25
  have ⟨h26, n26⟩ := trackerRun_fieldSub h25 (aName := "_x3_tmp") (bName := "_2U1H2") (resultName := "_X3")
    (da := 1) (db := 1) (by rw [n25]; rfl) rfl (by rw [n25]; rfl) rfl (by omega); rw [n25] at n26; dsimp at h26 n26
  generalize Secp256k1.fieldSub (Secp256k1.fieldSub (Secp256k1.fieldMul vR vR) vH3) (Secp256k1.fieldMul vU1H2 2) = vX3 at h26 ⊢
  have ⟨h27, n27⟩ := copyToTop_at (name := "_X3") (newName := "_X3_c") 0 h26 (by rw [n26]; rfl) (by simp); rw [n26] at n27; dsimp at h27 n27
  have ⟨h28, n28⟩ := trackerRun_fieldSub h27 (aName := "_U1H2_for_y3") (bName := "_X3_c") (resultName := "_u_minus_x")
    (da := 3) (db := 1) (by rw [n27]; rfl) rfl (by rw [n27]; rfl) rfl (by omega); rw [n27] at n28; dsimp at h28 n28
  have ⟨h29, n29⟩ := trackerRun_fieldMul h28 (aName := "_R_for_y3") (bName := "_u_minus_x") (resultName := "_r_tmp")
    (da := 3) (db := 1) (by rw [n28]; rfl) rfl (by rw [n28]; rfl) rfl (by omega); rw [n28] at n29; dsimp at h29 n29
  have ⟨h30, n30⟩ := trackerRun_fieldMul h29 (aName := "_jy_for_y3") (bName := "_H3_for_y3") (resultName := "_jy_h3")
    (da := 6) (db := 3) (by rw [n29]; rfl) rfl (by rw [n29]; rfl) rfl (by omega); rw [n29] at n30; dsimp at h30 n30
  have ⟨h31, n31⟩ := trackerRun_fieldSub h30 (aName := "_r_tmp") (bName := "_jy_h3") (resultName := "_Y3")
    (da := 1) (db := 1) (by rw [n30]; rfl) rfl (by rw [n30]; rfl) rfl (by omega); rw [n30] at n31; dsimp at h31 n31
  generalize Secp256k1.fieldSub (Secp256k1.fieldMul vR (Secp256k1.fieldSub vU1H2 vX3)) (Secp256k1.fieldMul jy vH3) = vY3 at h31 ⊢
  have ⟨h32, n32⟩ := trackerRun_fieldMul h31 (aName := "_jz_for_z3") (bName := "_H_for_z3") (resultName := "_Z3")
    (da := 5) (db := 3) (by rw [n31]; rfl) rfl (by rw [n31]; rfl) rfl (by omega); rw [n31] at n32; dsimp at h32 n32
  generalize Secp256k1.fieldMul jz vH = vZ3 at h32 ⊢
  have ⟨h33, n33⟩ := trackerRun_toTop h32 (name := "_X3") (d := 2) (by rw [n32]; rfl) rfl; rw [n32] at n33; dsimp at h33 n33
  have h33r := trackerRun_rename "jx" h33; have n33r := tracker_nm_rename "jx" n33
  have ⟨h34, n34⟩ := trackerRun_toTop h33r (name := "_Y3") (d := 2) (by rw [n33r]; rfl) rfl; rw [n33r] at n34; dsimp at h34 n34
  have h34r := trackerRun_rename "jy" h34; have n34r := tracker_nm_rename "jy" n34
  have ⟨h35, n35⟩ := trackerRun_toTop h34r (name := "_Z3") (d := 2) (by rw [n34r]; rfl) rfl; rw [n34r] at n35; dsimp at h35 n35
  have h35r := trackerRun_rename "jz" h35; have n35r := tracker_nm_rename "jz" n35
  -- cond = (_H_keep == 0) AND (_R_keep == 0)
  have ⟨hc1, nc1⟩ := trackerRun_toTop h35r (name := "_H_keep") (d := 4) (by rw [n35r]; rfl) rfl; rw [n35r] at nc1; dsimp at hc1 nc1
  have hc2 := trackerRun_pushInt "_zero_h" 0 hc1; have nc2 := tracker_nm_pushInt "_zero_h" 0 nc1
  have hc3 := trackerRun_rawBlock hc2 (k := 2) (prod := some "_h_is0") (extras := [.opcode "OP_NUMEQUAL"])
      (vals' := [.vBool (decide (vH = 0)), .vBigint vZ3, .vBigint vY3, .vBigint vX3, .vBigint vR, .vBigint jz, .vBigint jy, .vBigint jx, .vBigint k', .vBigint ay, .vBigint ax])
      (by have hL := hc2.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have nc3 := trackerRun_nm_rawBlock hc3 nc2; dsimp at nc3
  have ⟨hc4, nc4⟩ := trackerRun_toTop hc3 (name := "_R_keep") (d := 4) (by rw [nc3]; rfl) rfl; rw [nc3] at nc4; dsimp at hc4 nc4
  have hc5 := trackerRun_pushInt "_zero_r" 0 hc4; have nc5 := tracker_nm_pushInt "_zero_r" 0 nc4
  have hc6 := trackerRun_rawBlock hc5 (k := 2) (prod := some "_r_is0") (extras := [.opcode "OP_NUMEQUAL"])
      (vals' := [.vBool (decide (vR = 0)), .vBool (decide (vH = 0)), .vBigint vZ3, .vBigint vY3, .vBigint vX3, .vBigint jz, .vBigint jy, .vBigint jx, .vBigint k', .vBigint ay, .vBigint ax])
      (by have hL := hc5.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have nc6 := trackerRun_nm_rawBlock hc6 nc5; dsimp at nc6
  have ⟨hc7, nc7⟩ := trackerRun_toTop hc6 (name := "_h_is0") (d := 1) (by rw [nc6]; rfl) rfl; rw [nc6] at nc7; dsimp at hc7 nc7
  have ⟨hc8, nc8⟩ := trackerRun_toTop hc7 (name := "_r_is0") (d := 1) (by rw [nc7]; rfl) rfl; rw [nc7] at nc8; dsimp at hc8 nc8
  have hc9 := trackerRun_rawBlock hc8 (k := 2) (prod := some "_cond") (extras := [.opcode "OP_BOOLAND"])
      (vals' := [.vBool (decide (vH = 0) && decide (vR = 0)), .vBigint vZ3, .vBigint vY3, .vBigint vX3, .vBigint jz, .vBigint jy, .vBigint jx, .vBigint k', .vBigint ay, .vBigint ax])
      (by have hL := hc8.1; simp at hL ⊢; omega)
      (by cases decide (vH = 0) <;> cases decide (vR = 0) <;>
            simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have nc9 := trackerRun_nm_rawBlock hc9 nc8; dsimp at nc9
  generalize (decide (vH = 0) && decide (vR = 0)) = vCond at hc9 ⊢
  -- Move add result aside, restore saved accumulator, double it
  have ⟨hm1, nm1⟩ := trackerRun_toTop hc9 (name := "jx") (d := 3) (by rw [nc9]; rfl) rfl; rw [nc9] at nm1; dsimp at hm1 nm1
  have hm1r := trackerRun_rename "_add_x" hm1; have nm1r := tracker_nm_rename "_add_x" nm1
  have ⟨hm2, nm2⟩ := trackerRun_toTop hm1r (name := "jy") (d := 3) (by rw [nm1r]; rfl) rfl; rw [nm1r] at nm2; dsimp at hm2 nm2
  have hm2r := trackerRun_rename "_add_y" hm2; have nm2r := tracker_nm_rename "_add_y" nm2
  have ⟨hm3, nm3⟩ := trackerRun_toTop hm2r (name := "jz") (d := 3) (by rw [nm2r]; rfl) rfl; rw [nm2r] at nm3; dsimp at hm3 nm3
  have hm3r := trackerRun_rename "_add_z" hm3; have nm3r := tracker_nm_rename "_add_z" nm3
  have ⟨hm4, nm4⟩ := trackerRun_toTop hm3r (name := "_sx") (d := 6) (by rw [nm3r]; rfl) rfl; rw [nm3r] at nm4; dsimp at hm4 nm4
  have hm4r := trackerRun_rename "jx" hm4; have nm4r := tracker_nm_rename "jx" nm4
  have ⟨hm5, nm5⟩ := trackerRun_toTop hm4r (name := "_sy") (d := 6) (by rw [nm4r]; rfl) rfl; rw [nm4r] at nm5; dsimp at hm5 nm5
  have hm5r := trackerRun_rename "jy" hm5; have nm5r := tracker_nm_rename "jy" nm5
  have ⟨hm6, nm6⟩ := trackerRun_toTop hm5r (name := "_sz") (d := 6) (by rw [nm5r]; rfl) rfl; rw [nm5r] at nm6; dsimp at hm6 nm6
  have hm6r := trackerRun_rename "jz" hm6; have nm6r := tracker_nm_rename "jz" nm6
  have hDblPair := trackerRun_jacobianDouble hm6r nm6r
  generalize Secp256k1.jacobianDouble jx jy jz = dpt at hDblPair ⊢
  rcases dpt with ⟨dx3, dy3, dz3⟩
  dsimp only at hDblPair ⊢
  obtain ⟨hd0, nd0⟩ := hDblPair
  have ⟨hd1, nd1⟩ := trackerRun_toTop hd0 (name := "jx") (d := 2) (by rw [nd0]; rfl) rfl; rw [nd0] at nd1; dsimp at hd1 nd1
  have hd1r := trackerRun_rename "_dbl_x" hd1; have nd1r := tracker_nm_rename "_dbl_x" nd1
  have ⟨hd2, nd2⟩ := trackerRun_toTop hd1r (name := "jy") (d := 2) (by rw [nd1r]; rfl) rfl; rw [nd1r] at nd2; dsimp at hd2 nd2
  have hd2r := trackerRun_rename "_dbl_y" hd2; have nd2r := tracker_nm_rename "_dbl_y" nd2
  have ⟨hd3, nd3⟩ := trackerRun_toTop hd2r (name := "jz") (d := 2) (by rw [nd2r]; rfl) rfl; rw [nd2r] at nd3; dsimp at hd3 nd3
  have hd3r := trackerRun_rename "_dbl_z" hd3; have nd3r := tracker_nm_rename "_dbl_z" nd3
  -- selectCoord jx, jy, jz
  unfold Ec.selectCoord
  have ⟨hx0, nx0⟩ := trackerRun_copyToTop (name := "_cond") (newName := "_cond_x") (v := .vBool vCond) hd3r (by rw [nd3r]; rfl); rw [nd3r] at nx0
  have ⟨hx1, nx1⟩ := trackerRun_copyToTop (name := "_add_x") (newName := "_sel_add_c") (v := .vBigint vX3) hx0 (by rw [nx0]; rfl); rw [nx0] at nx1
  have ⟨hx2, nx2⟩ := trackerRun_fieldSub hx1 (aName := "_dbl_x") (bName := "_sel_add_c") (resultName := "_sel_diff")
    (da := 4) (db := 1) (by rw [nx1]; rfl) rfl (by rw [nx1]; rfl) rfl (by omega); rw [nx1] at nx2; dsimp at hx2 nx2
  have ⟨hx3, nx3⟩ := trackerRun_fieldMulBool hx2 (aName := "_sel_diff") (bName := "_cond_x") (resultName := "_sel_scaled")
    (da := 0) (db := 1) (by rw [nx2]; rfl) rfl (by rw [nx2]; rfl) rfl (by omega); rw [nx2] at nx3; dsimp at hx3 nx3
  have ⟨hx4, nx4⟩ := trackerRun_fieldAdd hx3 (aName := "_add_x") (bName := "_sel_scaled") (resultName := "jx")
    (da := 5) (db := 1) (by rw [nx3]; rfl) rfl (by rw [nx3]; rfl) rfl (by omega); rw [nx3] at nx4; dsimp at hx4 nx4
  have ⟨hy0, ny0⟩ := trackerRun_copyToTop (name := "_cond") (newName := "_cond_y") (v := .vBool vCond) hx4 (by rw [nx4]; rfl); rw [nx4] at ny0
  have ⟨hy1, ny1⟩ := trackerRun_copyToTop (name := "_add_y") (newName := "_sel_add_c") (v := .vBigint vY3) hy0 (by rw [ny0]; rfl); rw [ny0] at ny1
  have ⟨hy2, ny2⟩ := trackerRun_fieldSub hy1 (aName := "_dbl_y") (bName := "_sel_add_c") (resultName := "_sel_diff")
    (da := 4) (db := 1) (by rw [ny1]; rfl) rfl (by rw [ny1]; rfl) rfl (by omega); rw [ny1] at ny2; dsimp at hy2 ny2
  have ⟨hy3, ny3⟩ := trackerRun_fieldMulBool hy2 (aName := "_sel_diff") (bName := "_cond_y") (resultName := "_sel_scaled")
    (da := 0) (db := 1) (by rw [ny2]; rfl) rfl (by rw [ny2]; rfl) rfl (by omega); rw [ny2] at ny3; dsimp at hy3 ny3
  have ⟨hy4, ny4⟩ := trackerRun_fieldAdd hy3 (aName := "_add_y") (bName := "_sel_scaled") (resultName := "jy")
    (da := 4) (db := 1) (by rw [ny3]; rfl) rfl (by rw [ny3]; rfl) rfl (by omega); rw [ny3] at ny4; dsimp at hy4 ny4
  have ⟨hz0, nz0⟩ := trackerRun_toTop hy4 (name := "_cond") (d := 4) (by rw [ny4]; rfl) rfl; rw [ny4] at nz0; dsimp at hz0 nz0
  have hz0r := trackerRun_rename "_cond_z" hz0; have nz0r := tracker_nm_rename "_cond_z" nz0
  have ⟨hz1, nz1⟩ := trackerRun_copyToTop (name := "_add_z") (newName := "_sel_add_c") (v := .vBigint vZ3) hz0r (by rw [nz0r]; rfl); rw [nz0r] at nz1
  have ⟨hz2, nz2⟩ := trackerRun_fieldSub hz1 (aName := "_dbl_z") (bName := "_sel_add_c") (resultName := "_sel_diff")
    (da := 4) (db := 1) (by rw [nz1]; rfl) rfl (by rw [nz1]; rfl) rfl (by omega); rw [nz1] at nz2; dsimp at hz2 nz2
  have ⟨hz3, nz3⟩ := trackerRun_fieldMulBool hz2 (aName := "_sel_diff") (bName := "_cond_z") (resultName := "_sel_scaled")
    (da := 0) (db := 1) (by rw [nz2]; rfl) rfl (by rw [nz2]; rfl) rfl (by omega); rw [nz2] at nz3; dsimp at hz3 nz3
  have ⟨hz4, _⟩ := trackerRun_fieldAdd hz3 (aName := "_add_z") (bName := "_sel_scaled") (resultName := "jz")
    (da := 3) (db := 1) (by rw [nz3]; rfl) rfl (by rw [nz3]; rfl) rfl (by omega)
  exact hz4.2

/-- `Ec.jacobianToAffine` maps `[jz, jy, jx, _k, ay, ax]` → `[ry, rx, _k, ay, ax]`. -/
theorem trackerRun_jacobianToAffine {t : Tracker} {s0 : StackState} {rest : List Value}
    {jx jy jz k' ay ax : Int} {rxName ryName : String}
    (hRun : TrackerRun t s0 [.vBigint jz, .vBigint jy, .vBigint jx, .vBigint k', .vBigint ay, .vBigint ax] rest)
    (hNm : t.nm.toList.reverse = [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"])
    (hNe : rxName ≠ "_zinv3" ∧ rxName ≠ "jy") :
    let (rx, ry) := Secp256k1.jacobianToAffine jx jy jz
    TrackerRun (Ec.jacobianToAffine t rxName ryName) s0
      [.vBigint ry, .vBigint rx, .vBigint k', .vBigint ay, .vBigint ax] rest ∧
    (Ec.jacobianToAffine t rxName ryName).nm.toList.reverse =
      [some ryName, some rxName, some "_k", some "ay", some "ax"] := by
  unfold Ec.jacobianToAffine Secp256k1.jacobianToAffine
  dsimp only
  have ⟨h1, n1⟩ := trackerRun_fieldInv (aName := "jz") (resultName := "_zinv") (d := 0)
    (by decide) (by decide) hRun (by rw [hNm]; rfl) rfl (by rw [hNm]; rfl)
  rw [hNm] at n1; dsimp at h1 n1
  have ⟨h2, n2⟩ := trackerRun_copyToTop (name := "_zinv") (newName := "_zinv_keep") (v := .vBigint (Secp256k1.fieldInv jz)) h1 (by rw [n1]; rfl); rw [n1] at n2
  have ⟨h3, n3⟩ := trackerRun_fieldSqr h2 (aName := "_zinv") (resultName := "_zinv2") (d := 1)
    (by rw [n2]; rfl) rfl (by decide); rw [n2] at n3; dsimp at h3 n3
  have ⟨h4, n4⟩ := copyToTop_at (name := "_zinv2") (newName := "_zinv2_keep") 0 h3 (by rw [n3]; rfl) (by simp); rw [n3] at n4; dsimp at h4 n4
  have ⟨h5, n5⟩ := trackerRun_fieldMul h4 (aName := "_zinv_keep") (bName := "_zinv2") (resultName := "_zinv3")
    (da := 2) (db := 2) (by rw [n4]; rfl) rfl (by rw [n4]; rfl) rfl (by omega); rw [n4] at n5; dsimp at h5 n5
  have ⟨h6, n6⟩ := trackerRun_fieldMul h5 (aName := "jx") (bName := "_zinv2_keep") (resultName := rxName)
    (da := 3) (db := 2) (by rw [n5]; rfl) rfl (by rw [n5]; rfl) rfl (by omega); rw [n5] at n6; dsimp at h6 n6
  have ⟨h7, n7⟩ := trackerRun_fieldMul h6 (aName := "jy") (bName := "_zinv3") (resultName := ryName)
    (da := 2) (db := 2) (by rw [n6, findDepthAux_cons_ne _ (by simp [hNe.2]), findDepthAux_cons_ne _ (by decide), findDepthAux_cons_eq]; rfl)
    rfl (by rw [n6, List.eraseIdx_cons_succ, List.eraseIdx_cons_succ, List.eraseIdx_zero,
             findDepthAux_cons_ne _ (by decide), findDepthAux_cons_ne _ (by simp [hNe.1]), findDepthAux_cons_eq]; rfl)
    rfl (by omega)
  rw [n6] at n7; dsimp at h7 n7
  exact ⟨h7, n7⟩

/-- One iteration `Ec.ecMulIter t bit` preserves the 6-slot layout and computes `ecMulIterSpec`. -/
theorem trackerRun_ecMulIter (bit : Nat) {t : Tracker} {s0 : StackState} {rest : List Value}
    {jx jy jz k' ay ax : Int}
    (hk : 0 ≤ k')
    (hRun : TrackerRun t s0 [.vBigint jz, .vBigint jy, .vBigint jx, .vBigint k', .vBigint ay, .vBigint ax] rest)
    (hNm : t.nm.toList.reverse = [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"]) :
    let (nx, ny, nz) := Secp256k1.ecMulIterSpec k' ax ay bit jx jy jz
    TrackerRun (Ec.ecMulIter t bit) s0
      [.vBigint nz, .vBigint ny, .vBigint nx, .vBigint k', .vBigint ay, .vBigint ax] rest ∧
    (Ec.ecMulIter t bit).nm.toList.reverse =
      [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"] := by
  unfold Ec.ecMulIter Secp256k1.ecMulIterSpec
  dsimp only
  have hDblPair := trackerRun_jacobianDouble hRun hNm
  generalize Secp256k1.jacobianDouble jx jy jz = dpt at hDblPair ⊢
  rcases dpt with ⟨dx, dy, dz⟩
  dsimp only at hDblPair ⊢
  obtain ⟨hDbl, hNmDbl⟩ := hDblPair
  have ⟨hCk, hNmCk⟩ := trackerRun_copyToTop (name := "_k") (newName := "_k_copy") (v := .vBigint k') hDbl (by rw [hNmDbl]; rfl)
  rw [hNmDbl] at hNmCk
  let tS : Tracker :=
    if bit = 1 then (Ec.jacobianDouble t |>.copyToTop "_k" "_k_copy").rawBlock 1 (some "_shifted") [.opcode "OP_2DIV"]
    else if bit > 1 then
      ((Ec.jacobianDouble t |>.copyToTop "_k" "_k_copy").pushInt "_shift" (Int.ofNat bit)).rawBlock 2 (some "_shifted") [.opcode "OP_RSHIFTNUM"]
    else (Ec.jacobianDouble t |>.copyToTop "_k" "_k_copy").rename "_shifted"
  have hShift :
      TrackerRun tS s0
        [.vBigint (k' / (2 ^ bit : Int)), .vBigint dz, .vBigint dy, .vBigint dx, .vBigint k', .vBigint ay, .vBigint ax] rest ∧
      tS.nm.toList.reverse =
        [some "_shifted", some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"] := by
    dsimp only [tS]
    by_cases h1 : bit = 1
    · subst h1
      simp only [↓reduceIte, Int.pow_one]
      refine ⟨trackerRun_rawBlock hCk (by have hL := hCk.1; simp at hL ⊢; omega) ?_, ?_⟩
      · simp [runOps, stepNonIf, runOpcode, liftIntUnary, StackState.pop?, StackState.push,
              Int.tdiv_eq_ediv_of_nonneg hk]
      · rw [rawBlock_nm_reverse, hNmCk]; rfl
    · by_cases hGt : bit > 1
      · simp only [h1, hGt, ↓reduceIte]
        have hP := trackerRun_pushInt "_shift" (Int.ofNat bit) hCk
        have hNmP := tracker_nm_pushInt "_shift" (Int.ofNat bit) hNmCk
        refine ⟨trackerRun_rawBlock hP (by have hL := hP.1; simp at hL ⊢; omega) ?_, ?_⟩
        · have hNotNeg : ¬ ((bit : Int) < 0) := by omega
          simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
                asNum?, asInt?, hNotNeg, Int.tdiv_eq_ediv_of_nonneg hk]
        · rw [rawBlock_nm_reverse, hNmP]; rfl
      · have h0 : bit = 0 := by omega
        subst h0
        simp only [show (0 : Nat) ≠ 1 by omega, show ¬ ((0 : Nat) > 1) by omega, ↓reduceIte,
          Int.pow_zero, Int.ediv_one]
        exact ⟨trackerRun_rename "_shifted" hCk, tracker_nm_rename "_shifted" hNmCk⟩
  obtain ⟨hS, hNmS⟩ := hShift
  -- push 2, OP_MOD → _bit = (k' / 2^bit).tmod 2
  have hP2 := trackerRun_pushInt "_two" 2 hS
  have hNmP2 := tracker_nm_pushInt "_two" 2 hNmS
  have hMod : TrackerRun ((tS.pushInt "_two" 2).rawBlock 2 (some "_bit") [.opcode "OP_MOD"]) s0
      [.vBigint ((k' / (2 ^ bit : Int)).tmod 2), .vBigint dz, .vBigint dy, .vBigint dx, .vBigint k', .vBigint ay, .vBigint ax] rest := by
    apply trackerRun_rawBlock hP2 (by have hL := hP2.1; simp at hL ⊢; omega)
    simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, asNum?, asInt?]
  have hNmMod : ((tS.pushInt "_two" 2).rawBlock 2 (some "_bit") [.opcode "OP_MOD"]).nm.toList.reverse =
      [some "_bit", some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"] := by
    rw [rawBlock_nm_reverse, hNmP2]; rfl
  -- toTop "_bit" (depth 0 → identity)
  have ⟨hTopB, hNmTopB⟩ := trackerRun_toTop hMod (name := "_bit") (d := 0) (by rw [hNmMod]; rfl) rfl
  rw [hNmMod] at hNmTopB; dsimp at hTopB hNmTopB
  -- nmAfterPop = #[some "ax", some "ay", some "_k", some "jx", some "jy", some "jz"]
  have hNmPop : (((tS.pushInt "_two" 2).rawBlock 2 (some "_bit") [.opcode "OP_MOD"]).toTop "_bit").nm.pop =
      #[some "ax", some "ay", some "_k", some "jx", some "jy", some "jz"] := by
    apply Array.ext'
    rw [Array.toList_pop]
    have hL : (((tS.pushInt "_two" 2).rawBlock 2 (some "_bit") [.opcode "OP_MOD"]).toTop "_bit").nm.toList =
        [some "ax", some "ay", some "_k", some "jx", some "jy", some "jz", some "_bit"] := by
      have := congrArg List.reverse hNmTopB; simpa using this
    rw [hL]; rfl
  -- Execute the `.ifOp addOps (some [])`
  change let nmAfterPop := (((tS.pushInt "_two" 2).rawBlock 2 (some "_bit") [.opcode "OP_MOD"]).toTop "_bit").nm.pop
         let addOps := if bit = 0 then Ec.buildJacobianAddOrDoubleBody nmAfterPop else Ec.buildJacobianAddAffineBody nmAfterPop
         let ifOp := StackOp.ifOp addOps (some [])
         TrackerRun { nm := nmAfterPop, ops := (((tS.pushInt "_two" 2).rawBlock 2 (some "_bit") [.opcode "OP_MOD"]).toTop "_bit").ops.push ifOp } s0 _ rest ∧ _
  dsimp only
  rw [hNmPop]
  refine ⟨⟨by simp, ?_⟩, rfl⟩
  rw [Array.toList_push, Stack.Eval.runOps_append, hTopB.2]
  simp only [List.cons_append, List.nil_append]
  have hBitIff := tmod2_ne_zero_iff_emod2_ne_zero (k' / (2 ^ bit : Int))
  by_cases hBit : (k' / (2 ^ bit : Int)) % 2 ≠ 0
  · have hBitT : (k' / (2 ^ bit : Int)).tmod 2 ≠ 0 := hBitIff.mpr hBit
    rw [if_pos hBit]
    by_cases hB0 : bit = 0
    · rw [if_pos hB0, if_pos hB0]
      have hIf :
          runOps [.ifOp (Ec.buildJacobianAddOrDoubleBody #[some "ax", some "ay", some "_k", some "jx", some "jy", some "jz"]) (some [])]
            { s0 with stack := .vBigint ((k' / (2 ^ bit : Int)).tmod 2) :: .vBigint dz :: .vBigint dy ::
                               .vBigint dx :: .vBigint k' :: .vBigint ay :: .vBigint ax :: rest } =
          runOps (Ec.buildJacobianAddOrDoubleBody #[some "ax", some "ay", some "_k", some "jx", some "jy", some "jz"])
            { s0 with stack := .vBigint dz :: .vBigint dy :: .vBigint dx ::
                               .vBigint k' :: .vBigint ay :: .vBigint ax :: rest } := by
        rw [runOps]
        simp only [StackState.pop?, asBool?, decide_eq_true hBitT]
        cases hR : runOps (Ec.buildJacobianAddOrDoubleBody #[some "ax", some "ay", some "_k", some "jx", some "jy", some "jz"]) _ <;>
          simp [runOps]
      rw [hIf]
      exact runOps_buildJacobianAddOrDoubleBody _ rest dx dy dz k' ay ax rfl
    · rw [if_neg hB0, if_neg hB0]
      have hIf :
          runOps [.ifOp (Ec.buildJacobianAddAffineBody #[some "ax", some "ay", some "_k", some "jx", some "jy", some "jz"]) (some [])]
            { s0 with stack := .vBigint ((k' / (2 ^ bit : Int)).tmod 2) :: .vBigint dz :: .vBigint dy ::
                               .vBigint dx :: .vBigint k' :: .vBigint ay :: .vBigint ax :: rest } =
          runOps (Ec.buildJacobianAddAffineBody #[some "ax", some "ay", some "_k", some "jx", some "jy", some "jz"])
            { s0 with stack := .vBigint dz :: .vBigint dy :: .vBigint dx ::
                               .vBigint k' :: .vBigint ay :: .vBigint ax :: rest } := by
        rw [runOps]
        simp only [StackState.pop?, asBool?, decide_eq_true hBitT]
        cases hR : runOps (Ec.buildJacobianAddAffineBody #[some "ax", some "ay", some "_k", some "jx", some "jy", some "jz"]) _ <;>
          simp [runOps]
      rw [hIf]
      exact runOps_buildJacobianAddAffineBody _ rest dx dy dz k' ay ax rfl
  · have hBitF : ¬ ((k' / (2 ^ bit : Int)).tmod 2 ≠ 0) := fun h => hBit (hBitIff.mp h)
    rw [if_neg hBit]
    rw [runOps]
    simp only [StackState.pop?, asBool?, decide_eq_false hBitF, runOps]

theorem trackerRun_ecMulIterLoop :
    ∀ (n : Nat) (t : Tracker) (s0 : StackState) (rest : List Value) (jx jy jz k' ay ax : Int),
      0 ≤ k' →
      TrackerRun t s0 [.vBigint jz, .vBigint jy, .vBigint jx, .vBigint k', .vBigint ay, .vBigint ax] rest →
      t.nm.toList.reverse = [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"] →
      let (nx, ny, nz) := Secp256k1.ecMulIterLoopSpec k' ax ay n (jx, jy, jz)
      TrackerRun (Ec.ecMulIterLoop n t) s0
        [.vBigint nz, .vBigint ny, .vBigint nx, .vBigint k', .vBigint ay, .vBigint ax] rest ∧
      (Ec.ecMulIterLoop n t).nm.toList.reverse =
        [some "jz", some "jy", some "jx", some "_k", some "ay", some "ax"]
  | 0, t, s0, rest, jx, jy, jz, k', ay, ax, hk, hRun, hNm =>
      trackerRun_ecMulIter 0 hk hRun hNm
  | n + 1, t, s0, rest, jx, jy, jz, k', ay, ax, hk, hRun, hNm => by
      unfold Ec.ecMulIterLoop Secp256k1.ecMulIterLoopSpec
      have hStepPair := trackerRun_ecMulIter (n + 1) hk hRun hNm
      generalize Secp256k1.ecMulIterSpec k' ax ay (n + 1) jx jy jz = p1 at hStepPair ⊢
      rcases p1 with ⟨x1, y1, z1⟩
      dsimp only at hStepPair ⊢
      exact trackerRun_ecMulIterLoop n (Ec.ecMulIter t (n + 1)) s0 rest x1 y1 z1 k' ay ax hk hStepPair.1 hStepPair.2

/-! ## 6. Full Operational Theorems for All 10 secp256k1 Builtins -/

/-! ### 6.1 `ecModReduce` -/

theorem runOps_emitEcModReduce_sim (s : StackState) (a m : Int) (rest : List Value)
    (hStk : s.stack = .vBigint m :: .vBigint a :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "ecModReduce" [.vBigint a, .vBigint m] = .ok (some v) ∧
      runOps Ec.emitEcModReduce s = .ok { s with stack := v :: rest } ∧
      valMatchesType v .tInt) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "ecModReduce" [.vBigint a, .vBigint m] = .error e1 ∧
      runOps Ec.emitEcModReduce s = .error e2) := by
  by_cases hm : m ≠ 0
  · left
    refine ⟨.vBigint (ANF.Eval.Crypto.ecModReduce a m), ?_, ?_, trivial⟩
    · simp [ANF.Eval.callBuiltin?, hm]; rfl
    · have hEq : ANF.Eval.Crypto.ecModReduce a m = Int.tmod (Int.tmod a m + m) m := by
        simp [ANF.Eval.Crypto.ecModReduce, Secp256k1.ecModReduce, hm]
      rw [hEq]
      exact runOps_fieldModOps_raw s a m rest hm hStk
  · right
    have hm0 : m = 0 := by omega
    subst hm0
    refine ⟨.divByZero, .divByZero, ?_, runOps_fieldModOps_zero s a rest hStk⟩
    simp [ANF.Eval.callBuiltin?]

/-! ### 6.2 `ecPointX` (F-0044 canonical coordinates) -/

theorem runOps_emitEcPointX_sim (s : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes pt :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "ecPointX" [.vBytes pt] = .ok (some v) ∧
      runOps Ec.emitEcPointX s = .ok { s with stack := v :: rest } ∧
      valMatchesType v .tInt) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "ecPointX" [.vBytes pt] = .error e1 ∧
      runOps Ec.emitEcPointX s = .error e2) := by
  by_cases hOk : pt.size = 64 ∧ Secp256k1.pointX pt < Secp256k1.FIELD_P ∧ Secp256k1.pointY pt < Secp256k1.FIELD_P
  · left
    refine ⟨.vBigint (ANF.Eval.Crypto.ecPointX pt), ?_, ?_, trivial⟩
    · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hOk.1, hOk.2.1, hOk.2.2]; rfl
    · unfold Ec.emitEcPointX
      have hInit : TrackerRun (Tracker.init [some "_pt"]) s [.vBytes pt] rest :=
        ⟨rfl, by cases s; simp only at hStk; subst hStk; simp [Tracker.init, runOps]⟩
      have hNm0 : (Tracker.init [some "_pt"]).nm.toList.reverse = [some "_pt"] := rfl
      have ⟨hDec, hNmDec⟩ := trackerRun_decomposePoint (ptName := "_pt") (xName := "_x") (yName := "_y")
        hOk.1 (by decide) hInit (d := 0) (by rw [hNm0]; rfl) rfl
      rw [hNm0] at hNmDec; dsimp at hDec hNmDec
      have ⟨hCan, _⟩ := trackerRun_emitCoordCanonVerify_valid (xName := "_x") (yName := "_y")
        (dx := 1) (dy := 0) hOk.2.1 hOk.2.2 hDec (by rw [hNmDec]; rfl) rfl (by rw [hNmDec]; rfl) rfl (by decide)
      have hDrop := trackerRun_drop hCan
      exact hDrop.2
  · right
    unfold Ec.emitEcPointX
    by_cases hSz : pt.size = 64
    · have hBadCan : ¬ (Secp256k1.pointX pt < Secp256k1.FIELD_P ∧ Secp256k1.pointY pt < Secp256k1.FIELD_P) :=
        fun h => hOk ⟨hSz, h.1, h.2⟩
      have hInit : TrackerRun (Tracker.init [some "_pt"]) s [.vBytes pt] rest :=
        ⟨rfl, by cases s; simp only at hStk; subst hStk; simp [Tracker.init, runOps]⟩
      have hNm0 : (Tracker.init [some "_pt"]).nm.toList.reverse = [some "_pt"] := rfl
      have ⟨hDec, hNmDec⟩ := trackerRun_decomposePoint (ptName := "_pt") (xName := "_x") (yName := "_y")
        hSz (by decide) hInit (d := 0) (by rw [hNm0]; rfl) rfl
      rw [hNm0] at hNmDec; dsimp at hDec hNmDec
      have hCanErr := trackerRun_emitCoordCanonVerify_abort (xName := "_x") (yName := "_y")
        (dx := 1) (dy := 0) hBadCan hDec (by rw [hNmDec]; rfl) rfl (by rw [hNmDec]; rfl) rfl (by decide)
      have hDropOps : (Ec.emitCoordCanonVerify (Ec.decomposePoint (Tracker.init [some "_pt"]) "_pt" "_x" "_y") "_x" "_y").drop.ops.toList =
          (Ec.emitCoordCanonVerify (Ec.decomposePoint (Tracker.init [some "_pt"]) "_pt" "_x" "_y") "_x" "_y").ops.toList ++ [.drop] := by
        simp [Tracker.drop, Tracker.emit]
      refine ⟨.assertFailed, .assertFailed, ?_, ?_⟩
      · simp only [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, if_neg hOk]
      · rw [hDropOps, Stack.Eval.runOps_append, hCanErr]
    · have hDecOps : (Ec.decomposePoint (Tracker.init [some "_pt"]) "_pt" "_x" "_y").ops.toList =
          (Ec.emitPointLenVerify 64 ++ [.push (.bigint 32), .opcode "OP_SPLIT"]) ++
          emitReverse32Ops ++
          ([.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM", .swap] ++
           emitReverse32Ops ++
           [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM", .swap]) := by
        unfold Ec.decomposePoint; dsimp only
        have hToTop0 : ((Tracker.init [some "_pt"]).toTop "_pt").ops.toList = [] := by
          have hD : (Tracker.init [some "_pt"]).findDepth "_pt" = 0 := rfl
          unfold Tracker.toTop Tracker.roll; rw [hD]; rfl
        have hToTop0' : (Tracker.init [some "_pt"]).toTop "_pt" = Tracker.init [some "_pt"] := by
          have hD : (Tracker.init [some "_pt"]).findDepth "_pt" = 0 := rfl
          unfold Tracker.toTop Tracker.roll; rw [hD]
        rw [hToTop0']
        let t1 := (Tracker.init [some "_pt"]).rawBlock 1 none (Ec.emitPointLenVerify 64 ++ [.push (.bigint 32), .opcode "OP_SPLIT"])
        let t2 : Tracker := { nm := (t1.nm.push (some "_dp_xb")).push (some "_dp_yb"), ops := t1.ops }
        let t3 := t2.rawBlock 1 (some "_y") (emitReverse32Ops ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])
        have hDxb : t3.findDepth "_dp_xb" = 1 := by
          simp [t3, t2, t1, Tracker.rawBlock, Tracker.init, Tracker.findDepth, Tracker.findDepthAux]
        have hToTop1 : (t3.toTop "_dp_xb").ops.toList = t3.ops.toList ++ [.swap] := by
          unfold Tracker.toTop Tracker.roll; rw [hDxb]; unfold Tracker.swap Tracker.emit; dsimp only; split <;> simp
        have hSwapOps : ∀ u : Tracker, u.swap.ops.toList = u.ops.toList ++ [.swap] := by
          intro u; unfold Tracker.swap Tracker.emit; dsimp only; split <;> simp
        change ((((t3.toTop "_dp_xb").rawBlock 1 (some "_x") _).swap).ops.toList) = _
        rw [hSwapOps, rawBlock_ops_toList, hToTop1]; dsimp only [t3, t2, t1]
        rw [rawBlock_ops_toList, rawBlock_ops_toList]; simp only [Tracker.init, Array.toList_empty, List.nil_append, List.append_assoc, List.cons_append]
      have hDecErr : runOps (Ec.decomposePoint (Tracker.init [some "_pt"]) "_pt" "_x" "_y").ops.toList s = .error .assertFailed := by
        rw [hDecOps, Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append]
        rw [runOps_emitPointLenVerify_abort s pt 64 rest hSz hStk]
      have hCanPref : ∃ suf, (Ec.emitCoordCanonVerify (Ec.decomposePoint (Tracker.init [some "_pt"]) "_pt" "_x" "_y") "_x" "_y").drop.ops.toList =
          (Ec.decomposePoint (Tracker.init [some "_pt"]) "_pt" "_x" "_y").ops.toList ++ suf := by
        unfold Ec.emitCoordCanonVerify; dsimp only
        have hC : ∀ u : Tracker, ∃ suf, u.drop.ops.toList = u.ops.toList ++ suf := fun u => ⟨[.drop], by simp [Tracker.drop, Tracker.emit]⟩
        have hRB : ∀ (u : Tracker) c n ops, ∃ suf, (u.rawBlock c n ops).ops.toList = u.ops.toList ++ suf := fun u c n ops => ⟨ops, rawBlock_ops_toList u c n ops⟩
        have hPF : ∀ (u : Tracker) n, ∃ suf, (Ec.pushFieldP u n).ops.toList = u.ops.toList ++ suf :=
          fun u n => ⟨[.push (.bigint Ec.fieldP)], by simp [Ec.pushFieldP, Tracker.pushInt, Tracker.emit]⟩
        have hCT : ∀ (u : Tracker) n n', ∃ suf, (u.copyToTop n n').ops.toList = u.ops.toList ++ suf := by
          intro u n n'; unfold Tracker.copyToTop Tracker.pick
          cases u.findDepth n with
          | zero => exact ⟨[.dup], by simp [Tracker.dup, Tracker.emit]⟩
          | succ d1 => cases d1 with
            | zero => exact ⟨[.over], by simp [Tracker.over, Tracker.emit]⟩
            | succ k => exact ⟨[.pickStruct (k + 2)], by simp [Tracker.emit]⟩
        have hTr : ∀ {a b c : Tracker}, (∃ s, b.ops.toList = a.ops.toList ++ s) → (∃ s, c.ops.toList = b.ops.toList ++ s) → (∃ s, c.ops.toList = a.ops.toList ++ s) := by
          intro a b c ⟨s1, h1⟩ ⟨s2, h2⟩; exact ⟨s1 ++ s2, by rw [h2, h1, List.append_assoc]⟩
        exact hTr (hTr (hTr (hTr (hTr (hTr (hTr (hCT _ _ _) (hPF _ _)) (hRB _ _ _ _)) (hCT _ _ _)) (hPF _ _)) (hRB _ _ _ _)) (hRB _ _ _ _)) (hC _)
      obtain ⟨suf, hSuf⟩ := hCanPref
      refine ⟨.assertFailed, .assertFailed, ?_, ?_⟩
      · simp only [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, if_neg hOk]
      · rw [hSuf, Stack.Eval.runOps_append, hDecErr]

/-! ### 6.3 `ecPointY` (F-0044 canonical coordinates) -/

theorem runOps_emitEcPointY_sim (s : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes pt :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "ecPointY" [.vBytes pt] = .ok (some v) ∧
      runOps Ec.emitEcPointY s = .ok { s with stack := v :: rest } ∧
      valMatchesType v .tInt) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "ecPointY" [.vBytes pt] = .error e1 ∧
      runOps Ec.emitEcPointY s = .error e2) := by
  by_cases hOk : pt.size = 64 ∧ Secp256k1.pointX pt < Secp256k1.FIELD_P ∧ Secp256k1.pointY pt < Secp256k1.FIELD_P
  · left
    refine ⟨.vBigint (ANF.Eval.Crypto.ecPointY pt), ?_, ?_, trivial⟩
    · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hOk.1, hOk.2.1, hOk.2.2]; rfl
    · unfold Ec.emitEcPointY
      have hInit : TrackerRun (Tracker.init [some "_pt"]) s [.vBytes pt] rest :=
        ⟨rfl, by cases s; simp only at hStk; subst hStk; simp [Tracker.init, runOps]⟩
      have hNm0 : (Tracker.init [some "_pt"]).nm.toList.reverse = [some "_pt"] := rfl
      have ⟨hDec, hNmDec⟩ := trackerRun_decomposePoint (ptName := "_pt") (xName := "_x") (yName := "_y")
        hOk.1 (by decide) hInit (d := 0) (by rw [hNm0]; rfl) rfl
      rw [hNm0] at hNmDec; dsimp at hDec hNmDec
      have ⟨hCan, _⟩ := trackerRun_emitCoordCanonVerify_valid (xName := "_x") (yName := "_y")
        (dx := 1) (dy := 0) hOk.2.1 hOk.2.2 hDec (by rw [hNmDec]; rfl) rfl (by rw [hNmDec]; rfl) rfl (by decide)
      have hSwap := trackerRun_swap hCan
      have hDrop := trackerRun_drop hSwap
      exact hDrop.2
  · right
    unfold Ec.emitEcPointY
    have hSD : ∀ u : Tracker, u.swap.drop.ops.toList = u.ops.toList ++ [.swap, .drop] := by
      intro u; unfold Tracker.drop Tracker.swap Tracker.emit; dsimp only; split <;> simp [List.append_assoc]
    by_cases hSz : pt.size = 64
    · have hBadCan : ¬ (Secp256k1.pointX pt < Secp256k1.FIELD_P ∧ Secp256k1.pointY pt < Secp256k1.FIELD_P) :=
        fun h => hOk ⟨hSz, h.1, h.2⟩
      have hInit : TrackerRun (Tracker.init [some "_pt"]) s [.vBytes pt] rest :=
        ⟨rfl, by cases s; simp only at hStk; subst hStk; simp [Tracker.init, runOps]⟩
      have hNm0 : (Tracker.init [some "_pt"]).nm.toList.reverse = [some "_pt"] := rfl
      have ⟨hDec, hNmDec⟩ := trackerRun_decomposePoint (ptName := "_pt") (xName := "_x") (yName := "_y")
        hSz (by decide) hInit (d := 0) (by rw [hNm0]; rfl) rfl
      rw [hNm0] at hNmDec; dsimp at hDec hNmDec
      have hCanErr := trackerRun_emitCoordCanonVerify_abort (xName := "_x") (yName := "_y")
        (dx := 1) (dy := 0) hBadCan hDec (by rw [hNmDec]; rfl) rfl (by rw [hNmDec]; rfl) rfl (by decide)
      refine ⟨.assertFailed, .assertFailed, ?_, ?_⟩
      · simp only [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, if_neg hOk]
      · rw [hSD, Stack.Eval.runOps_append, hCanErr]
    · have hDecOps : (Ec.decomposePoint (Tracker.init [some "_pt"]) "_pt" "_x" "_y").ops.toList =
          (Ec.emitPointLenVerify 64 ++ [.push (.bigint 32), .opcode "OP_SPLIT"]) ++
          emitReverse32Ops ++
          ([.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM", .swap] ++
           emitReverse32Ops ++
           [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM", .swap]) := by
        unfold Ec.decomposePoint; dsimp only
        have hToTop0' : (Tracker.init [some "_pt"]).toTop "_pt" = Tracker.init [some "_pt"] := by
          have hD : (Tracker.init [some "_pt"]).findDepth "_pt" = 0 := rfl
          unfold Tracker.toTop Tracker.roll; rw [hD]
        rw [hToTop0']
        let t1 := (Tracker.init [some "_pt"]).rawBlock 1 none (Ec.emitPointLenVerify 64 ++ [.push (.bigint 32), .opcode "OP_SPLIT"])
        let t2 : Tracker := { nm := (t1.nm.push (some "_dp_xb")).push (some "_dp_yb"), ops := t1.ops }
        let t3 := t2.rawBlock 1 (some "_y") (emitReverse32Ops ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])
        have hDxb : t3.findDepth "_dp_xb" = 1 := by
          simp [t3, t2, t1, Tracker.rawBlock, Tracker.init, Tracker.findDepth, Tracker.findDepthAux]
        have hToTop1 : (t3.toTop "_dp_xb").ops.toList = t3.ops.toList ++ [.swap] := by
          unfold Tracker.toTop Tracker.roll; rw [hDxb]; unfold Tracker.swap Tracker.emit; dsimp only; split <;> simp
        have hSwapOps : ∀ u : Tracker, u.swap.ops.toList = u.ops.toList ++ [.swap] := by
          intro u; unfold Tracker.swap Tracker.emit; dsimp only; split <;> simp
        change ((((t3.toTop "_dp_xb").rawBlock 1 (some "_x") _).swap).ops.toList) = _
        rw [hSwapOps, rawBlock_ops_toList, hToTop1]; dsimp only [t3, t2, t1]
        rw [rawBlock_ops_toList, rawBlock_ops_toList]; simp only [Tracker.init, Array.toList_empty, List.nil_append, List.append_assoc, List.cons_append]
      have hDecErr : runOps (Ec.decomposePoint (Tracker.init [some "_pt"]) "_pt" "_x" "_y").ops.toList s = .error .assertFailed := by
        rw [hDecOps, Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append]
        rw [runOps_emitPointLenVerify_abort s pt 64 rest hSz hStk]
      have hCanPref : ∃ suf, (Ec.emitCoordCanonVerify (Ec.decomposePoint (Tracker.init [some "_pt"]) "_pt" "_x" "_y") "_x" "_y").ops.toList =
          (Ec.decomposePoint (Tracker.init [some "_pt"]) "_pt" "_x" "_y").ops.toList ++ suf := by
        unfold Ec.emitCoordCanonVerify; dsimp only
        have hRB : ∀ (u : Tracker) c n ops, ∃ suf, (u.rawBlock c n ops).ops.toList = u.ops.toList ++ suf := fun u c n ops => ⟨ops, rawBlock_ops_toList u c n ops⟩
        have hPF : ∀ (u : Tracker) n, ∃ suf, (Ec.pushFieldP u n).ops.toList = u.ops.toList ++ suf :=
          fun u n => ⟨[.push (.bigint Ec.fieldP)], by simp [Ec.pushFieldP, Tracker.pushInt, Tracker.emit]⟩
        have hCT : ∀ (u : Tracker) n n', ∃ suf, (u.copyToTop n n').ops.toList = u.ops.toList ++ suf := by
          intro u n n'; unfold Tracker.copyToTop Tracker.pick
          cases u.findDepth n with
          | zero => exact ⟨[.dup], by simp [Tracker.dup, Tracker.emit]⟩
          | succ d1 => cases d1 with
            | zero => exact ⟨[.over], by simp [Tracker.over, Tracker.emit]⟩
            | succ k => exact ⟨[.pickStruct (k + 2)], by simp [Tracker.emit]⟩
        have hTr : ∀ {a b c : Tracker}, (∃ s, b.ops.toList = a.ops.toList ++ s) → (∃ s, c.ops.toList = b.ops.toList ++ s) → (∃ s, c.ops.toList = a.ops.toList ++ s) := by
          intro a b c ⟨s1, h1⟩ ⟨s2, h2⟩; exact ⟨s1 ++ s2, by rw [h2, h1, List.append_assoc]⟩
        exact hTr (hTr (hTr (hTr (hTr (hTr (hCT _ _ _) (hPF _ _)) (hRB _ _ _ _)) (hCT _ _ _)) (hPF _ _)) (hRB _ _ _ _)) (hRB _ _ _ _)
      obtain ⟨suf, hSuf⟩ := hCanPref
      refine ⟨.assertFailed, .assertFailed, ?_, ?_⟩
      · simp only [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, if_neg hOk]
      · rw [hSD, hSuf, Stack.Eval.runOps_append, Stack.Eval.runOps_append, hDecErr]

/-! ### 6.4 `ecEncodeCompressed` (F-0044 canonical coordinates) -/

private theorem runOps_emitPointCanonVerify_valid (s : StackState) (pt : ByteArray) (rest : List Value)
    (hSz : pt.size = 64)
    (hXlt : Secp256k1.pointX pt < Secp256k1.FIELD_P)
    (hYlt : Secp256k1.pointY pt < Secp256k1.FIELD_P)
    (hStk : s.stack = .vBytes pt :: rest) :
    runOps Ec.emitPointCanonVerify s = .ok s := by
  unfold Ec.emitPointCanonVerify
  have hInit : TrackerRun (Tracker.init [some "_pt"]) s [.vBytes pt] rest :=
    ⟨rfl, by cases s; simp only at hStk; subst hStk; simp [Tracker.init, runOps]⟩
  have hNm0 : (Tracker.init [some "_pt"]).nm.toList.reverse = [some "_pt"] := rfl
  have ⟨hCopy, hNmCopy⟩ := trackerRun_copyToTop (name := "_pt") (newName := "_pcv") (v := .vBytes pt)
    hInit (by rw [hNm0]; rfl)
  rw [hNm0] at hNmCopy
  have ⟨hDec, hNmDec⟩ := trackerRun_decomposePoint (ptName := "_pcv") (xName := "_pcv_x") (yName := "_pcv_y")
    hSz (by decide) hCopy (d := 0) (by rw [hNmCopy]; rfl) rfl
  rw [hNmCopy] at hNmDec; dsimp at hDec hNmDec
  have ⟨hCan, _⟩ := trackerRun_emitCoordCanonVerify_valid (xName := "_pcv_x") (yName := "_pcv_y")
    (dx := 1) (dy := 0) hXlt hYlt hDec (by rw [hNmDec]; rfl) rfl (by rw [hNmDec]; rfl) rfl (by decide)
  have hD1 := trackerRun_drop hCan
  have hD2 := trackerRun_drop hD1
  cases s; simp only at hStk; subst hStk; exact hD2.2

private theorem runOps_emitPointCanonVerify_abort (s : StackState) (pt : ByteArray) (rest : List Value)
    (hBad : ¬ (pt.size = 64 ∧ Secp256k1.pointX pt < Secp256k1.FIELD_P ∧ Secp256k1.pointY pt < Secp256k1.FIELD_P))
    (hStk : s.stack = .vBytes pt :: rest) :
    ∃ e, runOps Ec.emitPointCanonVerify s = .error e := by
  unfold Ec.emitPointCanonVerify
  have hDD : ∀ u : Tracker, u.drop.drop.ops.toList = u.ops.toList ++ [.drop, .drop] := by
    intro u; simp [Tracker.drop, Tracker.emit, List.append_assoc]
  rw [hDD, Stack.Eval.runOps_append]
  have hInit : TrackerRun (Tracker.init [some "_pt"]) s [.vBytes pt] rest :=
    ⟨rfl, by cases s; simp only at hStk; subst hStk; simp [Tracker.init, runOps]⟩
  have hNm0 : (Tracker.init [some "_pt"]).nm.toList.reverse = [some "_pt"] := rfl
  have ⟨hCopy, hNmCopy⟩ := trackerRun_copyToTop (name := "_pt") (newName := "_pcv") (v := .vBytes pt)
    hInit (by rw [hNm0]; rfl)
  rw [hNm0] at hNmCopy
  by_cases hSz : pt.size = 64
  · have hBadCan : ¬ (Secp256k1.pointX pt < Secp256k1.FIELD_P ∧ Secp256k1.pointY pt < Secp256k1.FIELD_P) :=
      fun h => hBad ⟨hSz, h.1, h.2⟩
    have ⟨hDec, hNmDec⟩ := trackerRun_decomposePoint (ptName := "_pcv") (xName := "_pcv_x") (yName := "_pcv_y")
      hSz (by decide) hCopy (d := 0) (by rw [hNmCopy]; rfl) rfl
    rw [hNmCopy] at hNmDec; dsimp at hDec hNmDec
    have hCanErr := trackerRun_emitCoordCanonVerify_abort (xName := "_pcv_x") (yName := "_pcv_y")
      (dx := 1) (dy := 0) hBadCan hDec (by rw [hNmDec]; rfl) rfl (by rw [hNmDec]; rfl) rfl (by decide)
    rw [hCanErr]; exact ⟨.assertFailed, rfl⟩
  · let tCopy := (Tracker.init [some "_pt"]).copyToTop "_pt" "_pcv"
    have hDecPref : ∃ suf, (Ec.decomposePoint tCopy "_pcv" "_pcv_x" "_pcv_y").ops.toList =
        tCopy.ops.toList ++ Ec.emitPointLenVerify 64 ++ suf := by
      unfold Ec.decomposePoint; dsimp only
      have hD0 : tCopy.findDepth "_pcv" = 0 := rfl
      have hTT : tCopy.toTop "_pcv" = tCopy := by unfold Tracker.toTop Tracker.roll; rw [hD0]
      rw [hTT]
      let t1 := tCopy.rawBlock 1 none (Ec.emitPointLenVerify 64 ++ [.push (.bigint 32), .opcode "OP_SPLIT"])
      let t2 : Tracker := { nm := (t1.nm.push (some "_dp_xb")).push (some "_dp_yb"), ops := t1.ops }
      let t3 := t2.rawBlock 1 (some "_pcv_y") (emitReverse32Ops ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])
      have hDxb : t3.findDepth "_dp_xb" = 1 := by
        simp [t3, t2, t1, tCopy, Tracker.copyToTop, Tracker.pick, Tracker.dup, Tracker.emit,
          Tracker.rawBlock, Tracker.init, Tracker.findDepth, Tracker.findDepthAux]
      have hToTop1 : (t3.toTop "_dp_xb").ops.toList = t3.ops.toList ++ [.swap] := by
        unfold Tracker.toTop Tracker.roll; rw [hDxb]; unfold Tracker.swap Tracker.emit; dsimp only; split <;> simp
      have hSwapOps : ∀ u : Tracker, u.swap.ops.toList = u.ops.toList ++ [.swap] := by
        intro u; unfold Tracker.swap Tracker.emit; dsimp only; split <;> simp
      refine ⟨([.push (.bigint 32), .opcode "OP_SPLIT"] ++ (emitReverse32Ops ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]) ++ [.swap] ++ (emitReverse32Ops ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]) ++ [.swap]), ?_⟩
      change ((((t3.toTop "_dp_xb").rawBlock 1 (some "_pcv_x") _).swap).ops.toList) = _
      rw [hSwapOps, rawBlock_ops_toList, hToTop1]; dsimp only [t3, t2, t1]
      rw [rawBlock_ops_toList, rawBlock_ops_toList]; simp only [List.append_assoc]
    have hCanPref : ∃ suf, (Ec.emitCoordCanonVerify (Ec.decomposePoint tCopy "_pcv" "_pcv_x" "_pcv_y") "_pcv_x" "_pcv_y").ops.toList =
        (Ec.decomposePoint tCopy "_pcv" "_pcv_x" "_pcv_y").ops.toList ++ suf := by
      unfold Ec.emitCoordCanonVerify; dsimp only
      have hRB : ∀ (u : Tracker) c n ops, ∃ suf, (u.rawBlock c n ops).ops.toList = u.ops.toList ++ suf := fun u c n ops => ⟨ops, rawBlock_ops_toList u c n ops⟩
      have hPF : ∀ (u : Tracker) n, ∃ suf, (Ec.pushFieldP u n).ops.toList = u.ops.toList ++ suf :=
        fun u n => ⟨[.push (.bigint Ec.fieldP)], by simp [Ec.pushFieldP, Tracker.pushInt, Tracker.emit]⟩
      have hCT : ∀ (u : Tracker) n n', ∃ suf, (u.copyToTop n n').ops.toList = u.ops.toList ++ suf := by
        intro u n n'; unfold Tracker.copyToTop Tracker.pick
        cases u.findDepth n with
        | zero => exact ⟨[.dup], by simp [Tracker.dup, Tracker.emit]⟩
        | succ d1 => cases d1 with
          | zero => exact ⟨[.over], by simp [Tracker.over, Tracker.emit]⟩
          | succ k => exact ⟨[.pickStruct (k + 2)], by simp [Tracker.emit]⟩
      have hTr : ∀ {a b c : Tracker}, (∃ s, b.ops.toList = a.ops.toList ++ s) → (∃ s, c.ops.toList = b.ops.toList ++ s) → (∃ s, c.ops.toList = a.ops.toList ++ s) := by
        intro a b c ⟨s1, h1⟩ ⟨s2, h2⟩; exact ⟨s1 ++ s2, by rw [h2, h1, List.append_assoc]⟩
      exact hTr (hTr (hTr (hTr (hTr (hTr (hCT _ _ _) (hPF _ _)) (hRB _ _ _ _)) (hCT _ _ _)) (hPF _ _)) (hRB _ _ _ _)) (hRB _ _ _ _)
    obtain ⟨suf1, hSuf1⟩ := hDecPref
    obtain ⟨suf2, hSuf2⟩ := hCanPref
    rw [hSuf2, hSuf1, Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append]
    rw [hCopy.2]; dsimp only
    rw [runOps_emitPointLenVerify_abort _ pt 64 (.vBytes pt :: rest) hSz rfl]
    exact ⟨.assertFailed, rfl⟩

private theorem decodeMinimalLE_single_mod2 (b : UInt8) :
    decide (decodeMinimalLE (ByteArray.mk #[b]) % 2 ≠ 0) = decide (b.toNat % 2 ≠ 0) := by
  unfold decodeMinimalLE
  have hNE : (ByteArray.mk #[b]).isEmpty = false := by unfold ByteArray.isEmpty; simp [ba_size_mk]
  have hRev : (ByteArray.mk #[b]).toList.reverse = [b] := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]; rfl
  simp only [hRev, List.reverse_nil, List.nil_append,
    decodeMagnitudeLE, Nat.mul_zero, Nat.add_zero]
  have hBLt := UInt8.toNat_lt b
  have hAnd7f : (b &&& 0x7f).toNat = b.toNat % 128 := by
    change (b.toBitVec &&& (0x7f : BitVec 8)).toNat = b.toNat % 128
    rw [BitVec.toNat_and]
    have h7f : (0x7f : BitVec 8).toNat = 2 ^ 7 - 1 := by decide
    rw [h7f, Nat.and_two_pow_sub_one_eq_mod]; rfl
  by_cases hNeg : (b &&& 0x80) ≠ 0
  · rw [if_pos (decide_eq_true hNeg)]
    rw [hAnd7f]
    have : (-Int.ofNat (b.toNat % 128)) % 2 ≠ 0 ↔ b.toNat % 2 ≠ 0 := by rw [Int.ofNat_eq_natCast]; omega
    exact decide_eq_decide.mpr this
  · rw [if_neg (by rw [decide_eq_false hNeg]; decide)]
    rw [hAnd7f]
    have : (Int.ofNat (b.toNat % 128)) % 2 ≠ 0 ↔ b.toNat % 2 ≠ 0 := by rw [Int.ofNat_eq_natCast]; omega
    exact decide_eq_decide.mpr this

theorem runOps_emitEcEncodeCompressed_sim (s : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes pt :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "ecEncodeCompressed" [.vBytes pt] = .ok (some v) ∧
      runOps Ec.emitEcEncodeCompressed s = .ok { s with stack := v :: rest } ∧
      valMatchesType v .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "ecEncodeCompressed" [.vBytes pt] = .error e1 ∧
      runOps Ec.emitEcEncodeCompressed s = .error e2) := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have h32NN : ¬ ((32 : Int) < 0) := by decide
  have h32TN : (32 : Int).toNat = 32 := rfl
  have h31NN : ¬ ((31 : Int) < 0) := by decide
  have h31TN : (31 : Int).toNat = 31 := rfl
  by_cases hOk : pt.size = 64 ∧ Secp256k1.pointX pt < Secp256k1.FIELD_P ∧ Secp256k1.pointY pt < Secp256k1.FIELD_P
  · left
    have hSz : pt.size = 64 := hOk.1
    refine ⟨.vBytes (Secp256k1.ecEncodeCompressedRaw pt), ?_, ?_, trivial⟩
    · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hOk.1, hOk.2.1, hOk.2.2]; rfl
    · have hSplitEq : Ec.emitEcEncodeCompressed =
          Ec.emitPointCanonVerify ++
          [ .push (.bigint 32), .opcode "OP_SPLIT", .push (.bigint 31),
            .opcode "OP_SPLIT", .opcode "OP_NIP", .opcode "OP_BIN2NUM", .push (.bigint 2),
            .opcode "OP_MOD" ] ++
          [ .ifOp [.push (.bytes (ByteArray.mk #[0x03]))] (some [.push (.bytes (ByteArray.mk #[0x02]))]) ] ++
          [ .swap, .opcode "OP_CAT" ] := by
        simp [Ec.emitEcEncodeCompressed, List.append_assoc]
      rw [hSplitEq, Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append]
      rw [runOps_emitPointCanonVerify_valid _ pt rest hOk.1 hOk.2.1 hOk.2.2 rfl]
      simp only []
      let yBytes := pt.extract 32 pt.size
      have hYSz : yBytes.size = 32 := by
        dsimp only [yBytes]; rw [ba_size_extract pt 32 pt.size (Nat.le_refl _) (by omega)]; omega
      have hLastByte : yBytes.extract 31 yBytes.size = ByteArray.mk #[pt.get! 63] := by
        apply byteArray_eq_of_toList_eq
        rw [ba_toList_extract]
        have hYTL : yBytes.toList = pt.toList.drop 32 := by
          dsimp only [yBytes]
          rw [ba_toList_extract]
          have hGe : (pt.toList.drop 32).length ≤ pt.size - 32 := by rw [List.length_drop, ba_toList_length]; exact Nat.le_refl _
          exact List.take_of_length_le hGe
        have hRhs : (ByteArray.mk #[pt.get! 63]).toList = [pt.get! 63] := by
          rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
        rw [hYTL, hRhs, List.drop_drop, hYSz]
        rw [show (32 : Nat) + 31 = 63 from rfl, show (32 : Nat) - 31 = 1 from rfl]
        have hLt : 63 < pt.toList.length := by rw [ba_toList_length]; omega
        rw [List.drop_eq_getElem_cons hLt]
        simp only [List.take_succ_cons, List.take_zero]
        congr 1
        have hIdx : 63 < pt.data.size := by change 63 < pt.size; omega
        have hGet : pt.toList[63]'hLt = pt.data[63]'hIdx := by
          simp [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
        rw [hGet]; show pt.data[63]'hIdx = pt.data[63]!
        rw [getElem!_pos pt.data 63 hIdx]
      have hNG1 : ¬ (32 > pt.size) := by omega
      have hNG2 : ¬ (pt.size - 32 < 31) := by omega
      have hLastByte' : (pt.extract 32 pt.size).extract 31 (pt.size - 32) = ByteArray.mk #[pt.get! 63] := by
        have hEqSz : pt.size - 32 = yBytes.size := by omega
        rw [hEqSz]; exact hLastByte
      have hPre :
          runOps [ .push (.bigint 32), .opcode "OP_SPLIT", .push (.bigint 31),
                   .opcode "OP_SPLIT", .opcode "OP_NIP", .opcode "OP_BIN2NUM", .push (.bigint 2),
                   .opcode "OP_MOD" ]
            { stack := .vBytes pt :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
          .ok { stack := .vBigint (Int.tmod (decodeMinimalLE (ByteArray.mk #[pt.get! 63])) 2) ::
                         .vBytes (pt.extract 0 32) :: rest,
                altstack := alt, outputs := o, props := p, preimage := pre } := by
        simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, applyNip,
          asNum?, asInt?, asBytes?, asBytesNum?, asNonNegativeNatNum?,
          h32NN, h32TN, h31NN, h31TN, hNG1, hNG2, hLastByte']
      rw [hPre]; simp only []
      have hIf :
          runOps [.ifOp [.push (.bytes (ByteArray.mk #[0x03]))] (some [.push (.bytes (ByteArray.mk #[0x02]))])]
            { stack := .vBigint (Int.tmod (decodeMinimalLE (ByteArray.mk #[pt.get! 63])) 2) ::
                       .vBytes (pt.extract 0 32) :: rest,
              altstack := alt, outputs := o, props := p, preimage := pre } =
          .ok { stack := .vBytes (ByteArray.mk #[if (pt.get! 63).toNat % 2 = 0 then 0x02 else 0x03]) ::
                         .vBytes (pt.extract 0 32) :: rest,
                altstack := alt, outputs := o, props := p, preimage := pre } := by
        rw [runOps]
        have hPar : decide (Int.tmod (decodeMinimalLE (ByteArray.mk #[pt.get! 63])) 2 ≠ 0) =
            decide ((pt.get! 63).toNat % 2 ≠ 0) := by
          rw [← decodeMinimalLE_single_mod2]
          exact decide_eq_decide.mpr (tmod2_ne_zero_iff_emod2_ne_zero _)
        simp only [StackState.pop?, asBool?, hPar]
        by_cases hEv : (pt.get! 63).toNat % 2 = 0
        · simp [hEv, runOps, stepNonIf, StackState.push]
        · simp [hEv, runOps, stepNonIf, StackState.push]
      rw [hIf]; simp only []
      simp [Secp256k1.ecEncodeCompressedRaw, runOps, stepNonIf, runOpcode, applySwap, popN,
        StackState.pop?, StackState.push, liftBytesBin, asBytes?, asBytesNum?]
  · right
    obtain ⟨e, hErr⟩ := runOps_emitPointCanonVerify_abort
      { stack := .vBytes pt :: rest, altstack := alt, outputs := o, props := p, preimage := pre }
      pt rest hOk rfl
    refine ⟨.assertFailed, e, ?_, ?_⟩
    · simp only [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, if_neg hOk]
    · unfold Ec.emitEcEncodeCompressed
      rw [Stack.Eval.runOps_append, hErr]

/-! ### 6.5 `ecMakePoint` -/

theorem runOps_emitEcMakePoint_sim (s : StackState) (x y : Int) (rest : List Value)
    (hStk : s.stack = .vBigint y :: .vBigint x :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "ecMakePoint" [.vBigint x, .vBigint y] = .ok (some v) ∧
      runOps Ec.emitEcMakePoint s = .ok { s with stack := v :: rest } ∧
      valMatchesType v .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "ecMakePoint" [.vBigint x, .vBigint y] = .error e1 ∧
      runOps Ec.emitEcMakePoint s = .error e2) := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hGrp : Ec.emitEcMakePoint =
      Ec.emitFieldElementVerify ++
      ([.push (.bigint 33), .opcode "OP_NUM2BIN", .push (.bigint 32), .opcode "OP_SPLIT", .drop] ++ emitReverse32Ops) ++
      [.swap] ++
      Ec.emitFieldElementVerify ++
      ([.push (.bigint 33), .opcode "OP_NUM2BIN", .push (.bigint 32), .opcode "OP_SPLIT", .drop] ++ emitReverse32Ops) ++
      [.swap, .opcode "OP_CAT"] := by
    simp [Ec.emitEcMakePoint, List.append_assoc]
  rw [hGrp, Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append,
      Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  have hPLt := field_p_lt_pow263
  by_cases hOk : (0 ≤ x ∧ x < Secp256k1.FIELD_P) ∧ (0 ≤ y ∧ y < Secp256k1.FIELD_P)
  · left
    refine ⟨.vBytes (Secp256k1.ecMakePointRaw x y), ?_, ?_, trivial⟩
    · simp [ANF.Eval.callBuiltin?, hOk.1.1, hOk.1.2, hOk.2.1, hOk.2.2]; rfl
    · rw [runOps_emitFieldElementVerify_valid _ y (.vBigint x :: rest) hOk.2.1 hOk.2.2 rfl]
      simp only []
      have hyAbs : y.natAbs < 2 ^ 263 := by omega
      have hxAbs : x.natAbs < 2 ^ 263 := by omega
      rw [runOps_intToBE32Ops_valid _ y (.vBigint x :: rest) hyAbs rfl]
      simp only []
      have hSw : runOps [.swap]
          { stack := .vBytes (Secp256k1.be32OfNat y.natAbs) :: .vBigint x :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } =
          .ok { stack := .vBigint x :: .vBytes (Secp256k1.be32OfNat y.natAbs) :: rest,
                altstack := alt, outputs := o, props := p, preimage := pre } := by
        simp [runOps, stepNonIf, applySwap]
      rw [hSw]; simp only []
      rw [runOps_emitFieldElementVerify_valid _ x (.vBytes (Secp256k1.be32OfNat y.natAbs) :: rest) hOk.1.1 hOk.1.2 rfl]
      simp only []
      rw [runOps_intToBE32Ops_valid _ x (.vBytes (Secp256k1.be32OfNat y.natAbs) :: rest) hxAbs rfl]
      simp only []
      simp [Secp256k1.ecMakePointRaw, runOps, stepNonIf, runOpcode, applySwap, popN,
        StackState.pop?, StackState.push, liftBytesBin, asBytes?, asBytesNum?]
  · right
    by_cases hy : 0 ≤ y ∧ y < Secp256k1.FIELD_P
    · have hx : ¬ (0 ≤ x ∧ x < Secp256k1.FIELD_P) := fun h => hOk ⟨h, hy⟩
      have hyAbs : y.natAbs < 2 ^ 263 := by omega
      rw [runOps_emitFieldElementVerify_valid _ y (.vBigint x :: rest) hy.1 hy.2 rfl]
      simp only []
      rw [runOps_intToBE32Ops_valid _ y (.vBigint x :: rest) hyAbs rfl]
      simp only []
      have hSw : runOps [.swap]
          { stack := .vBytes (Secp256k1.be32OfNat y.natAbs) :: .vBigint x :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } =
          .ok { stack := .vBigint x :: .vBytes (Secp256k1.be32OfNat y.natAbs) :: rest,
                altstack := alt, outputs := o, props := p, preimage := pre } := by
        simp [runOps, stepNonIf, applySwap]
      rw [hSw]; simp only []
      rw [runOps_emitFieldElementVerify_abort _ x (.vBytes (Secp256k1.be32OfNat y.natAbs) :: rest) hx rfl]
      refine ⟨.assertFailed, .assertFailed, ?_, rfl⟩
      simp only [ANF.Eval.callBuiltin?, if_neg hOk]
    · rw [runOps_emitFieldElementVerify_abort _ y (.vBigint x :: rest) hy rfl]
      refine ⟨.assertFailed, .assertFailed, ?_, rfl⟩
      simp only [ANF.Eval.callBuiltin?, if_neg hOk]

/-! ### 6.6 `ecNegate` -/

private theorem decomposePoint_ops_eq (t : Tracker) (p x y : String) (hNe : y ≠ "_dp_xb") :
    (Ec.decomposePoint t p x y).ops.toList =
      (t.toTop p).ops.toList ++
      (Ec.emitPointLenVerify 64 ++ [.push (.bigint 32), .opcode "OP_SPLIT"]) ++
      emitReverse32Ops ++
      ([.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM", .swap] ++
       emitReverse32Ops ++
       [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM", .swap]) := by
  unfold Ec.decomposePoint
  dsimp only
  let t1 := (t.toTop p).rawBlock 1 none (Ec.emitPointLenVerify 64 ++ [.push (.bigint 32), .opcode "OP_SPLIT"])
  let t2 : Tracker := { nm := (t1.nm.push (some "_dp_xb")).push (some "_dp_yb"), ops := t1.ops }
  let t3 := t2.rawBlock 1 (some y)
    (emitReverse32Ops ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"])
  have hNm3 : t3.nm.toList.reverse = some y :: some "_dp_xb" :: t1.nm.toList.reverse := by
    have hNm2 : t2.nm.toList.reverse = some "_dp_yb" :: some "_dp_xb" :: t1.nm.toList.reverse := by
      simp [t2]
    rw [rawBlock_nm_reverse, hNm2]; rfl
  have hDxb : t3.findDepth "_dp_xb" = 1 := by
    unfold Tracker.findDepth
    rw [hNm3, findDepthAux_cons_ne _ (by simp [hNe]), findDepthAux_cons_eq]; rfl
  have hToTopOps : (t3.toTop "_dp_xb").ops.toList = t3.ops.toList ++ [.swap] := by
    unfold Tracker.toTop Tracker.roll
    rw [hDxb]
    unfold Tracker.swap Tracker.emit; dsimp only; split <;> simp
  have hSwapOps : ∀ u : Tracker, u.swap.ops.toList = u.ops.toList ++ [.swap] := by
    intro u; unfold Tracker.swap Tracker.emit; dsimp only; split <;> simp
  rw [hSwapOps, rawBlock_ops_toList, hToTopOps]
  dsimp only [t3, t2, t1]
  rw [rawBlock_ops_toList, rawBlock_ops_toList]
  simp only [List.append_assoc, List.cons_append, List.nil_append]

private theorem decomposePoint_abort_badLen (pt : ByteArray) (rest : List Value)
    (s0 : StackState) (hNe : pt.size ≠ 64)
    (hStk : s0.stack = .vBytes pt :: rest) :
    ∃ e, runOps (Ec.decomposePoint (Tracker.init [some "_pt"]) "_pt" "_nx" "_ny").ops.toList s0 = .error e := by
  have hToTop0 : ((Tracker.init [some "_pt"]).toTop "_pt").ops.toList = [] := by
    have hD : (Tracker.init [some "_pt"]).findDepth "_pt" = 0 := rfl
    unfold Tracker.toTop Tracker.roll; rw [hD]; rfl
  have hOps := decomposePoint_ops_eq (Tracker.init [some "_pt"]) "_pt" "_nx" "_ny" (by decide)
  rw [hToTop0, List.nil_append] at hOps
  rw [hOps, Stack.Eval.runOps_append, Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  rw [runOps_emitPointLenVerify_abort s0 pt 64 rest hNe hStk]
  exact ⟨.assertFailed, rfl⟩

/-- Prefix property of `Tracker.ops`: any sequence of Tracker transforms only appends ops. -/
private theorem ops_prefix_toTop (t : Tracker) (n : String) :
    ∃ suf, (t.toTop n).ops.toList = t.ops.toList ++ suf := by
  unfold Tracker.toTop Tracker.roll
  cases t.findDepth n with
  | zero => exact ⟨[], by simp⟩
  | succ d1 =>
      cases d1 with
      | zero => unfold Tracker.swap Tracker.emit; dsimp only; split <;> exact ⟨[.swap], by simp⟩
      | succ d2 =>
          cases d2 with
          | zero => unfold Tracker.rot Tracker.emit; dsimp only; split <;> exact ⟨[.rot], by simp⟩
          | succ k => unfold Tracker.emit; dsimp only; split <;> exact ⟨[.roll (k + 3)], by simp⟩

private theorem ops_prefix_copyToTop (t : Tracker) (n n' : String) :
    ∃ suf, (t.copyToTop n n').ops.toList = t.ops.toList ++ suf := by
  unfold Tracker.copyToTop Tracker.pick
  cases t.findDepth n with
  | zero => exact ⟨[.dup], by simp [Tracker.dup, Tracker.emit]⟩
  | succ d1 =>
      cases d1 with
      | zero => exact ⟨[.over], by simp [Tracker.over, Tracker.emit]⟩
      | succ k => exact ⟨[.pickStruct (k + 2)], by simp [Tracker.emit]⟩

private theorem ops_prefix_fieldMod (t : Tracker) (a r : String) :
    ∃ suf, (Ec.fieldMod t a r).ops.toList = t.ops.toList ++ suf := by
  unfold Ec.fieldMod Ec.pushFieldP
  obtain ⟨s1, h1⟩ := ops_prefix_toTop t a
  refine ⟨s1 ++ [.push (.bigint Ec.fieldP)] ++ fieldModOps, ?_⟩
  rw [rawBlock_ops_toList]; simp [Tracker.pushInt, Tracker.emit, h1, List.append_assoc]

private theorem ops_prefix_fieldSub (t : Tracker) (a b r : String) :
    ∃ suf, (Ec.fieldSub t a b r).ops.toList = t.ops.toList ++ suf := by
  unfold Ec.fieldSub
  obtain ⟨s1, h1⟩ := ops_prefix_toTop t a
  obtain ⟨s2, h2⟩ := ops_prefix_toTop (t.toTop a) b
  obtain ⟨s3, h3⟩ := ops_prefix_fieldMod (((t.toTop a).toTop b).rawBlock 2 (some "_fsub_diff") [.opcode "OP_SUB"]) "_fsub_diff" r
  refine ⟨s1 ++ s2 ++ [.opcode "OP_SUB"] ++ s3, ?_⟩
  rw [h3, rawBlock_ops_toList, h2, h1]; simp [List.append_assoc]

private theorem ops_prefix_fieldAdd (t : Tracker) (a b r : String) :
    ∃ suf, (Ec.fieldAdd t a b r).ops.toList = t.ops.toList ++ suf := by
  unfold Ec.fieldAdd
  obtain ⟨s1, h1⟩ := ops_prefix_toTop t a
  obtain ⟨s2, h2⟩ := ops_prefix_toTop (t.toTop a) b
  obtain ⟨s3, h3⟩ := ops_prefix_fieldMod (((t.toTop a).toTop b).rawBlock 2 (some "_fadd_sum") [.opcode "OP_ADD"]) "_fadd_sum" r
  refine ⟨s1 ++ s2 ++ [.opcode "OP_ADD"] ++ s3, ?_⟩
  rw [h3, rawBlock_ops_toList, h2, h1]; simp [List.append_assoc]

private theorem ops_prefix_fieldMul (t : Tracker) (a b r : String) :
    ∃ suf, (Ec.fieldMul t a b r).ops.toList = t.ops.toList ++ suf := by
  unfold Ec.fieldMul
  obtain ⟨s1, h1⟩ := ops_prefix_toTop t a
  obtain ⟨s2, h2⟩ := ops_prefix_toTop (t.toTop a) b
  obtain ⟨s3, h3⟩ := ops_prefix_fieldMod (((t.toTop a).toTop b).rawBlock 2 (some "_fmul_prod") [.opcode "OP_MUL"]) "_fmul_prod" r
  refine ⟨s1 ++ s2 ++ [.opcode "OP_MUL"] ++ s3, ?_⟩
  rw [h3, rawBlock_ops_toList, h2, h1]; simp [List.append_assoc]

private theorem ops_prefix_fieldSqr (t : Tracker) (a r : String) :
    ∃ suf, (Ec.fieldSqr t a r).ops.toList = t.ops.toList ++ suf := by
  unfold Ec.fieldSqr
  obtain ⟨s1, h1⟩ := ops_prefix_copyToTop t a "_fsqr_copy"
  obtain ⟨s2, h2⟩ := ops_prefix_fieldMul (t.copyToTop a "_fsqr_copy") a "_fsqr_copy" r
  refine ⟨s1 ++ s2, ?_⟩; rw [h2, h1, List.append_assoc]

/-- Transitivity combinator for prefix monotonicity of `Tracker.ops`. -/
private theorem ops_prefix_trans {a b c : Tracker}
    (h1 : ∃ s, b.ops.toList = a.ops.toList ++ s)
    (h2 : ∃ s, c.ops.toList = b.ops.toList ++ s) :
    ∃ s, c.ops.toList = a.ops.toList ++ s := by
  obtain ⟨s1, h1⟩ := h1
  obtain ⟨s2, h2⟩ := h2
  exact ⟨s1 ++ s2, by rw [h2, h1, List.append_assoc]⟩

private theorem ops_prefix_rawBlock (t : Tracker) (c : Nat) (n : Option String) (ops : List StackOp) :
    ∃ s, (t.rawBlock c n ops).ops.toList = t.ops.toList ++ s :=
  ⟨ops, rawBlock_ops_toList t c n ops⟩

private theorem ops_prefix_pushInt (t : Tracker) (n : String) (v : Int) :
    ∃ s, (t.pushInt n v).ops.toList = t.ops.toList ++ s :=
  ⟨[.push (.bigint v)], by simp [Tracker.pushInt, Tracker.emit]⟩

private theorem ops_prefix_pushFieldP (t : Tracker) (n : String) :
    ∃ s, (Ec.pushFieldP t n).ops.toList = t.ops.toList ++ s :=
  ops_prefix_pushInt t n Ec.fieldP

private theorem ops_prefix_drop (t : Tracker) :
    ∃ s, t.drop.ops.toList = t.ops.toList ++ s :=
  ⟨[.drop], by simp [Tracker.drop, Tracker.emit]⟩

private theorem ops_prefix_swap (t : Tracker) :
    ∃ s, t.swap.ops.toList = t.ops.toList ++ s := by
  unfold Tracker.swap Tracker.emit; dsimp only; split <;> exact ⟨[.swap], by simp⟩

private theorem ops_prefix_rename (t : Tracker) (n : String) :
    ∃ s, (t.rename n).ops.toList = t.ops.toList ++ s := by
  unfold Tracker.rename; dsimp only; split <;> exact ⟨[], by simp⟩

private theorem ops_prefix_composePoint (t : Tracker) (x y r : String) :
    ∃ suf, (Ec.composePoint t x y r).ops.toList = t.ops.toList ++ suf := by
  unfold Ec.composePoint; dsimp only
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  exact ops_prefix_toTop _ _

private theorem ops_prefix_decomposePoint (t : Tracker) (p x y : String) :
    ∃ suf, (Ec.decomposePoint t p x y).ops.toList = t.ops.toList ++ suf := by
  unfold Ec.decomposePoint; dsimp only
  refine ops_prefix_trans ?_ (ops_prefix_swap _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  exact ops_prefix_toTop _ _

private theorem ops_prefix_fieldMulConst (t : Tracker) (a : String) (c : Int) (r : String) :
    ∃ suf, (Ec.fieldMulConst t a c r).ops.toList = t.ops.toList ++ suf := by
  unfold Ec.fieldMulConst; dsimp only
  refine ops_prefix_trans ?_ (ops_prefix_fieldMod _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  exact ops_prefix_toTop _ _

private theorem ops_prefix_fieldInvHighLoop :
    ∀ n t a, ∃ s, (Ec.fieldInvHighLoop n t a).ops.toList = t.ops.toList ++ s
  | 0, _, _ => ⟨[], by simp [Ec.fieldInvHighLoop]⟩
  | k + 1, u, a => by
      unfold Ec.fieldInvHighLoop; dsimp only
      refine ops_prefix_trans ?_ (ops_prefix_fieldInvHighLoop k _ _)
      refine ops_prefix_trans ?_ (ops_prefix_rename _ _)
      refine ops_prefix_trans ?_ (ops_prefix_fieldMul _ _ _ _)
      refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
      refine ops_prefix_trans ?_ (ops_prefix_rename _ _)
      exact ops_prefix_fieldSqr _ _ _

private theorem ops_prefix_fieldInvLowLoop :
    ∀ n lb t a, ∃ s, (Ec.fieldInvLowLoop n lb t a).ops.toList = t.ops.toList ++ s
  | 0, _, _, _ => ⟨[], by simp [Ec.fieldInvLowLoop]⟩
  | k + 1, lb, u, a => by
      unfold Ec.fieldInvLowLoop; dsimp only
      refine ops_prefix_trans ?_ (ops_prefix_fieldInvLowLoop k _ _ _)
      split
      · refine ops_prefix_trans ?_ (ops_prefix_rename _ _)
        refine ops_prefix_trans ?_ (ops_prefix_fieldMul _ _ _ _)
        refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
        refine ops_prefix_trans ?_ (ops_prefix_rename _ _)
        exact ops_prefix_fieldSqr _ _ _
      · refine ops_prefix_trans ?_ (ops_prefix_rename _ _)
        exact ops_prefix_fieldSqr _ _ _

private theorem ops_prefix_fieldInv_aux {t t1 tH tL : Tracker} (a r : String)
    (h1 : ∃ s, t1.ops.toList = t.ops.toList ++ s)
    (hH : ∃ s, tH.ops.toList = t1.ops.toList ++ s)
    (hL : ∃ s, tL.ops.toList = ((Ec.fieldSqr tH "_inv_r" "_inv_r2").rename "_inv_r").ops.toList ++ s) :
    ∃ s, (((((tL.toTop a).drop).toTop "_inv_r").rename r).ops.toList) = t.ops.toList ++ s := by
  refine ops_prefix_trans ?_ (ops_prefix_rename _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_drop _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ hL
  refine ops_prefix_trans ?_ (ops_prefix_rename _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSqr _ _ _)
  exact ops_prefix_trans h1 hH

private theorem ops_prefix_fieldInv (t : Tracker) (a r : String) :
    ∃ s, (Ec.fieldInv t a r).ops.toList = t.ops.toList ++ s := by
  exact ops_prefix_fieldInv_aux a r
    (ops_prefix_copyToTop t a "_inv_r")
    (ops_prefix_fieldInvHighLoop 222 _ a)
    (ops_prefix_fieldInvLowLoop 32 0xFFFFFC2D _ a)

private theorem ops_prefix_emitCoordCanonVerify (t : Tracker) (x y : String) :
    ∃ suf, (Ec.emitCoordCanonVerify t x y).ops.toList = t.ops.toList ++ suf := by
  unfold Ec.emitCoordCanonVerify; dsimp only
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_pushFieldP _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_pushFieldP _ _)
  exact ops_prefix_copyToTop _ _ _

theorem runOps_emitEcNegate_sim (s : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes pt :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "ecNegate" [.vBytes pt] = .ok (some v) ∧
      runOps Ec.emitEcNegate s = .ok { s with stack := v :: rest } ∧
      valMatchesType v .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "ecNegate" [.vBytes pt] = .error e1 ∧
      runOps Ec.emitEcNegate s = .error e2) := by
  by_cases hOk : pt.size = 64 ∧ Secp256k1.pointX pt < Secp256k1.FIELD_P ∧ Secp256k1.pointY pt < Secp256k1.FIELD_P
  · left
    refine ⟨.vBytes (Secp256k1.ecNegateRaw pt), ?_, ?_, trivial⟩
    · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hOk.1, hOk.2.1, hOk.2.2]; rfl
    · unfold Ec.emitEcNegate
      have hInit : TrackerRun (Tracker.init [some "_pt"]) s [.vBytes pt] rest :=
        ⟨rfl, by cases s; simp only at hStk; subst hStk; simp [Tracker.init, runOps]⟩
      have hNm0 : (Tracker.init [some "_pt"]).nm.toList.reverse = [some "_pt"] := rfl
      have ⟨hDec, hNmDec⟩ := trackerRun_decomposePoint (ptName := "_pt") (xName := "_nx") (yName := "_ny") hOk.1 (by decide) hInit (d := 0) (by rw [hNm0]; rfl) rfl
      rw [hNm0] at hNmDec; dsimp at hDec hNmDec
      have ⟨hCan, hNmCan⟩ := trackerRun_emitCoordCanonVerify_valid (xName := "_nx") (yName := "_ny")
        (dx := 1) (dy := 0) hOk.2.1 hOk.2.2 hDec (by rw [hNmDec]; rfl) rfl (by rw [hNmDec]; rfl) rfl (by decide)
      rw [hNmDec] at hNmCan
      have hFp := trackerRun_pushInt "_fp" Ec.fieldP hCan
      have hNmFp := tracker_nm_pushInt "_fp" Ec.fieldP hNmCan
      have ⟨hSub, hNmSub⟩ := trackerRun_fieldSub hFp (aName := "_fp") (bName := "_ny") (resultName := "_neg_y")
        (da := 0) (db := 1) (by rw [hNmFp]; rfl) rfl (by rw [hNmFp]; rfl) rfl (by omega)
      rw [hNmFp] at hNmSub; dsimp at hSub hNmSub
      have hxNN := be32At_nonneg pt 0
      have hxLt := be32At_lt pt 0
      have hxAbs : (Secp256k1.pointX pt).natAbs < 2 ^ 263 := by
        unfold Secp256k1.pointX; omega
      have ⟨hyLo, hyHi⟩ := fieldMod_bounds (Secp256k1.FIELD_P - Secp256k1.pointY pt)
      have hyAbs : (Secp256k1.fieldSub Secp256k1.FIELD_P (Secp256k1.pointY pt)).natAbs < 2 ^ 263 := by
        unfold Secp256k1.fieldSub
        have hP := field_p_lt_pow263
        omega
      have ⟨hComp, _⟩ := trackerRun_composePoint hxAbs hyAbs (by decide) hSub
        (xName := "_nx") (yName := "_neg_y") (resultName := "_result")
        (dx := 1) (dy := 1) (by rw [hNmSub]; rfl) rfl (by rw [hNmSub]; rfl) rfl (by omega)
      have hBeY : Secp256k1.be32OfNat (Secp256k1.fieldSub Secp256k1.FIELD_P (Secp256k1.pointY pt)).natAbs =
          Secp256k1.intToBE32 (Secp256k1.fieldSub Secp256k1.FIELD_P (Secp256k1.pointY pt)) :=
        be32OfNat_eq_intToBE32 _ hyLo hyHi
      simpa [Secp256k1.ecNegateRaw, hBeY] using hComp.2
  · right
    unfold Ec.emitEcNegate
    by_cases hSz : pt.size = 64
    · have hBadCan : ¬ (Secp256k1.pointX pt < Secp256k1.FIELD_P ∧ Secp256k1.pointY pt < Secp256k1.FIELD_P) :=
        fun h => hOk ⟨hSz, h.1, h.2⟩
      have hInit : TrackerRun (Tracker.init [some "_pt"]) s [.vBytes pt] rest :=
        ⟨rfl, by cases s; simp only at hStk; subst hStk; simp [Tracker.init, runOps]⟩
      have hNm0 : (Tracker.init [some "_pt"]).nm.toList.reverse = [some "_pt"] := rfl
      have ⟨hDec, hNmDec⟩ := trackerRun_decomposePoint (ptName := "_pt") (xName := "_nx") (yName := "_ny") hSz (by decide) hInit (d := 0) (by rw [hNm0]; rfl) rfl
      rw [hNm0] at hNmDec; dsimp at hDec hNmDec
      have hCanErr := trackerRun_emitCoordCanonVerify_abort (xName := "_nx") (yName := "_ny")
        (dx := 1) (dy := 0) hBadCan hDec (by rw [hNmDec]; rfl) rfl (by rw [hNmDec]; rfl) rfl (by decide)
      have hPref : ∃ suf, (Ec.composePoint (Ec.fieldSub (Ec.pushFieldP (Ec.emitCoordCanonVerify (Ec.decomposePoint (Tracker.init [some "_pt"]) "_pt" "_nx" "_ny") "_nx" "_ny") "_fp") "_fp" "_ny" "_neg_y") "_nx" "_neg_y" "_result").ops.toList =
          (Ec.emitCoordCanonVerify (Ec.decomposePoint (Tracker.init [some "_pt"]) "_pt" "_nx" "_ny") "_nx" "_ny").ops.toList ++ suf := by
        refine ops_prefix_trans ?_ (ops_prefix_composePoint _ _ _ _)
        refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
        exact ops_prefix_pushFieldP _ _
      obtain ⟨suf, hSuf⟩ := hPref
      refine ⟨.assertFailed, .assertFailed, ?_, ?_⟩
      · simp only [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, if_neg hOk]
      · rw [hSuf, Stack.Eval.runOps_append, hCanErr]
    · obtain ⟨e, hE⟩ := decomposePoint_abort_badLen pt rest s hSz hStk
      have hPref : ∃ suf, (Ec.composePoint (Ec.fieldSub (Ec.pushFieldP (Ec.emitCoordCanonVerify (Ec.decomposePoint (Tracker.init [some "_pt"]) "_pt" "_nx" "_ny") "_nx" "_ny") "_fp") "_fp" "_ny" "_neg_y") "_nx" "_neg_y" "_result").ops.toList =
          (Ec.decomposePoint (Tracker.init [some "_pt"]) "_pt" "_nx" "_ny").ops.toList ++ suf := by
        refine ops_prefix_trans ?_ (ops_prefix_composePoint _ _ _ _)
        refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
        refine ops_prefix_trans ?_ (ops_prefix_pushFieldP _ _)
        exact ops_prefix_emitCoordCanonVerify _ _ _
      obtain ⟨suf, hSuf⟩ := hPref
      refine ⟨.assertFailed, e, ?_, ?_⟩
      · simp only [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, if_neg hOk]
      · rw [hSuf, Stack.Eval.runOps_append, hE]

/-! ### 6.7 `ecOnCurve` (total, CL-BUG-095 + GAP-301) -/

theorem runOps_emitEcOnCurve_total (s : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes pt :: rest) :
    runOps Ec.emitEcOnCurve s =
      .ok { s with stack := .vBool (Secp256k1.ecOnCurve pt) :: rest } := by
  unfold Ec.emitEcOnCurve Ec.pushFieldP
  have hInit : TrackerRun (Tracker.init [some "_pt"]) s [.vBytes pt] rest :=
    ⟨rfl, by cases s; simp only at hStk; subst hStk; simp [Tracker.init, runOps]⟩
  have hNm0 : (Tracker.init [some "_pt"]).nm.toList.reverse = [some "_pt"] := rfl
  have ⟨hGate, hNmGate⟩ := trackerRun_emitPointLengthGate hInit (name := "_pt") (flagName := "_len_ok") (d := 0)
    (by rw [hNm0]; rfl) rfl
  rw [hNm0] at hNmGate; dsimp at hGate hNmGate
  have ⟨hDec, hNmDec⟩ := trackerRun_decomposePoint (ptName := "_pt") (xName := "_x") (yName := "_y")
    (clampBytes64_size pt) (by decide) hGate (d := 0) (by rw [hNmGate]; rfl) rfl
  rw [hNmGate] at hNmDec; dsimp at hDec hNmDec
  let cp := Secp256k1.clampBytes64 pt
  let vx := Secp256k1.pointX cp
  let vy := Secp256k1.pointY cp
  -- GAP-301: _x < p && _y < p
  have ⟨hXlt, hNmXlt⟩ := trackerRun_copyToTop (name := "_x") (newName := "_x_lt") (v := .vBigint vx) hDec (by rw [hNmDec]; rfl); rw [hNmDec] at hNmXlt
  have hPx := trackerRun_pushInt "_p_for_x" Ec.fieldP hXlt; have hNmPx := tracker_nm_pushInt "_p_for_x" Ec.fieldP hNmXlt
  have hXcan := trackerRun_rawBlock hPx (k := 2) (prod := some "_x_canon") (extras := [.opcode "OP_LESSTHAN"])
      (vals' := [.vBool (decide (vx < Ec.fieldP)), .vBigint vy, .vBigint vx, .vBool (decide (pt.size = 64))])
      (by have hL := hPx.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, vx, vy, cp])
  have hNmXcan := trackerRun_nm_rawBlock hXcan hNmPx; dsimp at hNmXcan
  have ⟨hYlt, hNmYlt⟩ := trackerRun_copyToTop (name := "_y") (newName := "_y_lt") (v := .vBigint vy) hXcan (by rw [hNmXcan]; rfl); rw [hNmXcan] at hNmYlt
  have hPy := trackerRun_pushInt "_p_for_y" Ec.fieldP hYlt; have hNmPy := tracker_nm_pushInt "_p_for_y" Ec.fieldP hNmYlt
  have hYcan := trackerRun_rawBlock hPy (k := 2) (prod := some "_y_canon") (extras := [.opcode "OP_LESSTHAN"])
      (vals' := [.vBool (decide (vy < Ec.fieldP)), .vBool (decide (vx < Ec.fieldP)), .vBigint vy, .vBigint vx, .vBool (decide (pt.size = 64))])
      (by have hL := hPy.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have hNmYcan := trackerRun_nm_rawBlock hYcan hNmPy; dsimp at hNmYcan
  have ⟨hTc1, hNmTc1⟩ := trackerRun_toTop hYcan (name := "_x_canon") (d := 1) (by rw [hNmYcan]; rfl) rfl; rw [hNmYcan] at hNmTc1; dsimp at hTc1 hNmTc1
  have ⟨hTc2, hNmTc2⟩ := trackerRun_toTop hTc1 (name := "_y_canon") (d := 1) (by rw [hNmTc1]; rfl) rfl; rw [hNmTc1] at hNmTc2; dsimp at hTc2 hNmTc2
  have hCan := trackerRun_rawBlock hTc2 (k := 2) (prod := some "_canon") (extras := [.opcode "OP_BOOLAND"])
      (vals' := [.vBool (decide (vx < Ec.fieldP) && decide (vy < Ec.fieldP)), .vBigint vy, .vBigint vx, .vBool (decide (pt.size = 64))])
      (by have hL := hTc2.1; simp at hL ⊢; omega)
      (by cases decide (vx < Ec.fieldP) <;> cases decide (vy < Ec.fieldP) <;>
            simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have hNmCan := trackerRun_nm_rawBlock hCan hNmTc2; dsimp at hNmCan
  -- lhs = y^2, rhs = x^3 + 7
  have ⟨hY2, hNmY2⟩ := trackerRun_fieldSqr hCan (aName := "_y") (resultName := "_y2") (d := 1)
    (by rw [hNmCan]; rfl) rfl (by decide); rw [hNmCan] at hNmY2; dsimp at hY2 hNmY2
  have ⟨hXc, hNmXc⟩ := trackerRun_copyToTop (name := "_x") (newName := "_x_copy") (v := .vBigint vx) hY2 (by rw [hNmY2]; rfl); rw [hNmY2] at hNmXc
  have ⟨hX2, hNmX2⟩ := trackerRun_fieldSqr hXc (aName := "_x") (resultName := "_x2") (d := 3)
    (by rw [hNmXc]; rfl) rfl (by decide); rw [hNmXc] at hNmX2; dsimp at hX2 hNmX2
  have ⟨hX3, hNmX3⟩ := trackerRun_fieldMul hX2 (aName := "_x2") (bName := "_x_copy") (resultName := "_x3")
    (da := 0) (db := 1) (by rw [hNmX2]; rfl) rfl (by rw [hNmX2]; rfl) rfl (by omega); rw [hNmX2] at hNmX3; dsimp at hX3 hNmX3
  have h7 := trackerRun_pushInt "_seven" 7 hX3; have hNm7 := tracker_nm_pushInt "_seven" 7 hNmX3
  have ⟨hRhs, hNmRhs⟩ := trackerRun_fieldAdd h7 (aName := "_x3") (bName := "_seven") (resultName := "_rhs")
    (da := 1) (db := 1) (by rw [hNm7]; rfl) rfl (by rw [hNm7]; rfl) rfl (by omega); rw [hNm7] at hNmRhs; dsimp at hRhs hNmRhs
  have ⟨hT1, hNm1⟩ := trackerRun_toTop hRhs (name := "_y2") (d := 1) (by rw [hNmRhs]; rfl) rfl; rw [hNmRhs] at hNm1; dsimp at hT1 hNm1
  have ⟨hT2, hNm2⟩ := trackerRun_toTop hT1 (name := "_rhs") (d := 1) (by rw [hNm1]; rfl) rfl; rw [hNm1] at hNm2; dsimp at hT2 hNm2
  let lhs := Secp256k1.fieldMul vy vy
  let rhs := Secp256k1.fieldAdd (Secp256k1.fieldMul (Secp256k1.fieldMul vx vx) vx) 7
  have hCurveEq := trackerRun_rawBlock hT2 (k := 2) (prod := some "_curve_eq") (extras := [.opcode "OP_EQUAL"])
      (vals' := [.vBool (decide (lhs = rhs)), .vBool (decide (vx < Ec.fieldP) && decide (vy < Ec.fieldP)), .vBool (decide (pt.size = 64))])
      (by have hL := hT2.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push, asBytes?, asInt?]
          by_cases h1 : Secp256k1.fieldMul vy vy = 0 <;>
          by_cases h2 : Secp256k1.fieldAdd (Secp256k1.fieldMul (Secp256k1.fieldMul vx vx) vx) 7 = 0 <;>
          simp [lhs, rhs, h1, h2])
  have hNmCurveEq := trackerRun_nm_rawBlock hCurveEq hNm2; dsimp only [List.drop] at hNmCurveEq
  have ⟨hTe1, hNmTe1⟩ := trackerRun_toTop hCurveEq (name := "_canon") (d := 1) (by rw [hNmCurveEq]; rfl) rfl; rw [hNmCurveEq] at hNmTe1; dsimp at hTe1 hNmTe1
  have ⟨hTe2, hNmTe2⟩ := trackerRun_toTop hTe1 (name := "_curve_eq") (d := 1) (by rw [hNmTe1]; rfl) rfl; rw [hNmTe1] at hNmTe2; dsimp at hTe2 hNmTe2
  have hEqOk := trackerRun_rawBlock hTe2 (k := 2) (prod := some "_eq_ok") (extras := [.opcode "OP_BOOLAND"])
      (vals' := [.vBool ((decide (vx < Ec.fieldP) && decide (vy < Ec.fieldP)) && decide (lhs = rhs)), .vBool (decide (pt.size = 64))])
      (by have hL := hTe2.1; simp at hL ⊢; omega)
      (by cases (decide (vx < Ec.fieldP) && decide (vy < Ec.fieldP)) <;> cases decide (lhs = rhs) <;>
            simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have hNmEqOk := trackerRun_nm_rawBlock hEqOk hNmTe2; dsimp at hNmEqOk
  have ⟨hTl1, hNmTl1⟩ := trackerRun_toTop hEqOk (name := "_len_ok") (d := 1) (by rw [hNmEqOk]; rfl) rfl; rw [hNmEqOk] at hNmTl1; dsimp at hTl1 hNmTl1
  have ⟨hTl2, hNmTl2⟩ := trackerRun_toTop hTl1 (name := "_eq_ok") (d := 1) (by rw [hNmTl1]; rfl) rfl; rw [hNmTl1] at hNmTl2; dsimp at hTl2 hNmTl2
  have hRes := trackerRun_rawBlock hTl2 (k := 2) (prod := some "_result") (extras := [.opcode "OP_BOOLAND"])
      (vals' := [.vBool (decide (pt.size = 64) && ((decide (vx < Ec.fieldP) && decide (vy < Ec.fieldP)) && decide (lhs = rhs)))])
      (by have hL := hTl2.1; simp at hL ⊢; omega)
      (by cases decide (pt.size = 64) <;> cases ((decide (vx < Ec.fieldP) && decide (vy < Ec.fieldP)) && decide (lhs = rhs)) <;>
            simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  rw [hRes.2]
  simp only [List.cons_append, List.nil_append, fieldP_eq, Secp256k1.ecOnCurve, cp, vx, vy, lhs, rhs]
  rfl

theorem runOps_emitEcOnCurve_sim (s : StackState) (pt : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes pt :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "ecOnCurve" [.vBytes pt] = .ok (some v) ∧
      runOps Ec.emitEcOnCurve s = .ok { s with stack := v :: rest } ∧
      valMatchesType v .tBool) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "ecOnCurve" [.vBytes pt] = .error e1 ∧
      runOps Ec.emitEcOnCurve s = .error e2) := by
  left
  refine ⟨.vBool (ANF.Eval.Crypto.ecOnCurve pt), ?_, runOps_emitEcOnCurve_total s pt rest hStk, trivial⟩
  simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?]; rfl

/-! ### 6.8 `ecAdd` -/

private theorem ops_prefix_emitAffineInfinitySelect (t : Tracker) :
    ∃ suf, (Ec.emitAffineInfinitySelect t).ops.toList = t.ops.toList ++ suf := by
  unfold Ec.emitAffineInfinitySelect; dsimp only
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_pushInt _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_pushInt _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_pushInt _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_pushInt _ _ _)
  exact ops_prefix_copyToTop _ _ _

private theorem ops_prefix_affineAdd (t : Tracker) :
    ∃ suf, (Ec.affineAdd t).ops.toList = t.ops.toList ++ suf := by
  unfold Ec.affineAdd; dsimp only
  refine ops_prefix_trans ?_ (ops_prefix_emitAffineInfinitySelect _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldMul _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSqr _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldMul _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldInv _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldAdd _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldMul _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rename _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldAdd _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldMul _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldMulConst _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldMulConst _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSqr _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rawBlock _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  exact ops_prefix_copyToTop _ _ _

private theorem ops_prefix_affineAdd_from_guard (t : Tracker) :
    let t1 := t.copyToTop "px" "_px_eq"
    let t2 := t1.copyToTop "qx" "_qx_eq"
    let t3 := t2.rawBlock 2 (some "_xeq") [.opcode "OP_NUMEQUAL"]
    let t4 := t3.copyToTop "py" "_py_eq"
    let t5 := t4.copyToTop "qy" "_qy_eq"
    let t6 := t5.rawBlock 2 (some "_yeq") [.opcode "OP_NUMEQUAL"]
    let t7 := t6.copyToTop "_xeq" "_xeq_c"
    let t8 := t7.toTop "_yeq"
    let t9 := t8.rawBlock 2 (some "_cond") [.opcode "OP_BOOLAND"]
    let t10 := t9.toTop "_xeq"
    let t11 := t10.copyToTop "_cond" "_cond_c"
    let t12 := t11.rawBlock 2 (some "_notinf") [.opcode "OP_SUB", .opcode "OP_NOT"]
    let t13 := t12.copyToTop "px" "_px_g"
    let t14 := t13.copyToTop "py" "_py_g"
    let t15 := t14.copyToTop "_cond" "_cond_g"
    let t16 := t15.rawBlock 3 none [.opcode "OP_SWAP", .opcode "OP_NOT", .opcode "OP_BOOLAND", .opcode "OP_BOOLAND", .opcode "OP_NOT", .opcode "OP_VERIFY"]
    ∃ suf, (Ec.affineAdd t).ops.toList = t16.ops.toList ++ suf := by
  unfold Ec.affineAdd; dsimp only
  refine ops_prefix_trans ?_ (ops_prefix_emitAffineInfinitySelect _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldMul _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSqr _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldMul _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldInv _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldAdd _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldMul _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_rename _ _)
  refine ops_prefix_trans ?_ (ops_prefix_toTop _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldAdd _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldMul _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldMulConst _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldMulConst _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSqr _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_fieldSub _ _ _ _)
  refine ops_prefix_trans ?_ (ops_prefix_copyToTop _ _ _)
  exact ops_prefix_copyToTop _ _ _

/-- `Ec.affineAdd` aborts at the N-110 vertical-tangent guard when `px = qx ∧ py = qy ∧ px ≠ 0 ∧ py = 0`. -/
theorem trackerRun_affineAdd_abort {t : Tracker} {s0 : StackState} {rest : List Value}
    {px py qx qy : Int}
    (hTanY0 : px = qx ∧ py = qy ∧ px ≠ 0 ∧ py = 0)
    (hRun : TrackerRun t s0 [.vBigint qy, .vBigint qx, .vBigint py, .vBigint px] rest)
    (hNm : t.nm.toList.reverse = [some "qy", some "qx", some "py", some "px"]) :
    runOps (Ec.affineAdd t).ops.toList s0 = .error .assertFailed := by
  have ⟨h1, n1⟩ := trackerRun_copyToTop (name := "px") (newName := "_px_eq") (v := .vBigint px) hRun (by rw [hNm]; rfl); rw [hNm] at n1
  have ⟨h2, n2⟩ := trackerRun_copyToTop (name := "qx") (newName := "_qx_eq") (v := .vBigint qx) h1 (by rw [n1]; rfl); rw [n1] at n2
  have h3 := trackerRun_rawBlock h2 (k := 2) (prod := some "_xeq") (extras := [.opcode "OP_NUMEQUAL"])
      (vals' := [.vBool (decide (px = qx)), .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h2.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n3 := trackerRun_nm_rawBlock h3 n2; dsimp only [List.drop] at n3
  have ⟨h4, n4⟩ := trackerRun_copyToTop (name := "py") (newName := "_py_eq") (v := .vBigint py) h3 (by rw [n3]; rfl); rw [n3] at n4
  have ⟨h5, n5⟩ := trackerRun_copyToTop (name := "qy") (newName := "_qy_eq") (v := .vBigint qy) h4 (by rw [n4]; rfl); rw [n4] at n5
  have h6 := trackerRun_rawBlock h5 (k := 2) (prod := some "_yeq") (extras := [.opcode "OP_NUMEQUAL"])
      (vals' := [.vBool (decide (py = qy)), .vBool (decide (px = qx)), .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h5.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n6 := trackerRun_nm_rawBlock h6 n5; dsimp only [List.drop] at n6
  have ⟨h7, n7⟩ := trackerRun_copyToTop (name := "_xeq") (newName := "_xeq_c") (v := .vBool (decide (px = qx))) h6 (by rw [n6]; rfl); rw [n6] at n7
  have ⟨h8, n8⟩ := trackerRun_toTop h7 (name := "_yeq") (d := 1) (by rw [n7]; rfl) rfl; rw [n7] at n8; dsimp only [List.eraseIdx] at h8 n8
  have h9 := trackerRun_rawBlock h8 (k := 2) (prod := some "_cond") (extras := [.opcode "OP_BOOLAND"])
      (vals' := [.vBool (decide (px = qx) && decide (py = qy)), .vBool (decide (px = qx)), .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h8.1; simp at hL ⊢; omega)
      (by cases decide (px = qx) <;> cases decide (py = qy) <;>
            simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have n9 := trackerRun_nm_rawBlock h9 n8; dsimp only [List.drop] at n9
  have ⟨h10, n10⟩ := trackerRun_toTop h9 (name := "_xeq") (d := 1) (by rw [n9]; rfl) rfl; rw [n9] at n10; dsimp only [List.eraseIdx] at h10 n10
  have ⟨h11, n11⟩ := trackerRun_copyToTop (name := "_cond") (newName := "_cond_c") (v := .vBool (decide (px = qx) && decide (py = qy))) h10 (by rw [n10]; rfl); rw [n10] at n11
  have h12 := trackerRun_rawBlock h11 (k := 2) (prod := some "_notinf") (extras := [.opcode "OP_SUB", .opcode "OP_NOT"])
      (vals' := [.vBool (decide ((if decide (px = qx) = true then (1 : Int) else 0) - (if (decide (px = qx) && decide (py = qy)) = true then 1 else 0) = 0)),
        .vBool (decide (px = qx) && decide (py = qy)), .vBigint qy, .vBigint qx, .vBigint py, .vBigint px])
      (by have hL := h11.1; simp at hL ⊢; omega)
      (by cases decide (px = qx) <;> cases decide (py = qy) <;>
            simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, asBool?])
  have n12 := trackerRun_nm_rawBlock h12 n11; dsimp only [List.drop] at n12
  have ⟨h13, n13⟩ := trackerRun_copyToTop (name := "px") (newName := "_px_g") (v := .vBigint px) h12 (by rw [n12]; rfl); rw [n12] at n13
  have ⟨h14, n14⟩ := trackerRun_copyToTop (name := "py") (newName := "_py_g") (v := .vBigint py) h13 (by rw [n13]; rfl); rw [n13] at n14
  have ⟨h15, _⟩ := trackerRun_copyToTop (name := "_cond") (newName := "_cond_g") (v := .vBool (decide (px = qx) && decide (py = qy))) h14 (by rw [n14]; rfl)
  obtain ⟨suf, hSuf⟩ := ops_prefix_affineAdd_from_guard t
  rw [hSuf, Stack.Eval.runOps_append, rawBlock_ops_toList, Stack.Eval.runOps_append, h15.2]
  rcases hTanY0 with ⟨hEqX, hEqY, hpxNe, hpy0⟩
  simp only [hEqX, hEqY, decide_true, Bool.true_and]
  have hqxNe : qx ≠ 0 := by rw [← hEqX]; exact hpxNe
  have hqy0 : qy = 0 := by rw [← hEqY]; exact hpy0
  rw [hqy0]
  rw [runOps_n110Guard_abort _ qx _ hqxNe rfl]

theorem runOps_emitEcAdd_sim (s : StackState) (pa pb : ByteArray) (rest : List Value)
    (hStk : s.stack = .vBytes pb :: .vBytes pa :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "ecAdd" [.vBytes pa, .vBytes pb] = .ok (some v) ∧
      runOps Ec.emitEcAdd s = .ok { s with stack := v :: rest } ∧
      valMatchesType v .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "ecAdd" [.vBytes pa, .vBytes pb] = .error e1 ∧
      runOps Ec.emitEcAdd s = .error e2) := by
  by_cases hVal : Secp256k1.ecAddValid pa pb = true
  · left
    refine ⟨.vBytes (Secp256k1.ecAddDirect pa pb), ?_, ?_, trivial⟩
    · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hVal]; rfl
    · have hParts := hVal
      unfold Secp256k1.ecAddValid at hParts
      simp only [Bool.and_eq_true, Bool.not_eq_true', Bool.and_eq_false_iff, decide_eq_true_eq,
        decide_eq_false_iff_not] at hParts
      obtain ⟨⟨⟨⟨⟨⟨hSzA, hSzB⟩, hPxLt⟩, hPyLt⟩, hQxLt⟩, hQyLt⟩, hNoTan⟩ := hParts
      have hNoTanY0 : ¬ (Secp256k1.pointX pa = Secp256k1.pointX pb ∧ Secp256k1.pointY pa = Secp256k1.pointY pb ∧
          Secp256k1.pointX pa ≠ 0 ∧ Secp256k1.pointY pa = 0) := by
        rintro ⟨h1, h2, h3, h4⟩
        rcases hNoTan with (h12 | h3') | h4'
        · exact h12 ⟨h1, h2⟩
        · exact h3' h3
        · exact h4' h4
      unfold Ec.emitEcAdd
      have hInit : TrackerRun (Tracker.init [some "_pa", some "_pb"]) s [.vBytes pb, .vBytes pa] rest :=
        ⟨rfl, by cases s; simp only at hStk; subst hStk; simp [Tracker.init, runOps]⟩
      have hNm0 : (Tracker.init [some "_pa", some "_pb"]).nm.toList.reverse = [some "_pb", some "_pa"] := rfl
      have ⟨hDecA, hNmDecA⟩ := trackerRun_decomposePoint (ptName := "_pa") (xName := "px") (yName := "py") hSzA (by decide) hInit (d := 1) (by rw [hNm0]; rfl) rfl
      rw [hNm0] at hNmDecA; dsimp at hDecA hNmDecA
      have ⟨hDecB, hNmDecB⟩ := trackerRun_decomposePoint (ptName := "_pb") (xName := "qx") (yName := "qy") hSzB (by decide) hDecA (d := 2) (by rw [hNmDecA]; rfl) rfl
      rw [hNmDecA] at hNmDecB; dsimp at hDecB hNmDecB
      have ⟨hCanA, hNmCanA⟩ := trackerRun_emitCoordCanonVerify_valid (xName := "px") (yName := "py") (dx := 3) (dy := 2)
        hPxLt hPyLt hDecB (by rw [hNmDecB]; rfl) rfl (by rw [hNmDecB]; rfl) rfl (by decide)
      rw [hNmDecB] at hNmCanA
      have ⟨hCanB, hNmCanB⟩ := trackerRun_emitCoordCanonVerify_valid (xName := "qx") (yName := "qy") (dx := 1) (dy := 0)
        hQxLt hQyLt hCanA (by rw [hNmCanA]; rfl) rfl (by rw [hNmCanA]; rfl) rfl (by decide)
      rw [hNmCanA] at hNmCanB
      have hAddPair := trackerRun_affineAdd hNoTanY0 hCanB hNmCanB
      have hBnd := affineAddDirect_bounds
        ⟨by unfold Secp256k1.pointX; exact be32At_nonneg pa 0, hPxLt⟩
        ⟨by unfold Secp256k1.pointY; exact be32At_nonneg pa 32, hPyLt⟩
        ⟨by unfold Secp256k1.pointX; exact be32At_nonneg pb 0, hQxLt⟩
        ⟨by unfold Secp256k1.pointY; exact be32At_nonneg pb 32, hQyLt⟩
      unfold Secp256k1.ecAddDirect
      generalize Secp256k1.affineAddDirect (Secp256k1.pointX pa) (Secp256k1.pointY pa) (Secp256k1.pointX pb) (Secp256k1.pointY pb) = rpt at hAddPair hBnd ⊢
      rcases rpt with ⟨rx, ry⟩
      dsimp only at hAddPair hBnd ⊢
      obtain ⟨hAdd, hNmAdd⟩ := hAddPair
      have hPLt := field_p_lt_pow263
      have hRxAbs : rx.natAbs < 2 ^ 263 := by omega
      have hRyAbs : ry.natAbs < 2 ^ 263 := by omega
      have ⟨hComp, _⟩ := trackerRun_composePoint hRxAbs hRyAbs (by decide) hAdd
        (xName := "rx") (yName := "ry") (resultName := "_result")
        (dx := 1) (dy := 1) (by rw [hNmAdd]; rfl) rfl (by rw [hNmAdd]; rfl) rfl (by omega)
      rw [be32OfNat_eq_intToBE32 rx hBnd.1.1 hBnd.1.2, be32OfNat_eq_intToBE32 ry hBnd.2.1 hBnd.2.2] at hComp
      exact hComp.2
  · right
    have hValF : Secp256k1.ecAddValid pa pb = false := Bool.eq_false_iff.mpr hVal
    unfold Ec.emitEcAdd
    have hInit : TrackerRun (Tracker.init [some "_pa", some "_pb"]) s [.vBytes pb, .vBytes pa] rest :=
      ⟨rfl, by cases s; simp only at hStk; subst hStk; simp [Tracker.init, runOps]⟩
    have hNm0 : (Tracker.init [some "_pa", some "_pb"]).nm.toList.reverse = [some "_pb", some "_pa"] := rfl
    by_cases hA : pa.size = 64
    · have ⟨hDecA, hNmDecA⟩ := trackerRun_decomposePoint (ptName := "_pa") (xName := "px") (yName := "py") hA (by decide) hInit (d := 1) (by rw [hNm0]; rfl) rfl
      rw [hNm0] at hNmDecA; dsimp at hDecA hNmDecA
      by_cases hB : pb.size = 64
      · have ⟨hDecB, hNmDecB⟩ := trackerRun_decomposePoint (ptName := "_pb") (xName := "qx") (yName := "qy") hB (by decide) hDecA (d := 2) (by rw [hNmDecA]; rfl) rfl
        rw [hNmDecA] at hNmDecB; dsimp at hDecB hNmDecB
        by_cases hCanAOk : Secp256k1.pointX pa < Secp256k1.FIELD_P ∧ Secp256k1.pointY pa < Secp256k1.FIELD_P
        · have ⟨hCanA, hNmCanA⟩ := trackerRun_emitCoordCanonVerify_valid (xName := "px") (yName := "py") (dx := 3) (dy := 2)
            hCanAOk.1 hCanAOk.2 hDecB (by rw [hNmDecB]; rfl) rfl (by rw [hNmDecB]; rfl) rfl (by decide)
          rw [hNmDecB] at hNmCanA
          by_cases hCanBOk : Secp256k1.pointX pb < Secp256k1.FIELD_P ∧ Secp256k1.pointY pb < Secp256k1.FIELD_P
          · have ⟨hCanB, hNmCanB⟩ := trackerRun_emitCoordCanonVerify_valid (xName := "qx") (yName := "qy") (dx := 1) (dy := 0)
              hCanBOk.1 hCanBOk.2 hCanA (by rw [hNmCanA]; rfl) rfl (by rw [hNmCanA]; rfl) rfl (by decide)
            rw [hNmCanA] at hNmCanB
            have hTanY0 : Secp256k1.pointX pa = Secp256k1.pointX pb ∧ Secp256k1.pointY pa = Secp256k1.pointY pb ∧
                Secp256k1.pointX pa ≠ 0 ∧ Secp256k1.pointY pa = 0 := by
              unfold Secp256k1.ecAddValid at hValF
              simp only [hA, hB, hCanAOk.1, hCanAOk.2, hCanBOk.1, hCanBOk.2, decide_true, Bool.true_and,
                Bool.not_eq_false', Bool.and_eq_true, decide_eq_true_eq] at hValF
              exact ⟨hValF.1.1.1, hValF.1.1.2, hValF.1.2, hValF.2⟩
            have hErr := trackerRun_affineAdd_abort hTanY0 hCanB hNmCanB
            obtain ⟨suf, hSuf⟩ := ops_prefix_composePoint (Ec.affineAdd _) "rx" "ry" "_result"
            refine ⟨.assertFailed, .assertFailed, ?_, ?_⟩
            · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hValF]
            · rw [hSuf, Stack.Eval.runOps_append, hErr]
          · have hErr := trackerRun_emitCoordCanonVerify_abort (xName := "qx") (yName := "qy") (dx := 1) (dy := 0)
              hCanBOk hCanA (by rw [hNmCanA]; rfl) rfl (by rw [hNmCanA]; rfl) rfl (by decide)
            let tCanA := Ec.emitCoordCanonVerify (Ec.decomposePoint (Ec.decomposePoint (Tracker.init [some "_pa", some "_pb"]) "_pa" "px" "py") "_pb" "qx" "qy") "px" "py"
            have hPref : ∃ suf, (Ec.composePoint (Ec.affineAdd (Ec.emitCoordCanonVerify tCanA "qx" "qy")) "rx" "ry" "_result").ops.toList =
                (Ec.emitCoordCanonVerify tCanA "qx" "qy").ops.toList ++ suf :=
              ops_prefix_trans (ops_prefix_affineAdd (Ec.emitCoordCanonVerify tCanA "qx" "qy"))
                (ops_prefix_composePoint (Ec.affineAdd (Ec.emitCoordCanonVerify tCanA "qx" "qy")) "rx" "ry" "_result")
            obtain ⟨suf, hSuf⟩ := hPref
            refine ⟨.assertFailed, .assertFailed, ?_, ?_⟩
            · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hValF]
            · rw [hSuf, Stack.Eval.runOps_append, hErr]
        · have hErr := trackerRun_emitCoordCanonVerify_abort (xName := "px") (yName := "py") (dx := 3) (dy := 2)
            hCanAOk hDecB (by rw [hNmDecB]; rfl) rfl (by rw [hNmDecB]; rfl) rfl (by decide)
          let tDecB := Ec.decomposePoint (Ec.decomposePoint (Tracker.init [some "_pa", some "_pb"]) "_pa" "px" "py") "_pb" "qx" "qy"
          have hPref : ∃ suf, (Ec.composePoint (Ec.affineAdd (Ec.emitCoordCanonVerify (Ec.emitCoordCanonVerify tDecB "px" "py") "qx" "qy")) "rx" "ry" "_result").ops.toList =
              (Ec.emitCoordCanonVerify tDecB "px" "py").ops.toList ++ suf := by
            refine ops_prefix_trans ?_ (ops_prefix_composePoint _ "rx" "ry" "_result")
            refine ops_prefix_trans ?_ (ops_prefix_affineAdd _)
            exact ops_prefix_emitCoordCanonVerify (Ec.emitCoordCanonVerify tDecB "px" "py") "qx" "qy"
          obtain ⟨suf, hSuf⟩ := hPref
          refine ⟨.assertFailed, .assertFailed, ?_, ?_⟩
          · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hValF]
          · rw [hSuf, Stack.Eval.runOps_append, hErr]
      · have hDecB_ops : (Ec.decomposePoint (Ec.decomposePoint (Tracker.init [some "_pa", some "_pb"]) "_pa" "px" "py") "_pb" "qx" "qy").ops.toList =
            (Ec.decomposePoint (Tracker.init [some "_pa", some "_pb"]) "_pa" "px" "py").ops.toList ++
            ([.rot] ++ (Ec.decomposePoint (Tracker.init [some "_pt"]) "_pt" "_nx" "_ny").ops.toList) := by
          rw [decomposePoint_ops_eq _ "_pb" "qx" "qy" (by decide),
              decomposePoint_ops_eq (Tracker.init [some "_pt"]) "_pt" "_nx" "_ny" (by decide)]
          have hD0 : (Tracker.init [some "_pt"]).findDepth "_pt" = 0 := rfl
          have hT0 : ((Tracker.init [some "_pt"]).toTop "_pt").ops.toList = [] := by
            unfold Tracker.toTop Tracker.roll; rw [hD0]; rfl
          have hD2 : (Ec.decomposePoint (Tracker.init [some "_pa", some "_pb"]) "_pa" "px" "py").findDepth "_pb" = 2 := by
            unfold Tracker.findDepth; rw [hNmDecA]; rfl
          have hT2 : ((Ec.decomposePoint (Tracker.init [some "_pa", some "_pb"]) "_pa" "px" "py").toTop "_pb").ops.toList =
              (Ec.decomposePoint (Tracker.init [some "_pa", some "_pb"]) "_pa" "px" "py").ops.toList ++ [.rot] := by
            unfold Tracker.toTop Tracker.roll; rw [hD2]
            unfold Tracker.rot Tracker.emit; dsimp only; split <;> simp
          rw [hT0, hT2]; simp only [List.nil_append, List.append_assoc]
        have hRot : runOps [.rot]
            { s with stack := .vBigint (Secp256k1.pointY pa) :: .vBigint (Secp256k1.pointX pa) :: .vBytes pb :: rest } =
            .ok { s with stack := .vBytes pb :: .vBigint (Secp256k1.pointY pa) :: .vBigint (Secp256k1.pointX pa) :: rest } := by
          cases s; simp [runOps, stepNonIf, applyRot]
        obtain ⟨e, hE⟩ := decomposePoint_abort_badLen pb (.vBigint (Secp256k1.pointY pa) :: .vBigint (Secp256k1.pointX pa) :: rest)
          { s with stack := .vBytes pb :: .vBigint (Secp256k1.pointY pa) :: .vBigint (Secp256k1.pointX pa) :: rest } hB rfl
        let tDecB := Ec.decomposePoint (Ec.decomposePoint (Tracker.init [some "_pa", some "_pb"]) "_pa" "px" "py") "_pb" "qx" "qy"
        have hPref : ∃ suf, (Ec.composePoint (Ec.affineAdd (Ec.emitCoordCanonVerify (Ec.emitCoordCanonVerify tDecB "px" "py") "qx" "qy")) "rx" "ry" "_result").ops.toList =
            tDecB.ops.toList ++ suf := by
          refine ops_prefix_trans ?_ (ops_prefix_composePoint _ "rx" "ry" "_result")
          refine ops_prefix_trans ?_ (ops_prefix_affineAdd _)
          refine ops_prefix_trans ?_ (ops_prefix_emitCoordCanonVerify _ "qx" "qy")
          exact ops_prefix_emitCoordCanonVerify tDecB "px" "py"
        obtain ⟨suf, hSuf⟩ := hPref
        refine ⟨.assertFailed, e, ?_, ?_⟩
        · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hValF]
        · rw [hSuf, hDecB_ops, Stack.Eval.runOps_append, Stack.Eval.runOps_append, hDecA.2]
          simp only []
          rw [Stack.Eval.runOps_append]
          simp only [List.cons_append, List.nil_append]
          rw [hRot]; simp only [hE]
    · have hDecA_ops : (Ec.decomposePoint (Tracker.init [some "_pa", some "_pb"]) "_pa" "px" "py").ops.toList =
          [.swap] ++ (Ec.decomposePoint (Tracker.init [some "_pt"]) "_pt" "_nx" "_ny").ops.toList := by
        rw [decomposePoint_ops_eq _ "_pa" "px" "py" (by decide),
            decomposePoint_ops_eq (Tracker.init [some "_pt"]) "_pt" "_nx" "_ny" (by decide)]
        have hD0 : (Tracker.init [some "_pt"]).findDepth "_pt" = 0 := rfl
        have hT0 : ((Tracker.init [some "_pt"]).toTop "_pt").ops.toList = [] := by
          unfold Tracker.toTop Tracker.roll; rw [hD0]; rfl
        have hD1 : (Tracker.init [some "_pa", some "_pb"]).findDepth "_pa" = 1 := rfl
        have hT1 : ((Tracker.init [some "_pa", some "_pb"]).toTop "_pa").ops.toList = [.swap] := by
          unfold Tracker.toTop Tracker.roll; rw [hD1]
          unfold Tracker.swap Tracker.emit; dsimp only; split <;> simp [Tracker.init]
        rw [hT0, hT1]; simp only [List.nil_append, List.append_assoc]
      have hSw : runOps [.swap] s = .ok { s with stack := .vBytes pa :: .vBytes pb :: rest } := by
        cases s; simp only at hStk; subst hStk; simp [runOps, stepNonIf, applySwap]
      obtain ⟨e, hE⟩ := decomposePoint_abort_badLen pa (.vBytes pb :: rest)
        { s with stack := .vBytes pa :: .vBytes pb :: rest } hA rfl
      let tDecA := Ec.decomposePoint (Tracker.init [some "_pa", some "_pb"]) "_pa" "px" "py"
      have hPref : ∃ suf, (Ec.composePoint (Ec.affineAdd (Ec.emitCoordCanonVerify (Ec.emitCoordCanonVerify (Ec.decomposePoint tDecA "_pb" "qx" "qy") "px" "py") "qx" "qy")) "rx" "ry" "_result").ops.toList =
          tDecA.ops.toList ++ suf := by
        refine ops_prefix_trans ?_ (ops_prefix_composePoint _ "rx" "ry" "_result")
        refine ops_prefix_trans ?_ (ops_prefix_affineAdd _)
        refine ops_prefix_trans ?_ (ops_prefix_emitCoordCanonVerify _ "qx" "qy")
        refine ops_prefix_trans ?_ (ops_prefix_emitCoordCanonVerify _ "px" "py")
        exact ops_prefix_decomposePoint tDecA "_pb" "qx" "qy"
      obtain ⟨suf, hSuf⟩ := hPref
      refine ⟨.assertFailed, e, ?_, ?_⟩
      · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hValF]
      · rw [hSuf, Stack.Eval.runOps_append, hDecA_ops, Stack.Eval.runOps_append, hSw]
        simp only [hE]

/-! ### 6.9 `ecMul` & `ecMulGen` (Discharging Both Retired Axioms!) -/

theorem ecMulValid_size (pt : ByteArray) (h : Secp256k1.ecMulValid pt = true) : pt.size = 64 := by
  unfold Secp256k1.ecMulValid Secp256k1.ecOnCurve at h
  simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h
  rcases h with hZero | ⟨hSz, _⟩
  · have hL := congrArg List.length hZero
    rw [ba_toList_length, RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList] at hL
    simpa using hL
  · exact hSz

theorem runOps_emitPointGate_valid (s : StackState) (pt : ByteArray) (k : Int) (rest : List Value)
    (hVal : Secp256k1.ecMulValid pt = true)
    (hStk : s.stack = .vBigint k :: .vBytes pt :: rest) :
    runOps (Ec.emitPointGate Ec.emitEcOnCurve 32) s = .ok s := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  unfold Ec.emitPointGate
  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  let zeroBlob := ByteArray.mk (Array.replicate 64 0)
  have hPre :
      runOps [.over, .push (.bytes zeroBlob), .opcode "OP_EQUAL", .pickStruct 2]
        { stack := .vBigint k :: .vBytes pt :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes pt :: .vBool (decide (pt.toList = zeroBlob.toList)) :: .vBigint k :: .vBytes pt :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [runOps, stepNonIf, runOpcode, applyOver, applyPickStruct, popN, StackState.pop?, StackState.push, asBytes?]
  rw [hPre]; simp only []
  rw [runOps_emitEcOnCurve_total _ pt (.vBool (decide (pt.toList = zeroBlob.toList)) :: .vBigint k :: .vBytes pt :: rest) rfl]
  simp only []
  unfold Secp256k1.ecMulValid at hVal
  cases hZ : decide (pt.toList = zeroBlob.toList) <;> cases hOC : Secp256k1.ecOnCurve pt <;>
    simp [zeroBlob, hZ, hOC] at hVal ⊢ <;>
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, asBool?]

theorem runOps_emitPointGate_abort (s : StackState) (pt : ByteArray) (k : Int) (rest : List Value)
    (hBad : Secp256k1.ecMulValid pt = false)
    (hStk : s.stack = .vBigint k :: .vBytes pt :: rest) :
    runOps (Ec.emitPointGate Ec.emitEcOnCurve 32) s = .error .assertFailed := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  unfold Ec.emitPointGate
  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  let zeroBlob := ByteArray.mk (Array.replicate 64 0)
  have hPre :
      runOps [.over, .push (.bytes zeroBlob), .opcode "OP_EQUAL", .pickStruct 2]
        { stack := .vBigint k :: .vBytes pt :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBytes pt :: .vBool (decide (pt.toList = zeroBlob.toList)) :: .vBigint k :: .vBytes pt :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [runOps, stepNonIf, runOpcode, applyOver, applyPickStruct, popN, StackState.pop?, StackState.push, asBytes?]
  rw [hPre]; simp only []
  rw [runOps_emitEcOnCurve_total _ pt (.vBool (decide (pt.toList = zeroBlob.toList)) :: .vBigint k :: .vBytes pt :: rest) rfl]
  simp only []
  unfold Secp256k1.ecMulValid at hBad
  cases hZ : decide (pt.toList = zeroBlob.toList) <;> cases hOC : Secp256k1.ecOnCurve pt <;>
    simp [zeroBlob, hZ, hOC] at hBad ⊢ <;>
    simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, asBool?]

/-- Zero-axiom replacement for the retired `Crypto.Spec.emitEcMul_runOps_eq` axiom:
on any `ecMulValid pt = true` (on-curve or all-zero infinity blob) and arbitrary `k : Int`,
`emitEcMul` computes `Crypto.ecMul pt k`. -/
theorem emitEcMul_runOps_eq (s : StackState) (pt : ByteArray) (k : Int) (rest : List Value)
    (hVal : Secp256k1.ecMulValid pt = true)
    (hStk : s.stack = .vBigint k :: .vBytes pt :: rest) :
    runOps Ec.emitEcMul s =
      .ok { s with stack := .vBytes (ANF.Eval.Crypto.ecMul pt k) :: rest } := by
  unfold Ec.emitEcMul Ec.ecMulAllBits ANF.Eval.Crypto.ecMul Secp256k1.ecMul
  dsimp only
  rw [Stack.Eval.runOps_append, runOps_emitPointGate_valid s pt k rest hVal hStk]
  simp only []
  have hSz : pt.size = 64 := ecMulValid_size pt hVal
  have hInit : TrackerRun (Tracker.init [some "_pt", some "_k"]) s [.vBigint k, .vBytes pt] rest :=
    ⟨rfl, by cases s; simp only at hStk; subst hStk; simp [Tracker.init, runOps]⟩
  have hNm0 : (Tracker.init [some "_pt", some "_k"]).nm.toList.reverse = [some "_k", some "_pt"] := rfl
  have ⟨hDec, hNmDec⟩ := trackerRun_decomposePoint (ptName := "_pt") (xName := "ax") (yName := "ay") hSz (by decide) hInit (d := 1) (by rw [hNm0]; rfl) rfl
  rw [hNm0] at hNmDec; dsimp at hDec hNmDec
  -- kr = (k mod n), k' = kr + curveN + curveN + curveN
  have ⟨hTk, hNmTk⟩ := trackerRun_toTop hDec (name := "_k") (d := 2) (by rw [hNmDec]; rfl) rfl
  rw [hNmDec] at hNmTk; dsimp at hTk hNmTk
  have ⟨hRed, hNmRed⟩ := trackerRun_emitScalarReduce (resultName := "_kr") hTk hNmTk
  let kr := ((k % Secp256k1.CURVE_N) + Secp256k1.CURVE_N) % Secp256k1.CURVE_N
  have hN1 := trackerRun_pushInt "_n" Ec.curveN hRed; have hNmN1 := tracker_nm_pushInt "_n" Ec.curveN hNmRed
  have hA1 := trackerRun_rawBlock hN1 (k := 2) (prod := some "_kn") (extras := [.opcode "OP_ADD"])
      (vals' := [.vBigint (kr + Ec.curveN), .vBigint (Secp256k1.pointY pt), .vBigint (Secp256k1.pointX pt)])
      (by have hL := hN1.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?, kr])
  have hNmA1 := trackerRun_nm_rawBlock hA1 hNmN1; dsimp at hNmA1
  have hN2 := trackerRun_pushInt "_n2" Ec.curveN hA1; have hNmN2 := tracker_nm_pushInt "_n2" Ec.curveN hNmA1
  have hA2 := trackerRun_rawBlock hN2 (k := 2) (prod := some "_kn2") (extras := [.opcode "OP_ADD"])
      (vals' := [.vBigint (kr + Ec.curveN + Ec.curveN), .vBigint (Secp256k1.pointY pt), .vBigint (Secp256k1.pointX pt)])
      (by have hL := hN2.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have hNmA2 := trackerRun_nm_rawBlock hA2 hNmN2; dsimp at hNmA2
  have hN3 := trackerRun_pushInt "_n3" Ec.curveN hA2; have hNmN3 := tracker_nm_pushInt "_n3" Ec.curveN hNmA2
  have hA3 := trackerRun_rawBlock hN3 (k := 2) (prod := some "_kn3") (extras := [.opcode "OP_ADD"])
      (vals' := [.vBigint (kr + Ec.curveN + Ec.curveN + Ec.curveN), .vBigint (Secp256k1.pointY pt), .vBigint (Secp256k1.pointX pt)])
      (by have hL := hN3.1; simp at hL ⊢; omega)
      (by simp [runOps, stepNonIf, runOpcode, liftIntBinNum, popN, StackState.pop?, StackState.push, asNum?, asInt?])
  have hNmA3 := trackerRun_nm_rawBlock hA3 hNmN3; dsimp at hNmA3
  have hRk := trackerRun_rename "_k" hA3; have hNmRk := tracker_nm_rename "_k" hNmA3
  -- Init accumulator (jx, jy, jz) = (ax, ay, 1)
  have ⟨hJx, hNmJx⟩ := trackerRun_copyToTop (name := "ax") (newName := "jx") (v := .vBigint (Secp256k1.pointX pt)) hRk (by rw [hNmRk]; rfl); rw [hNmRk] at hNmJx
  have ⟨hJy, hNmJy⟩ := trackerRun_copyToTop (name := "ay") (newName := "jy") (v := .vBigint (Secp256k1.pointY pt)) hJx (by rw [hNmJx]; rfl); rw [hNmJx] at hNmJy
  have hJz := trackerRun_pushInt "jz" 1 hJy; have hNmJz := tracker_nm_pushInt "jz" 1 hNmJy
  -- 257 iterations (abstract loop result before jacobianToAffine so kernel never reduces 257 iterations!)
  have hKNonNeg : 0 ≤ kr + Ec.curveN + Ec.curveN + Ec.curveN := by
    have hKr : 0 ≤ kr := Int.emod_nonneg _ (by decide)
    have hCn : 0 < Ec.curveN := by decide
    omega
  have hLoopPair := trackerRun_ecMulIterLoop 256 _ s rest
    (Secp256k1.pointX pt) (Secp256k1.pointY pt) 1 (kr + Ec.curveN + Ec.curveN + Ec.curveN)
    (Secp256k1.pointY pt) (Secp256k1.pointX pt) hKNonNeg hJz hNmJz
  rw [curveN_eq] at hLoopPair
  generalize Secp256k1.ecMulIterLoopSpec (kr + Secp256k1.CURVE_N + Secp256k1.CURVE_N + Secp256k1.CURVE_N)
    (Secp256k1.pointX pt) (Secp256k1.pointY pt) 256 (Secp256k1.pointX pt, Secp256k1.pointY pt, 1) = jFin at hLoopPair ⊢
  rcases jFin with ⟨fx, fy, fz⟩
  dsimp only at hLoopPair ⊢
  obtain ⟨hLoop, hNmLoop⟩ := hLoopPair
  -- Jacobian to Affine
  have ⟨hAff, hNmAff⟩ := trackerRun_jacobianToAffine hLoop hNmLoop (rxName := "_rx") (ryName := "_ry") ⟨by decide, by decide⟩
  -- Cleanup ax, ay, _k
  have ⟨hT1, hNm1⟩ := trackerRun_toTop hAff (name := "ax") (d := 4) (by rw [hNmAff]; rfl) rfl
  rw [hNmAff] at hNm1; dsimp at hT1 hNm1
  have hD1 := trackerRun_drop hT1; have hNmD1 := tracker_nm_drop hNm1
  have ⟨hT2, hNm2⟩ := trackerRun_toTop hD1 (name := "ay") (d := 3) (by rw [hNmD1]; rfl) rfl
  rw [hNmD1] at hNm2; dsimp at hT2 hNm2
  have hD2 := trackerRun_drop hT2; have hNmD2 := tracker_nm_drop hNm2
  have ⟨hT3, hNm3⟩ := trackerRun_toTop hD2 (name := "_k") (d := 2) (by rw [hNmD2]; rfl) rfl
  rw [hNmD2] at hNm3; dsimp at hT3 hNm3
  have hD3 := trackerRun_drop hT3; have hNmD3 := tracker_nm_drop hNm3
  -- Compose result
  unfold Secp256k1.jacobianToAffine at hD3 ⊢
  dsimp only at hD3 ⊢
  let zinv := Secp256k1.fieldInv fz
  let zinv2 := Secp256k1.fieldMul zinv zinv
  let zinv3 := Secp256k1.fieldMul zinv zinv2
  let rx := Secp256k1.fieldMul fx zinv2
  let ry := Secp256k1.fieldMul fy zinv3
  have ⟨hRxLo, hRxHi⟩ := fieldMod_bounds (fx * zinv2)
  have ⟨hRyLo, hRyHi⟩ := fieldMod_bounds (fy * zinv3)
  have hRxAbs : rx.natAbs < 2 ^ 263 := by change (Secp256k1.fieldMod _).natAbs < 2 ^ 263; unfold Secp256k1.FIELD_P at hRxHi; omega
  have hRyAbs : ry.natAbs < 2 ^ 263 := by change (Secp256k1.fieldMod _).natAbs < 2 ^ 263; unfold Secp256k1.FIELD_P at hRyHi; omega
  have ⟨hComp, _⟩ := trackerRun_composePoint hRxAbs hRyAbs (by decide) hD3
    (xName := "_rx") (yName := "_ry") (resultName := "_result")
    (dx := 1) (dy := 1) (by rw [hNmD3]; rfl) rfl (by rw [hNmD3]; rfl) rfl (by omega)
  rw [be32OfNat_eq_intToBE32 rx hRxLo hRxHi, be32OfNat_eq_intToBE32 ry hRyLo hRyHi] at hComp
  exact hComp.2

theorem runOps_emitEcMul_sim (s : StackState) (pt : ByteArray) (k : Int) (rest : List Value)
    (hStk : s.stack = .vBigint k :: .vBytes pt :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "ecMul" [.vBytes pt, .vBigint k] = .ok (some v) ∧
      runOps Ec.emitEcMul s = .ok { s with stack := v :: rest } ∧
      valMatchesType v .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "ecMul" [.vBytes pt, .vBigint k] = .error e1 ∧
      runOps Ec.emitEcMul s = .error e2) := by
  by_cases hVal : Secp256k1.ecMulValid pt = true
  · left
    refine ⟨.vBytes (ANF.Eval.Crypto.ecMul pt k), ?_, emitEcMul_runOps_eq s pt k rest hVal hStk, trivial⟩
    simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hVal]; rfl
  · right
    have hBad : Secp256k1.ecMulValid pt = false := Bool.eq_false_iff.mpr hVal
    refine ⟨.assertFailed, .assertFailed, ?_, ?_⟩
    · simp [ANF.Eval.callBuiltin?, ANF.Eval.Value.asBytes?, hBad]
    · unfold Ec.emitEcMul
      rw [Stack.Eval.runOps_append, runOps_emitPointGate_abort s pt k rest hBad hStk]

theorem genPointBytes_eq :
    Ec.genPointBytes = Secp256k1.makePoint Secp256k1.GEN_X Secp256k1.GEN_Y := by
  decide +kernel

theorem genPointBytes_size : Ec.genPointBytes.size = 64 := by
  decide +kernel

theorem genPointBytes_ecMulValid : Secp256k1.ecMulValid Ec.genPointBytes = true := by
  decide +kernel

/-- Zero-axiom replacement for the retired `Crypto.Spec.emitEcMulGen_runOps_eq` axiom. -/
theorem emitEcMulGen_runOps_eq (s : StackState) (k : Int) (rest : List Value)
    (hStk : s.stack = .vBigint k :: rest) :
    runOps Ec.emitEcMulGen s =
      .ok { s with stack := .vBytes (ANF.Eval.Crypto.ecMulGen k) :: rest } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  unfold Ec.emitEcMulGen
  rw [Stack.Eval.runOps_append]
  have hPre :
      runOps [.push (.bytes Ec.genPointBytes), .swap]
        { stack := .vBigint k :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      .ok { stack := .vBigint k :: .vBytes Ec.genPointBytes :: rest,
            altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp [runOps, stepNonIf, StackState.push, applySwap]
  rw [hPre]; simp only []
  rw [emitEcMul_runOps_eq _ Ec.genPointBytes k rest genPointBytes_ecMulValid rfl, genPointBytes_eq]
  rfl

theorem runOps_emitEcMulGen_sim (s : StackState) (k : Int) (rest : List Value)
    (hStk : s.stack = .vBigint k :: rest) :
    (∃ v, ANF.Eval.callBuiltin? "ecMulGen" [.vBigint k] = .ok (some v) ∧
      runOps Ec.emitEcMulGen s = .ok { s with stack := v :: rest } ∧
      valMatchesType v .tBytes) ∨
    (∃ e1 e2, ANF.Eval.callBuiltin? "ecMulGen" [.vBigint k] = .error e1 ∧
      runOps Ec.emitEcMulGen s = .error e2) := by
  left
  refine ⟨.vBytes (ANF.Eval.Crypto.ecMulGen k), ?_, emitEcMulGen_runOps_eq s k rest hStk, trivial⟩
  simp [ANF.Eval.callBuiltin?]; rfl

/-! ## 7. `noFlatIfTokens` for All 10 secp256k1 Bodies -/

private theorem noFlatIfTokens_emitReverse32Loop : ∀ n, noFlatIfTokens (emitReverse32Loop n) = true
  | 0 => by simp [emitReverse32Loop, noFlatIfTokens]
  | n + 1 => by
      simp [emitReverse32Loop, emitReverse32Step,
        noFlatIfTokens_emitReverse32Loop n, noFlatIfTokens]

private theorem noFlatIfTokens_emitReverse32Ops : noFlatIfTokens emitReverse32Ops = true := by
  simp [emitReverse32Ops, noFlatIfTokens_append, noFlatIfTokens_emitReverse32Loop, noFlatIfTokens]

private theorem noFlatIfTokens_fieldMod {t : Tracker} (a r : String) (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.fieldMod t a r).ops.toList = true := by
  unfold Ec.fieldMod Ec.pushFieldP
  exact noFlatIfTokens_rawBlock _ _ _ (noFlatIfTokens_pushInt _ _ (noFlatIfTokens_toTop _ h))
    (by simp [fieldModOps, noFlatIfTokens])

private theorem noFlatIfTokens_fieldAdd {t : Tracker} (a b r : String) (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.fieldAdd t a b r).ops.toList = true :=
  noFlatIfTokens_fieldMod _ _ (noFlatIfTokens_rawBlock _ _ _ (noFlatIfTokens_toTop _ (noFlatIfTokens_toTop _ h)) (by simp [noFlatIfTokens]))

private theorem noFlatIfTokens_fieldSub {t : Tracker} (a b r : String) (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.fieldSub t a b r).ops.toList = true :=
  noFlatIfTokens_fieldMod _ _ (noFlatIfTokens_rawBlock _ _ _ (noFlatIfTokens_toTop _ (noFlatIfTokens_toTop _ h)) (by simp [noFlatIfTokens]))

private theorem noFlatIfTokens_fieldMul {t : Tracker} (a b r : String) (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.fieldMul t a b r).ops.toList = true :=
  noFlatIfTokens_fieldMod _ _ (noFlatIfTokens_rawBlock _ _ _ (noFlatIfTokens_toTop _ (noFlatIfTokens_toTop _ h)) (by simp [noFlatIfTokens]))

private theorem noFlatIfTokens_fieldMulConst {t : Tracker} (a : String) (c : Int) (r : String)
    (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.fieldMulConst t a c r).ops.toList = true := by
  unfold Ec.fieldMulConst
  exact noFlatIfTokens_fieldMod _ _ (noFlatIfTokens_rawBlock _ _ _ (noFlatIfTokens_toTop _ h) (by split <;> simp [noFlatIfTokens]))

private theorem noFlatIfTokens_fieldSqr {t : Tracker} (a r : String) (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.fieldSqr t a r).ops.toList = true :=
  noFlatIfTokens_fieldMul _ _ _ (noFlatIfTokens_copyToTop _ _ h)

private theorem noFlatIfTokens_fieldInvHighLoop :
    ∀ n t a, noFlatIfTokens t.ops.toList = true → noFlatIfTokens (Ec.fieldInvHighLoop n t a).ops.toList = true
  | 0, _, _, h => h
  | n + 1, _, _, h =>
      noFlatIfTokens_fieldInvHighLoop n _ _
        (noFlatIfTokens_rename _ (noFlatIfTokens_fieldMul _ _ _ (noFlatIfTokens_copyToTop _ _ (noFlatIfTokens_rename _ (noFlatIfTokens_fieldSqr _ _ h)))))

private theorem noFlatIfTokens_fieldInvLowLoop :
    ∀ n lb t a, noFlatIfTokens t.ops.toList = true → noFlatIfTokens (Ec.fieldInvLowLoop n lb t a).ops.toList = true
  | 0, _, _, _, h => h
  | k + 1, lb, t, a, h => by
      unfold Ec.fieldInvLowLoop
      have h1 := noFlatIfTokens_rename "_inv_r" (noFlatIfTokens_fieldSqr "_inv_r" "_inv_r2" h)
      apply noFlatIfTokens_fieldInvLowLoop k lb _ a
      split
      · exact noFlatIfTokens_rename _ (noFlatIfTokens_fieldMul _ _ _ (noFlatIfTokens_copyToTop _ _ h1))
      · exact h1

private theorem noFlatIfTokens_fieldInv {t : Tracker} (a r : String) (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.fieldInv t a r).ops.toList = true := by
  unfold Ec.fieldInv
  exact noFlatIfTokens_rename _ (noFlatIfTokens_toTop _ (noFlatIfTokens_drop (noFlatIfTokens_toTop _
    (noFlatIfTokens_fieldInvLowLoop 32 _ _ _ (noFlatIfTokens_rename _ (noFlatIfTokens_fieldSqr _ _
      (noFlatIfTokens_fieldInvHighLoop 222 _ _ (noFlatIfTokens_copyToTop _ _ h))))))))

private theorem noFlatIfTokens_emitPointLenVerify (w : Nat) :
    noFlatIfTokens (Ec.emitPointLenVerify w) = true := by
  simp [Ec.emitPointLenVerify, noFlatIfTokens]

private theorem noFlatIfTokens_emitFieldElementVerify :
    noFlatIfTokens Ec.emitFieldElementVerify = true := by
  simp [Ec.emitFieldElementVerify, noFlatIfTokens]

private theorem noFlatIfTokens_emitPointLengthGate {t : Tracker} (name : String) (want : Nat) (flagName : String)
    (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.emitPointLengthGate t name want flagName).ops.toList = true := by
  unfold Ec.emitPointLengthGate
  exact noFlatIfTokens_rawBlock _ _ _ (noFlatIfTokens_toTop _ h) (by simp [noFlatIfTokens])

private theorem noFlatIfTokens_emitCoordCanonVerify {t : Tracker} (x y : String)
    (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.emitCoordCanonVerify t x y).ops.toList = true := by
  unfold Ec.emitCoordCanonVerify Ec.pushFieldP; dsimp only
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_pushInt; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_pushInt; apply noFlatIfTokens_copyToTop
  exact h

private theorem noFlatIfTokens_emitScalarReduce {t : Tracker} (k r : String)
    (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.emitScalarReduce t k r).ops.toList = true := by
  unfold Ec.emitScalarReduce
  exact noFlatIfTokens_rawBlock _ _ _ (noFlatIfTokens_pushInt "_n_red" Ec.curveN h)
    (by simp [fieldModOps, noFlatIfTokens])

private theorem noFlatIfTokens_decomposePoint {t : Tracker} (p x y : String) (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.decomposePoint t p x y).ops.toList = true := by
  unfold Ec.decomposePoint
  have hConv : noFlatIfTokens (emitReverse32Ops ++ [.push (.bytes (ByteArray.mk #[0x00])), .opcode "OP_CAT", .opcode "OP_BIN2NUM"]) = true := by
    simp [noFlatIfTokens_append, noFlatIfTokens_emitReverse32Ops, noFlatIfTokens]
  exact noFlatIfTokens_swap (noFlatIfTokens_rawBlock _ _ _ (noFlatIfTokens_toTop _
    (noFlatIfTokens_rawBlock _ _ _ (noFlatIfTokens_rawBlock _ _ _ (noFlatIfTokens_toTop _ h)
      (by simp [Ec.emitPointLenVerify, noFlatIfTokens])) hConv)) hConv)

private theorem noFlatIfTokens_composePoint {t : Tracker} (x y r : String) (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.composePoint t x y r).ops.toList = true := by
  unfold Ec.composePoint
  have hConv : noFlatIfTokens ([.push (.bigint 33), .opcode "OP_NUM2BIN", .push (.bigint 32), .opcode "OP_SPLIT", .drop] ++ emitReverse32Ops) = true := by
    simp [noFlatIfTokens_emitReverse32Ops, noFlatIfTokens]
  exact noFlatIfTokens_rawBlock _ _ _ (noFlatIfTokens_toTop _ (noFlatIfTokens_toTop _
    (noFlatIfTokens_rawBlock _ _ _ (noFlatIfTokens_toTop _ (noFlatIfTokens_rawBlock _ _ _ (noFlatIfTokens_toTop _ h) hConv)) hConv)))
    (by simp [noFlatIfTokens])

private theorem noFlatIfTokens_emitAffineInfinitySelect {t : Tracker} (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.emitAffineInfinitySelect t).ops.toList = true := by
  unfold Ec.emitAffineInfinitySelect; dsimp only
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_pushInt; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_pushInt; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_pushInt; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_pushInt; apply noFlatIfTokens_copyToTop
  exact h

private theorem noFlatIfTokens_affineAdd {t : Tracker} (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.affineAdd t).ops.toList = true := by
  unfold Ec.affineAdd; dsimp only
  apply noFlatIfTokens_emitAffineInfinitySelect
  apply noFlatIfTokens_fieldSub; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_fieldMul; apply noFlatIfTokens_fieldSub
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_fieldSub; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_fieldSub; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_fieldSqr; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_fieldMul; apply noFlatIfTokens_fieldInv
  apply noFlatIfTokens_fieldAdd; apply noFlatIfTokens_fieldMul
  apply noFlatIfTokens_rename; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_fieldSub; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_fieldAdd; apply noFlatIfTokens_fieldMul
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_fieldSub
  apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_fieldMulConst; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_fieldMulConst; apply noFlatIfTokens_fieldSqr
  apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_fieldSub; apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_fieldSub; apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop
  exact h

private theorem noFlatIfTokens_jacobianDouble {t : Tracker} (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.jacobianDouble t).ops.toList = true := by
  unfold Ec.jacobianDouble; dsimp only
  apply noFlatIfTokens_rename; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rename; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rename; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_drop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_drop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_fieldMulConst; apply noFlatIfTokens_fieldMul
  apply noFlatIfTokens_fieldSub; apply noFlatIfTokens_fieldMul
  apply noFlatIfTokens_fieldSub; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_fieldSub; apply noFlatIfTokens_fieldMulConst
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_fieldSqr
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_fieldMul; apply noFlatIfTokens_pushInt
  apply noFlatIfTokens_fieldSqr; apply noFlatIfTokens_fieldMul
  apply noFlatIfTokens_pushInt; apply noFlatIfTokens_fieldSqr
  apply noFlatIfTokens_fieldMul; apply noFlatIfTokens_pushInt
  apply noFlatIfTokens_fieldMul; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_fieldSqr; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop
  exact h

private theorem noFlatIfTokens_jacobianAddAffineBody {t : Tracker} (keepHR : Bool)
    (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.jacobianAddAffineBody t keepHR).ops.toList = true := by
  unfold Ec.jacobianAddAffineBody; dsimp only
  apply noFlatIfTokens_rename; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rename; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rename; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_fieldMul; apply noFlatIfTokens_fieldSub
  apply noFlatIfTokens_fieldMul; apply noFlatIfTokens_fieldMul
  apply noFlatIfTokens_fieldSub; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_fieldSub; apply noFlatIfTokens_fieldMulConst
  apply noFlatIfTokens_fieldSub; apply noFlatIfTokens_fieldSqr
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_fieldMul
  apply noFlatIfTokens_fieldMul; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_fieldSqr; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_copyToTop
  cases keepHR
  · apply noFlatIfTokens_fieldSub; apply noFlatIfTokens_fieldSub
    apply noFlatIfTokens_fieldMul; apply noFlatIfTokens_copyToTop
    apply noFlatIfTokens_fieldMul; apply noFlatIfTokens_copyToTop
    apply noFlatIfTokens_fieldMul; apply noFlatIfTokens_copyToTop
    apply noFlatIfTokens_fieldSqr
    apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop
    apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop
    exact h
  · apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop
    apply noFlatIfTokens_fieldSub; apply noFlatIfTokens_fieldSub
    apply noFlatIfTokens_fieldMul; apply noFlatIfTokens_copyToTop
    apply noFlatIfTokens_fieldMul; apply noFlatIfTokens_copyToTop
    apply noFlatIfTokens_fieldMul; apply noFlatIfTokens_copyToTop
    apply noFlatIfTokens_fieldSqr
    apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop
    apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop
    exact h

private theorem noFlatIfTokens_buildJacobianAddAffineBody (initNm : Array (Option String)) :
    noFlatIfTokens (Ec.buildJacobianAddAffineBody initNm) = true :=
  noFlatIfTokens_jacobianAddAffineBody false (by simp [noFlatIfTokens])

private theorem noFlatIfTokens_selectCoord {t : Tracker} (a d c r : String)
    (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.selectCoord t a d c r).ops.toList = true := by
  unfold Ec.selectCoord
  exact noFlatIfTokens_fieldAdd _ _ _ (noFlatIfTokens_fieldMul _ _ _ (noFlatIfTokens_fieldSub _ _ _ (noFlatIfTokens_copyToTop _ _ h)))

private theorem noFlatIfTokens_buildJacobianAddOrDoubleBody (initNm : Array (Option String)) :
    noFlatIfTokens (Ec.buildJacobianAddOrDoubleBody initNm) = true := by
  unfold Ec.buildJacobianAddOrDoubleBody; dsimp only
  apply noFlatIfTokens_selectCoord; apply noFlatIfTokens_rename; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_selectCoord; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_selectCoord; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_rename; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rename; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rename; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_jacobianDouble
  apply noFlatIfTokens_rename; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rename; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rename; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rename; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rename; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rename; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_pushInt; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_pushInt; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_jacobianAddAffineBody
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop
  simp [noFlatIfTokens]

private theorem noFlatIfTokens_ecMulIter (bit : Nat) {t : Tracker} (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.ecMulIter t bit).ops.toList = true := by
  unfold Ec.ecMulIter
  dsimp only
  have h1 := noFlatIfTokens_copyToTop "_k" "_k_copy" (noFlatIfTokens_jacobianDouble h)
  have h2 : noFlatIfTokens (if bit = 1 then (Ec.jacobianDouble t |>.copyToTop "_k" "_k_copy").rawBlock 1 (some "_shifted") [.opcode "OP_2DIV"]
      else if bit > 1 then ((Ec.jacobianDouble t |>.copyToTop "_k" "_k_copy").pushInt "_shift" (Int.ofNat bit)).rawBlock 2 (some "_shifted") [.opcode "OP_RSHIFTNUM"]
      else (Ec.jacobianDouble t |>.copyToTop "_k" "_k_copy").rename "_shifted").ops.toList = true := by
    split
    · exact noFlatIfTokens_rawBlock _ _ _ h1 (by simp [noFlatIfTokens])
    · split
      · exact noFlatIfTokens_rawBlock _ _ _ (noFlatIfTokens_pushInt _ _ h1) (by simp [noFlatIfTokens])
      · exact noFlatIfTokens_rename _ h1
  have h3 := noFlatIfTokens_toTop "_bit" (noFlatIfTokens_rawBlock 2 (some "_bit") [.opcode "OP_MOD"] (noFlatIfTokens_pushInt "_two" 2 h2) (by simp [noFlatIfTokens]))
  rw [Array.toList_push, noFlatIfTokens_append, h3]
  by_cases hB0 : bit = 0 <;>
    simp [hB0, noFlatIfTokens, noFlatIfTokens_buildJacobianAddOrDoubleBody, noFlatIfTokens_buildJacobianAddAffineBody]

private theorem noFlatIfTokens_ecMulIterLoop :
    ∀ n t, noFlatIfTokens t.ops.toList = true → noFlatIfTokens (Ec.ecMulIterLoop n t).ops.toList = true
  | 0, _, h => noFlatIfTokens_ecMulIter 0 h
  | n + 1, _, h => noFlatIfTokens_ecMulIterLoop n _ (noFlatIfTokens_ecMulIter (n + 1) h)

private theorem noFlatIfTokens_jacobianToAffine {t : Tracker} (rx ry : String) (h : noFlatIfTokens t.ops.toList = true) :
    noFlatIfTokens (Ec.jacobianToAffine t rx ry).ops.toList = true := by
  unfold Ec.jacobianToAffine
  exact noFlatIfTokens_fieldMul _ _ _ (noFlatIfTokens_fieldMul _ _ _ (noFlatIfTokens_fieldMul _ _ _
    (noFlatIfTokens_copyToTop _ _ (noFlatIfTokens_fieldSqr _ _ (noFlatIfTokens_copyToTop _ _ (noFlatIfTokens_fieldInv _ _ h))))))

theorem noFlatIfTokens_emitEcModReduce : noFlatIfTokens Ec.emitEcModReduce = true := by
  simp [Ec.emitEcModReduce, noFlatIfTokens]

theorem noFlatIfTokens_emitPointCanonVerify : noFlatIfTokens Ec.emitPointCanonVerify = true := by
  unfold Ec.emitPointCanonVerify
  have h := noFlatIfTokens_copyToTop "_pt" "_pcv" (noFlatIfTokens_init [some "_pt"])
  have h := noFlatIfTokens_decomposePoint "_pcv" "_pcv_x" "_pcv_y" h
  have h := noFlatIfTokens_emitCoordCanonVerify "_pcv_x" "_pcv_y" h
  exact noFlatIfTokens_drop (noFlatIfTokens_drop h)

theorem noFlatIfTokens_emitEcPointX : noFlatIfTokens Ec.emitEcPointX = true := by
  unfold Ec.emitEcPointX
  have h := noFlatIfTokens_decomposePoint "_pt" "_x" "_y" (noFlatIfTokens_init [some "_pt"])
  have h := noFlatIfTokens_emitCoordCanonVerify "_x" "_y" h
  exact noFlatIfTokens_drop h

theorem noFlatIfTokens_emitEcPointY : noFlatIfTokens Ec.emitEcPointY = true := by
  unfold Ec.emitEcPointY
  have h := noFlatIfTokens_decomposePoint "_pt" "_x" "_y" (noFlatIfTokens_init [some "_pt"])
  have h := noFlatIfTokens_emitCoordCanonVerify "_x" "_y" h
  exact noFlatIfTokens_drop (noFlatIfTokens_swap h)

theorem noFlatIfTokens_emitEcEncodeCompressed : noFlatIfTokens Ec.emitEcEncodeCompressed = true := by
  unfold Ec.emitEcEncodeCompressed
  rw [noFlatIfTokens_append, noFlatIfTokens_emitPointCanonVerify]
  simp [noFlatIfTokens]

theorem noFlatIfTokens_emitEcMakePoint : noFlatIfTokens Ec.emitEcMakePoint = true := by
  simp [Ec.emitEcMakePoint, Ec.emitFieldElementVerify, noFlatIfTokens_append, noFlatIfTokens_emitReverse32Ops, noFlatIfTokens]

theorem noFlatIfTokens_emitEcNegate : noFlatIfTokens Ec.emitEcNegate = true := by
  unfold Ec.emitEcNegate
  have h := noFlatIfTokens_decomposePoint "_pt" "_nx" "_ny" (noFlatIfTokens_init [some "_pt"])
  have h := noFlatIfTokens_emitCoordCanonVerify "_nx" "_ny" h
  have h := noFlatIfTokens_pushInt "_fp" Ec.fieldP h
  have h := noFlatIfTokens_fieldSub "_fp" "_ny" "_neg_y" h
  exact noFlatIfTokens_composePoint "_nx" "_neg_y" "_result" h

theorem noFlatIfTokens_emitEcOnCurve : noFlatIfTokens Ec.emitEcOnCurve = true := by
  unfold Ec.emitEcOnCurve Ec.pushFieldP; dsimp only
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_fieldAdd; apply noFlatIfTokens_pushInt
  apply noFlatIfTokens_fieldMul; apply noFlatIfTokens_fieldSqr
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_fieldSqr
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_toTop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_pushInt; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_pushInt; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_decomposePoint
  apply noFlatIfTokens_emitPointLengthGate
  exact noFlatIfTokens_init _

theorem noFlatIfTokens_emitEcAdd : noFlatIfTokens Ec.emitEcAdd = true := by
  unfold Ec.emitEcAdd
  have h := noFlatIfTokens_decomposePoint "_pa" "px" "py" (noFlatIfTokens_init [some "_pa", some "_pb"])
  have h := noFlatIfTokens_decomposePoint "_pb" "qx" "qy" h
  have h := noFlatIfTokens_emitCoordCanonVerify "px" "py" h
  have h := noFlatIfTokens_emitCoordCanonVerify "qx" "qy" h
  have h := noFlatIfTokens_affineAdd h
  exact noFlatIfTokens_composePoint "rx" "ry" "_result" h

theorem noFlatIfTokens_emitEcMul : noFlatIfTokens Ec.emitEcMul = true := by
  unfold Ec.emitEcMul Ec.emitPointGate Ec.ecMulAllBits; dsimp only
  rw [noFlatIfTokens_append, noFlatIfTokens_append, noFlatIfTokens_append]
  have hGate1 : noFlatIfTokens [.over, .push (.bytes (ByteArray.mk (Array.replicate (32 * 2) 0))), .opcode "OP_EQUAL", .pickStruct 2] = true := by
    simp [noFlatIfTokens]
  have hGate2 : noFlatIfTokens [.opcode "OP_BOOLOR", .opcode "OP_VERIFY"] = true := by
    simp [noFlatIfTokens]
  rw [hGate1, noFlatIfTokens_emitEcOnCurve, hGate2]
  simp only [Bool.true_and]
  apply noFlatIfTokens_composePoint
  apply noFlatIfTokens_drop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_drop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_drop; apply noFlatIfTokens_toTop
  apply noFlatIfTokens_jacobianToAffine
  apply noFlatIfTokens_ecMulIterLoop
  apply noFlatIfTokens_pushInt
  apply noFlatIfTokens_copyToTop; apply noFlatIfTokens_copyToTop
  apply noFlatIfTokens_rename
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_pushInt
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_pushInt
  apply noFlatIfTokens_rawBlock _ _ _ _ (by simp [noFlatIfTokens])
  apply noFlatIfTokens_pushInt
  apply noFlatIfTokens_emitScalarReduce
  apply noFlatIfTokens_toTop
  apply noFlatIfTokens_decomposePoint
  exact noFlatIfTokens_init _

theorem noFlatIfTokens_emitEcMulGen : noFlatIfTokens Ec.emitEcMulGen = true := by
  simp [Ec.emitEcMulGen, noFlatIfTokens_emitEcMul, noFlatIfTokens]

end EcProof
end CompSim
end RunarVerification.Stack
