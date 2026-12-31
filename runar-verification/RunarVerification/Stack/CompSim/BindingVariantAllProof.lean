import RunarVerification.Stack.CompSim.PushTxProof
import RunarVerification.Stack.CompSim.BsvConsensusSemantics
import RunarVerification.Stack.CompSim.BsvConsensusLifting
import RunarVerification.Stack.CompSim.ConcreteSpendWitnesses
import RunarVerification.Stack.BindingVariantGuard
import RunarVerification.AxiomAuditCmd

/-!
# Wave 93: Chronicle `nVersion` Gate & Direct Zero-Axiom Discharge of the 376-Byte `@bindingVariant all` `OP_PUSH_TX` Blob (`BindingVariantAllProof`)

Closes the remaining `@bindingVariant all` execution gap documented in `BindingVariantGuard.lean`:

1. **Chronicle `nVersion` Non-Malleability Gate (`enforceNonMalleability`, `bsvExecFlagsForTxVersion`,
   `ecdsaVerifyDerSecp256k1ForVersion`):**
   - For `txVersion ≤ 1` (or `chronicle = false`): enforces BOTH `BsvExecFlags.nVersion1`
     (`requireMinimalNum = true`, `requireMinimalPush = true`) AND BIP-62 `LOW_S` (`s ≤ CURVE_N / 2`).
   - For `chronicle = true ∧ txVersion > 1` (BSV Chronicle): relaxes `MINIMALDATA` (`BsvExecFlags.nVersion2`)
     and `LOW_S` (accepting all valid `1 ≤ s < CURVE_N` via `ecdsaVerifyDerSecp256k1`).
2. **Universal `nVersion = 1` Rejection Proof (`anySAll_nVersion1_always_rejected`):**
   - For EVERY 32-byte digest `h`, EITHER its MSB is clear (so `reverseBytes h ++ #[0x00]` has a
     redundant trailing zero byte and fails `isMinimalScriptNum` at `OP_1ADD`) OR its MSB is set
     (so `beUnsignedInt h + 1 ≥ 2^255 > CURVE_N / 2`, failing BIP-62 `LOW_S`). Thus `nVersion = 1`
     rejects EVERY spend of the 376-byte `@bindingVariant all` blob.
3. **Exact Wire-Level Correspondence for the 376-Byte `@bindingVariant all` Blob (`pushTxAllOps`):**
   - `compEmittableOpsExt_pushTxAllOps`, `canonOpsExt_pushTxAllOps`, `emitOps_pushTxAllOps_default`,
     and `emitOps_pushTxAllOps_for` proving `Emit.emitOps (pushTxAllOps flag) = Lower.checkPreimageBindingBytesFor flag .all`
     for EVERY direct-pushable sighash flag byte (`0x41`, `0x42`, `0x43`, `0xc1`, ...).
4. **Exact Symbolic Execution & Zero-Axiom `PushTxBindingSoundFor` Discharge (`runOps_pushTxAllOps_eq`,
   `pushTxBindingSoundFor_all_chronicleV2`):**
   - Proves `(encodeMinimalLE (beUnsignedInt h + 1)).size ≤ 33` for every 32-byte digest `h`,
     symbolic execution of `pushTxAllOps flag` to `anySAllDerSig (hash256 pre) flag`, exact
     secp256k1 ECDSA verification under `ecdsaVerifyDerSecp256k1` (`nVersion > 1`), and direct
     construction of `PushTxBindingSoundFor txCtx (Lower.checkPreimageBindingBytesFor flag .all) (pushTxAllOps (pushTxFlagByte flag))`.

Zero compiler axioms, zero `sorry`, zero `native_decide` (`native_decide in TCB: false`).
-/

namespace RunarVerification.Stack
namespace CompSim
namespace BindingVariantAllProof

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Crypto
open RunarVerification.Crypto.Secp256k1
open RunarVerification.Crypto.Secp256k1Ecdsa
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ConsensusHardening
open RunarVerification.Stack.CompSim.BsvConsensusSemantics
open RunarVerification.Stack.CompSim.BsvConsensusLifting
open RunarVerification.Stack.CompSim.Bip143TxDerivation
open RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone
open RunarVerification.Stack.CompSim.ConcreteSpendWitnesses

/-! ## 1. Chronicle `nVersion` Non-Malleability Gate -/

/-- BSV Chronicle non-malleability gate:
- `true` when `chronicle = false` OR `txVersion ≤ 1` (enforces `MINIMALDATA` + BIP-62 `LOW_S`).
- `false` when `chronicle = true ∧ txVersion > 1` (relaxes `MINIMALDATA` + `LOW_S` for Chronicle v2+ txs). -/
def enforceNonMalleability (chronicle : Bool) (txVersion : Int) : Bool :=
  !chronicle || decide (txVersion ≤ 1)

/-- Derive exact `BsvExecFlags` from `(chronicle, txVersion)`. -/
def bsvExecFlagsForTxVersion (chronicle : Bool) (txVersion : Int) : BsvExecFlags :=
  if enforceNonMalleability chronicle txVersion then
    BsvExecFlags.nVersion1
  else
    BsvExecFlags.nVersion2

/-- Strict BIP-62 `LOW_S` secp256k1 DER verifier (enforces `s ≤ CURVE_N / 2` in addition to
`ecdsaVerifySecp256k1`, matching BSV `nVersion = 1` consensus/policy). -/
def ecdsaVerifyDerSecp256k1LowS (derSig pk digest : ByteArray) : Bool :=
  match ecDecompressPubKey pk, parseDerSigRS derSig with
  | some pt, some (r, s) =>
      decide (s ≤ CURVE_N / 2) && ecdsaVerifySecp256k1 r s pt (beUnsignedInt digest)
  | _, _ => false

/-- Transaction-version-aware secp256k1 DER verifier:
- At `nVersion ≤ 1` (or pre-Chronicle): enforces BIP-62 `LOW_S` (`ecdsaVerifyDerSecp256k1LowS`).
- At Chronicle `nVersion > 1`: relaxes `LOW_S` (`ecdsaVerifyDerSecp256k1`, accepting all `1 ≤ s < CURVE_N`). -/
def ecdsaVerifyDerSecp256k1ForVersion (chronicle : Bool) (txVersion : Int)
    (derSig pk digest : ByteArray) : Bool :=
  if enforceNonMalleability chronicle txVersion then
    ecdsaVerifyDerSecp256k1LowS derSig pk digest
  else
    ecdsaVerifyDerSecp256k1 derSig pk digest

theorem bsvExecFlagsForTxVersion_v1 :
    bsvExecFlagsForTxVersion true 1 = BsvExecFlags.nVersion1 := rfl

theorem bsvExecFlagsForTxVersion_chronicleV2 :
    bsvExecFlagsForTxVersion true 2 = BsvExecFlags.nVersion2 := rfl

theorem ecdsaVerifyDerSecp256k1ForVersion_chronicleV2 (derSig pk digest : ByteArray) :
    ecdsaVerifyDerSecp256k1ForVersion true 2 derSig pk digest =
      ecdsaVerifyDerSecp256k1 derSig pk digest := rfl

/-! ## 2. Any-S Unreduced (`@bindingVariant all`) Specification & `nVersion = 1` Rejection -/

/-- Unreduced Any-S scalar `s = beUnsignedInt h + 1` computed by the 376-byte `@bindingVariant all` blob. -/
def anySAllScalar (h : ByteArray) : Int :=
  beUnsignedInt h + 1

/-- Exact DER-encoded Any-S unreduced signature with trailing sighash flag byte `flag`,
matching the bytes constructed on-chain by `Lower.checkPreimageBindingBytesFor _ .all`. -/
def anySAllDerSig (h : ByteArray) (flag : UInt8) : ByteArray :=
  let sBE := reverseBytes (encodeMinimalLE (anySAllScalar h))
  let sWithLen := encodeMinimalLE sBE.size ++ sBE
  let body := anySDerPrefix ++ sWithLen
  let bodyWithLen := encodeMinimalLE body.size ++ body
  ByteArray.mk #[0x30] ++ bodyWithLen ++ ByteArray.mk #[flag]

private theorem byteArray_ext_dataList {a b : ByteArray} (h : a.data.toList = b.data.toList) :
    a = b := by
  cases a; cases b; congr; exact Array.ext' h

private theorem byteArray_append_dataList (a b : ByteArray) :
    (a ++ b).data.toList = a.data.toList ++ b.data.toList := by
  have h := RunarVerification.Crypto.WotsPlusSpec.toList_append a b
  simpa only [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList] using h

private theorem byteArray_extract_dataList (bs : ByteArray) (s e : Nat) :
    (bs.extract s e).data.toList = (bs.data.toList.drop s).take (e - s) := by
  have hData : (bs.extract s e).data = bs.data.extract s (s + (e - s)) := by
    unfold ByteArray.extract ByteArray.copySlice
    change #[].extract 0 0 ++ bs.data.extract s (s + (e - s)) ++ #[].extract _ = _
    simp only [Array.extract_empty, Array.empty_append, Array.append_empty]
  rw [hData, Array.toList_extract]
  unfold List.extract
  rw [Nat.add_sub_cancel_left]

private theorem byteArray_size_eq_length (bs : ByteArray) :
    bs.size = bs.data.toList.length := by
  cases bs with | mk d => simp [ByteArray.size]

private theorem byteArray_size_extract (bs : ByteArray) (s e : Nat) :
    (bs.extract s e).size = min e bs.size - s := by
  rw [byteArray_size_eq_length, byteArray_extract_dataList, List.length_take,
    List.length_drop, ← byteArray_size_eq_length]; omega

private theorem byteArray_extract_full (bs : ByteArray) :
    bs.extract 0 bs.size = bs := by
  apply byteArray_ext_dataList
  rw [byteArray_extract_dataList, List.drop_zero, Nat.sub_zero, byteArray_size_eq_length,
    List.take_length]

private theorem byteArray_extract_empty (bs : ByteArray) (off : Nat) :
    bs.extract off off = ByteArray.empty := by
  apply byteArray_ext_dataList
  rw [byteArray_extract_dataList, Nat.sub_self, List.take_zero]; rfl

private theorem byteArray_extract_extract (bs : ByteArray) (a b c d : Nat)
    (_hab : a + b ≤ bs.size) (hcd : c ≤ d) (hd : d ≤ b) :
    (bs.extract a (a + b)).extract c d = bs.extract (a + c) (a + d) := by
  apply byteArray_ext_dataList
  rw [byteArray_extract_dataList, byteArray_extract_dataList, byteArray_extract_dataList]
  rw [Nat.add_sub_cancel_left, show a + d - (a + c) = d - c by omega]
  rw [List.drop_take, List.take_take, List.drop_drop, Nat.min_eq_left (by omega)]

private theorem beUnsignedInt_nonneg (h : ByteArray) : 0 ≤ beUnsignedInt h := by
  unfold beUnsignedInt decodeMinimalLE
  have hZero : (ByteArray.mk #[0]).toList = [0] := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_append, hZero]
  dsimp only
  rw [List.reverse_append]
  simp only [List.reverse_cons, List.reverse_nil, List.nil_append, List.cons_append]
  have hSign : decide ((0 : UInt8) &&& 128 ≠ 0) = false := by decide
  simp only [hSign, Bool.false_eq_true, ↓reduceIte]
  exact Int.natCast_nonneg _

private theorem decodeBE_fold_bound :
    ∀ (xs : List UInt8) (acc : Nat),
      xs.foldl (fun a b => a * 256 + b.toNat) acc < (acc + 1) * 256 ^ xs.length
  | [], acc => by simp
  | x :: xs, acc => by
      simp only [List.foldl_cons, List.length_cons, Nat.pow_succ]
      have hRec := decodeBE_fold_bound xs (acc * 256 + x.toNat)
      have hx : x.toNat < 256 := x.toNat_lt
      have hLe : acc * 256 + x.toNat + 1 ≤ (acc + 1) * 256 := by omega
      have hMul : (acc * 256 + x.toNat + 1) * 256 ^ xs.length ≤ ((acc + 1) * 256) * 256 ^ xs.length :=
        Nat.mul_le_mul_right _ hLe
      have hAssoc : (acc + 1) * (256 ^ xs.length * 256) = ((acc + 1) * 256) * 256 ^ xs.length := by
        rw [Nat.mul_comm (256 ^ xs.length) 256, Nat.mul_assoc]
      omega

private theorem decodeBE_fold_ge :
    ∀ (xs : List UInt8) (acc : Nat),
      acc * 256 ^ xs.length ≤ xs.foldl (fun a b => a * 256 + b.toNat) acc
  | [], acc => by simp
  | x :: xs, acc => by
      simp only [List.foldl_cons, List.length_cons, Nat.pow_succ]
      have hRec := decodeBE_fold_ge xs (acc * 256 + x.toNat)
      have hMul : (acc * 256) * 256 ^ xs.length ≤ (acc * 256 + x.toNat) * 256 ^ xs.length :=
        Nat.mul_le_mul_right _ (Nat.le_add_right _ _)
      have hAssoc : acc * (256 ^ xs.length * 256) = (acc * 256) * 256 ^ xs.length := by
        rw [Nat.mul_comm (256 ^ xs.length) 256, Nat.mul_assoc]
      omega

private theorem decodeMagnitudeLE_append :
    ∀ (xs ys : List UInt8),
      Stack.decodeMagnitudeLE (xs ++ ys) =
        Stack.decodeMagnitudeLE xs + 256 ^ xs.length * Stack.decodeMagnitudeLE ys
  | [], ys => by simp [Stack.decodeMagnitudeLE]
  | x :: xs, ys => by
      simp only [List.cons_append, Stack.decodeMagnitudeLE, List.length_cons, Nat.pow_succ,
        decodeMagnitudeLE_append xs ys]
      have hMul : 256 * (Stack.decodeMagnitudeLE xs + 256 ^ xs.length * Stack.decodeMagnitudeLE ys) =
          256 * Stack.decodeMagnitudeLE xs + (256 ^ xs.length * 256) * Stack.decodeMagnitudeLE ys := by
        rw [Nat.mul_add, ← Nat.mul_assoc, Nat.mul_comm 256 (256 ^ xs.length)]
      omega

private theorem decodeMagnitudeLE_reverse_eq_foldl :
    ∀ (xs : List UInt8) (acc : Nat),
      xs.foldl (fun a b => a * 256 + b.toNat) acc =
        Stack.decodeMagnitudeLE xs.reverse + acc * 256 ^ xs.length
  | [], acc => by simp [Stack.decodeMagnitudeLE]
  | x :: xs, acc => by
      simp only [List.foldl_cons, List.reverse_cons, List.length_cons, Nat.pow_succ,
        decodeMagnitudeLE_reverse_eq_foldl xs (acc * 256 + x.toNat),
        decodeMagnitudeLE_append xs.reverse [x], Stack.decodeMagnitudeLE, List.length_reverse,
        Nat.mul_zero, Nat.add_zero]
      have h1 : (acc * 256 + x.toNat) * 256 ^ xs.length =
          acc * (256 ^ xs.length * 256) + 256 ^ xs.length * x.toNat := by
        rw [Nat.add_mul, Nat.mul_assoc, Nat.mul_comm 256 (256 ^ xs.length), Nat.mul_comm x.toNat]
      omega

/-- Exact big-endian fold formula for `beUnsignedInt h`. -/
theorem beUnsignedInt_eq_foldl (h : ByteArray) :
    beUnsignedInt h = Int.ofNat (h.toList.foldl (fun a b => a * 256 + b.toNat) 0) := by
  unfold beUnsignedInt decodeMinimalLE
  have hZero : (ByteArray.mk #[0]).toList = [0] := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
  have hRev : (reverseBytes h).toList = h.toList.reverse := by
    simp only [reverseBytes, RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList,
      Array.toList_reverse]
  rw [RunarVerification.Crypto.WotsPlusSpec.toList_append, hZero, hRev]
  dsimp only
  rw [List.reverse_append]
  simp only [List.reverse_cons, List.reverse_nil, List.nil_append, List.cons_append, List.reverse_reverse]
  have hSign : decide ((0 : UInt8) &&& 128 ≠ 0) = false := by decide
  have hMask : (0 : UInt8) &&& 127 = 0 := by decide
  simp only [hSign, Bool.false_eq_true, ↓reduceIte, hMask, Int.ofNat_eq_natCast]
  rw [decodeMagnitudeLE_append h.toList.reverse [0], Stack.decodeMagnitudeLE, Stack.decodeMagnitudeLE]
  have hFold := decodeMagnitudeLE_reverse_eq_foldl h.toList 0
  simp only [Nat.zero_mul, Nat.add_zero] at hFold
  simp [hFold]

/-- For EVERY 32-byte digest `h`, `beUnsignedInt h < 2 ^ 256`. -/
theorem beUnsignedInt_lt_two_pow_256 (h : ByteArray) (hSz : h.size = 32) :
    beUnsignedInt h < (2 ^ 256 : Int) := by
  rw [beUnsignedInt_eq_foldl]
  have hLen : h.toList.length = 32 := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList, ← byteArray_size_eq_length]; exact hSz
  have hB := decodeBE_fold_bound h.toList 0
  rw [hLen, Nat.zero_add, Nat.one_mul] at hB
  have hPow : (256 : Nat) ^ 32 = 2 ^ 256 := by decide
  rw [hPow] at hB
  have hInt : Int.ofNat (h.toList.foldl (fun a b => a * 256 + b.toNat) 0) < Int.ofNat (2 ^ 256) :=
    Int.ofNat_lt.mpr hB
  have hCast : Int.ofNat (2 ^ 256) = (2 ^ 256 : Int) := by decide
  rw [← hCast]; exact hInt

/-- **Wave 93 Theorem 1 (`anySAll_nVersion1_always_rejected`):**
For EVERY 32-byte digest `h`, spending the 376-byte `@bindingVariant all` blob under strict
`nVersion = 1` rules ALWAYS fails one of the two non-malleability checks:
- If `h[0] < 0x80` (MSB clear): `reverseBytes h ++ #[0x00]` is a non-minimal CScriptNum
  (`isMinimalScriptNum = false`), rejected by `OP_1ADD` under `BsvExecFlags.nVersion1.requireMinimalNum = true`.
- If `h[0] ≥ 0x80` (MSB set): `anySAllScalar h = beUnsignedInt h + 1 > CURVE_N / 2`,
  rejected by BIP-62 `LOW_S` under `ecdsaVerifyDerSecp256k1LowS`. -/
theorem anySAll_nVersion1_always_rejected (h : ByteArray) (hSz : h.size = 32) :
    isMinimalScriptNum (reverseBytes h ++ ByteArray.mk #[0]) = false ∨
    anySAllScalar h > CURVE_N / 2 := by
  have hLen : h.toList.length = 32 := by
    rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList, ← byteArray_size_eq_length]; exact hSz
  cases hL : h.toList with
  | nil => rw [hL] at hLen; simp at hLen
  | cons b0 rest =>
      rw [hL, List.length_cons] at hLen
      have hRestLen : rest.length = 31 := by omega
      by_cases hMsb : (b0 &&& 0x80) = 0
      · left
        unfold isMinimalScriptNum isMinimalScriptNumList
        have hZero : (ByteArray.mk #[0]).toList = [0] := by
          rw [RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList]
        have hRev : (reverseBytes h).toList = h.toList.reverse := by
          simp only [reverseBytes, RunarVerification.Crypto.WotsPlusSpec.toList_eq_data_toList,
            Array.toList_reverse]
        rw [RunarVerification.Crypto.WotsPlusSpec.toList_append, hZero, hRev, hL, List.reverse_cons]
        have hNonNil : rest.reverse ++ [b0] ++ [0] ≠ [] := by simp
        cases hEq : (rest.reverse ++ [b0] ++ [0]) with
        | nil => exact absurd hEq hNonNil
        | cons a as =>
            have hRevEq : (a :: as).reverse = 0 :: b0 :: rest := by
              rw [← hEq, List.reverse_append, List.reverse_append]
              simp
            dsimp only
            rw [hRevEq]
            have hB0 : (b0 &&& 0x80 != 0) = false := by simp [hMsb]
            simp [hB0]
      · right
        have hGe128 : b0.toNat ≥ 128 := by
          have hFin : ∀ x : Fin 256, (UInt8.ofNat x.val &&& 0x80) ≠ 0 → x.val ≥ 128 := by decide +kernel
          have hb : UInt8.ofNat b0.toNat = b0 := UInt8.ofNat_toNat
          exact hFin ⟨b0.toNat, b0.toNat_lt⟩ (by simpa [hb] using hMsb)
        unfold anySAllScalar
        rw [beUnsignedInt_eq_foldl, hL]
        simp only [List.foldl_cons, Nat.zero_mul, Nat.zero_add]
        have hGe := decodeBE_fold_ge rest b0.toNat
        rw [hRestLen] at hGe
        have hPow : (128 : Nat) * 256 ^ 31 = 2 ^ 255 := by decide
        have hMul : 128 * 256 ^ 31 ≤ b0.toNat * 256 ^ 31 := Nat.mul_le_mul_right _ hGe128
        have hNatGe : 2 ^ 255 ≤ rest.foldl (fun a b => a * 256 + b.toNat) b0.toNat := by omega
        have hIntGe : Int.ofNat (2 ^ 255) ≤ Int.ofNat (rest.foldl (fun a b => a * 256 + b.toNat) b0.toNat) :=
          Int.ofNat_le.mpr hNatGe
        have hHalf : CURVE_N / 2 < Int.ofNat (2 ^ 255) := by decide
        omega

/-! ## 3. Exact 376-Byte `@bindingVariant all` Op Sequence & Wire-Level Proofs -/

/-- Stage 3 for `@bindingVariant all`: `[push #[0], OP_CAT, OP_1ADD]` (4 bytes: `01 00 7e 8b`).
Omits `OP_BIN2NUM` and `pushTxLowSReduceOps` (saving 46 bytes, requires Chronicle `nVersion > 1`). -/
def pushTxAllToZPlus1Ops : List StackOp :=
  [.push (.bytes (ByteArray.mk #[0])), .opcode "OP_CAT", .opcode "OP_1ADD"]

/-- Fixed 338-byte prefix of the 376-byte `@bindingVariant all` blob (everything before `01 <flag>`). -/
def pushTxAllPrefixOps : List StackOp :=
  pushTxHashOps ++
  pushTxSplit1Ops 31 ++
  pushTxSwapCatOps 31 ++
  pushTxAllToZPlus1Ops ++
  pushTxMinSplitOps 32 ++
  pushTxSwapCatOps 32 ++
  pushTxDerPreFlagOps

/-- Exact 376-byte `StackOp` sequence matching `Lower.checkPreimageBindingBytesFor (some flag) .all`. -/
def pushTxAllOps (flag : UInt8) : List StackOp :=
  pushTxAllPrefixOps ++ [.push (.bytes (ByteArray.mk #[flag]))] ++ pushTxDerPostFlagOps

private theorem emitOps_append_all : ∀ (xs ys : List StackOp),
    Emit.emitOps (xs ++ ys) = Emit.emitOps xs ++ Emit.emitOps ys
  | [], _ => by simp [Emit.emitOps]
  | op :: rest, ys => by
      simp only [List.cons_append, Emit.emitOps, emitOps_append_all rest ys, ByteArray.append_assoc]

private theorem compEmittableOpsExt_append_all : ∀ (xs ys : List StackOp),
    compEmittableOpsExt xs = true → compEmittableOpsExt ys = true →
    compEmittableOpsExt (xs ++ ys) = true
  | [], _, _, hy => hy
  | op :: rest, ys, hx, hy => by
      simp only [List.cons_append, compEmittableOpsExt, Bool.and_eq_true] at hx ⊢
      exact ⟨hx.1, compEmittableOpsExt_append_all rest ys hx.2 hy⟩

private theorem canonOpsExtFixed_append_all : ∀ (xs ys : List StackOp),
    canonOpsExtFixed (xs ++ ys) = (canonOpsExtFixed xs && canonOpsExtFixed ys)
  | [], ys => by simp [canonOpsExtFixed]
  | op :: rest, ys => by
      simp only [List.cons_append, canonOpsExtFixed, canonOpsExtFixed_append_all rest ys,
        Bool.and_assoc]

set_option maxRecDepth 8192 in
private theorem compEmittableOpsExt_pushTxAllPrefix :
    compEmittableOpsExt pushTxAllPrefixOps = true := by decide

private theorem compEmittableOpsExt_pushTxPostFlag_all :
    compEmittableOpsExt pushTxDerPostFlagOps = true := by decide

set_option maxRecDepth 8192 in
private theorem canonOpsExtFixed_pushTxAllPrefix :
    canonOpsExtFixed pushTxAllPrefixOps = true := by decide

private theorem canonOpsExtFixed_pushTxPostFlag_all :
    canonOpsExtFixed pushTxDerPostFlagOps = true := by decide

private theorem compEmittableOpExt_pushByte1_all (b : UInt8) :
    compEmittableOpExt (.push (.bytes (ByteArray.mk #[b]))) = true := by
  simp only [compEmittableOpExt, compEmittablePushValExt]
  have hSz : (ByteArray.mk #[b]).size = 1 := rfl
  rw [hSz]; decide

private theorem canonOpExtFixed_pushByte1_all (b : UInt8) (hb : validPushTxFlagByte b) :
    canonOpExtFixed (.push (.bytes (ByteArray.mk #[b]))) = true := by
  have hGet : (ByteArray.mk #[b]).get! 0 = b := rfl
  have hSz : (ByteArray.mk #[b]).size = 1 := rfl
  simp only [canonOpExtFixed, hSz, hGet, decide_eq_true_eq]
  unfold validPushTxFlagByte at hb
  exact ⟨by omega, Or.inr ⟨by omega, hb.2⟩⟩

theorem compEmittableOpsExt_pushTxAllOps (flag : UInt8) :
    compEmittableOpsExt (pushTxAllOps flag) = true := by
  unfold pushTxAllOps
  refine compEmittableOpsExt_append_all _ _
    (compEmittableOpsExt_append_all _ _ compEmittableOpsExt_pushTxAllPrefix ?_)
    compEmittableOpsExt_pushTxPostFlag_all
  simp [compEmittableOpsExt, compEmittableOpExt_pushByte1_all flag]

theorem canonOpsExt_pushTxAllOps (flag : UInt8) (hf : validPushTxFlagByte flag) :
    canonOpsExt (pushTxAllOps flag) = pushTxAllOps flag := by
  apply canonOpsExt_eq_self_of_fixed
  unfold pushTxAllOps
  rw [canonOpsExtFixed_append_all, canonOpsExtFixed_append_all,
    canonOpsExtFixed_pushTxAllPrefix, canonOpsExtFixed_pushTxPostFlag_all]
  simp [canonOpsExtFixed, canonOpExtFixed_pushByte1_all flag hf]

private theorem emitOps_pushByte1_all (b : UInt8) (hb : validPushTxFlagByte b) :
    (Emit.emitOps [.push (.bytes (ByteArray.mk #[b]))]).data.toList = [0x01, b] := by
  simp only [Emit.emitOps, Emit.emitStackOp, ByteArray.append_empty, Emit.encodePushVal,
    Emit.encodePushBytes]
  have hSz : (ByteArray.mk #[b]).size = 1 := rfl
  have hGet : (ByteArray.mk #[b]).get! 0 = b := rfl
  have hNotSmall : ¬ (1 ≤ b.toNat ∧ b.toNat ≤ 16) := by
    rcases hb.1 with h0 | h16 <;> omega
  have hNe81 : ¬ (b = 0x81) := hb.2
  rw [hSz]
  simp only [show ¬ ((1 : Nat) = 0) by omega, ↓reduceIte, hGet, hNotSmall, hNe81]
  unfold Emit.encodePushData
  rw [hSz]
  simp only [show (1 : Nat) ≤ 75 by omega, ↓reduceIte]
  rfl

private theorem emitOps_pushTxSplit1Ops_dataList_all :
    ∀ k, (Emit.emitOps (pushTxSplit1Ops k)).data.toList = (List.replicate k [0x51, 0x7f]).flatten
  | 0 => rfl
  | k + 1 => by
      have hApp : pushTxSplit1Ops (k + 1) = [.push (.bigint 1), .opcode "OP_SPLIT"] ++ pushTxSplit1Ops k := rfl
      rw [hApp, emitOps_append_all, byteArray_append_dataList, emitOps_pushTxSplit1Ops_dataList_all k]
      have hTwo : (Emit.emitOps [.push (.bigint 1), .opcode "OP_SPLIT"]).data.toList = [0x51, 0x7f] := by decide
      rw [hTwo]; rfl

private theorem emitOps_pushTxSwapCatOps_dataList_all :
    ∀ k, (Emit.emitOps (pushTxSwapCatOps k)).data.toList = (List.replicate k [0x7c, 0x7e]).flatten
  | 0 => rfl
  | k + 1 => by
      have hApp : pushTxSwapCatOps (k + 1) = [.swap, .opcode "OP_CAT"] ++ pushTxSwapCatOps k := rfl
      rw [hApp, emitOps_append_all, byteArray_append_dataList, emitOps_pushTxSwapCatOps_dataList_all k]
      have hTwo : (Emit.emitOps [.swap, .opcode "OP_CAT"]).data.toList = [0x7c, 0x7e] := by decide
      rw [hTwo]; rfl

private theorem emitOps_pushTxMinSplitOps_dataList_all :
    ∀ k, (Emit.emitOps (pushTxMinSplitOps k)).data.toList = (List.replicate k [0x82, 0x92, 0x7f]).flatten
  | 0 => rfl
  | k + 1 => by
      have hApp : pushTxMinSplitOps (k + 1) =
          [.opcode "OP_SIZE", .opcode "OP_0NOTEQUAL", .opcode "OP_SPLIT"] ++ pushTxMinSplitOps k := rfl
      rw [hApp, emitOps_append_all, byteArray_append_dataList, emitOps_pushTxMinSplitOps_dataList_all k]
      have hThree : (Emit.emitOps [.opcode "OP_SIZE", .opcode "OP_0NOTEQUAL", .opcode "OP_SPLIT"]).data.toList =
          [0x82, 0x92, 0x7f] := by decide
      rw [hThree]; rfl

private def pushTxAllPrefixList : List UInt8 :=
  (Emit.emitOps pushTxHashOps).data.toList ++
  (List.replicate 31 [0x51, 0x7f]).flatten ++
  (List.replicate 31 [0x7c, 0x7e]).flatten ++
  (Emit.emitOps pushTxAllToZPlus1Ops).data.toList ++
  (List.replicate 32 [0x82, 0x92, 0x7f]).flatten ++
  (List.replicate 32 [0x7c, 0x7e]).flatten ++
  (Emit.emitOps pushTxDerPreFlagOps).data.toList

private theorem emitOps_pushTxAllPrefix_dataList :
    (Emit.emitOps pushTxAllPrefixOps).data.toList = pushTxAllPrefixList := by
  unfold pushTxAllPrefixOps pushTxAllPrefixList
  simp only [emitOps_append_all, byteArray_append_dataList,
    emitOps_pushTxSplit1Ops_dataList_all, emitOps_pushTxSwapCatOps_dataList_all,
    emitOps_pushTxMinSplitOps_dataList_all, List.append_assoc]

set_option maxRecDepth 8192 in
private theorem checkPreimageBindingAllPrefix_len : pushTxAllPrefixList.length = 338 := by
  decide

set_option maxRecDepth 8192 in
private theorem checkPreimageBindingAllBytes_split :
    Lower.checkPreimageBindingAllBytes.data.toList =
      pushTxAllPrefixList ++ [0x01, 0x41] ++ (Emit.emitOps pushTxDerPostFlagOps).data.toList := by
  decide

/-- **Wave 93 Wire-Exactness Theorem 1 (Default `0x41`):**
`Emit.emitOps (pushTxAllOps 0x41) = Lower.checkPreimageBindingAllBytes` (376 bytes). -/
theorem emitOps_pushTxAllOps_default :
    Emit.emitOps (pushTxAllOps 0x41) = Lower.checkPreimageBindingAllBytes := by
  apply byteArray_ext_dataList
  unfold pushTxAllOps
  rw [emitOps_append_all, emitOps_append_all, byteArray_append_dataList, byteArray_append_dataList,
    emitOps_pushTxAllPrefix_dataList, emitOps_pushByte1_all 0x41 validPushTxFlagByte_default,
    checkPreimageBindingAllBytes_split]

private theorem byteArray_set_dataList_all (bs : ByteArray) (idx : Nat) (b : UInt8) :
    (bs.set! idx b).data.toList = bs.data.toList.set idx b := by
  change (bs.data.setIfInBounds idx b).toList = bs.data.toList.set idx b
  exact Array.toList_setIfInBounds

private theorem list_set_append_right_all {α : Type} :
    ∀ (xs ys : List α) (i : Nat) (v : α),
      xs.length ≤ i → (xs ++ ys).set i v = xs ++ ys.set (i - xs.length) v
  | [], ys, i, v, _ => by simp
  | x :: xs, ys, i, v, hLe => by
      cases i with
      | zero => simp at hLe
      | succ j =>
          simp only [List.length_cons, List.cons_append, List.set_cons_succ,
            Nat.succ_sub_succ_eq_sub]
          rw [list_set_append_right_all xs ys j v (by simp at hLe; omega)]

/-- **Wave 93 Wire-Exactness Theorem 2 (Arbitrary Valid Sighash Flag):**
For EVERY direct-pushable sighash flag `flag` (including `0x41`, `0x42`, `0x43`, `0xc1`),
`Emit.emitOps (pushTxAllOps (pushTxFlagByte flag)) = Lower.checkPreimageBindingBytesFor flag .all`. -/
theorem emitOps_pushTxAllOps_for (flag : Option Nat)
    (hf : validPushTxFlagByte (pushTxFlagByte flag)) :
    Emit.emitOps (pushTxAllOps (pushTxFlagByte flag)) =
      Lower.checkPreimageBindingBytesFor flag .all := by
  cases flag with
  | none => exact emitOps_pushTxAllOps_default
  | some f =>
      apply byteArray_ext_dataList
      simp only [Lower.checkPreimageBindingBytesFor, Lower.checkPreimageBindingAllFlagIndex, pushTxFlagByte]
      rw [byteArray_set_dataList_all, checkPreimageBindingAllBytes_split]
      unfold pushTxAllOps
      rw [emitOps_append_all, emitOps_append_all, byteArray_append_dataList, byteArray_append_dataList,
        emitOps_pushTxAllPrefix_dataList, emitOps_pushByte1_all (UInt8.ofNat f) hf]
      have hLen := checkPreimageBindingAllPrefix_len
      rw [List.append_assoc pushTxAllPrefixList [0x01, 0x41],
        list_set_append_right_all pushTxAllPrefixList _ 339 (UInt8.ofNat f) (by rw [hLen]; omega), hLen]
      simp [List.set, List.append_assoc]

/-! ## 4. Exact Symbolic Execution of `pushTxAllOps` -/

private theorem asBytesNum_vBigint_all (n : Int) :
    asBytesNum? (.vBigint n) = some (encodeMinimalLE n) := by
  by_cases h : n = 0
  · subst h; rfl
  · simp [asBytesNum?, asBytes?, h]

private theorem runOps_pushTxHashOps_all (pre : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes pre :: rest) :
    runOps pushTxHashOps s =
      .ok { s with stack := .vBytes (Crypto.hash256 pre) :: .vBytes pre :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp [pushTxHashOps, runOps, stepNonIf, applyDup, runOpcode, liftBytesNumUnary,
    StackState.pop?, StackState.push]

private theorem runOps_pushTxSplit1Ops_all :
    ∀ (k : Nat) (bs : ByteArray) (off : Nat) (acc : List Value) (s : StackState),
      off + k ≤ bs.size →
      s.stack = .vBytes (bs.extract off bs.size) :: acc →
      runOps (pushTxSplit1Ops k) s =
        .ok { s with
              stack := .vBytes (bs.extract (off + k) bs.size) ::
                (List.ofFn (fun i : Fin k => Value.vBytes (bs.extract (off + k - 1 - i.val) (off + k - i.val))) ++ acc) }
  | 0, bs, off, acc, s, _, hStk => by
      cases s; simp only at hStk; subst hStk
      simp [pushTxSplit1Ops, runOps]
  | k + 1, bs, off, acc, s, hLe, hStk => by
      cases s with | mk stk alt o p pre =>
      simp only at hStk; subst hStk
      have hSz : (bs.extract off bs.size).size = bs.size - off := by
        rw [byteArray_size_extract]; omega
      have hRemNe : bs.size - off ≠ 0 := by omega
      have hStep :
          runOps [.push (.bigint 1), .opcode "OP_SPLIT"]
            { stack := .vBytes (bs.extract off bs.size) :: acc, altstack := alt, outputs := o, props := p, preimage := pre } =
          .ok { stack := .vBytes (bs.extract (off + 1) bs.size) :: .vBytes (bs.extract off (off + 1)) :: acc,
                altstack := alt, outputs := o, props := p, preimage := pre } := by
        have hS0 : runOps [.push (.bigint 1), .opcode "OP_SPLIT"]
            { stack := .vBytes (bs.extract off bs.size) :: acc, altstack := alt, outputs := o, props := p, preimage := pre } =
            .ok { stack := .vBytes ((bs.extract off bs.size).extract 1 (bs.extract off bs.size).size) ::
                    .vBytes ((bs.extract off bs.size).extract 0 1) :: acc,
                  altstack := alt, outputs := o, props := p, preimage := pre } := by
          simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
            asBytesNum?, asBytes?, asNonNegativeNatNum?, asNum?, asInt?, hRemNe]
        have hHead : (bs.extract off bs.size).extract 0 1 = bs.extract off (off + 1) := by
          have h := byteArray_extract_extract bs off (bs.size - off) 0 1 (by omega) (by omega) (by omega)
          simpa [show off + (bs.size - off) = bs.size by omega] using h
        have hTail : (bs.extract off bs.size).extract 1 (bs.extract off bs.size).size = bs.extract (off + 1) bs.size := by
          rw [hSz]
          have h := byteArray_extract_extract bs off (bs.size - off) 1 (bs.size - off) (by omega) (by omega) (Nat.le_refl _)
          simpa [show off + (bs.size - off) = bs.size by omega] using h
        rw [hHead, hTail] at hS0; exact hS0
      have hApp : pushTxSplit1Ops (k + 1) = [.push (.bigint 1), .opcode "OP_SPLIT"] ++ pushTxSplit1Ops k := rfl
      rw [hApp, Stack.Eval.runOps_append, hStep]
      dsimp only
      have ih := runOps_pushTxSplit1Ops_all k bs (off + 1) (.vBytes (bs.extract off (off + 1)) :: acc)
        { stack := .vBytes (bs.extract (off + 1) bs.size) :: .vBytes (bs.extract off (off + 1)) :: acc,
          altstack := alt, outputs := o, props := p, preimage := pre } (by omega) rfl
      rw [ih]
      have hOff : off + 1 + k = off + (k + 1) := by omega
      have hFn :
          List.ofFn (fun i : Fin k => Value.vBytes (bs.extract (off + 1 + k - 1 - i.val) (off + 1 + k - i.val))) ++
            [Value.vBytes (bs.extract off (off + 1))] =
          List.ofFn (fun i : Fin (k + 1) => Value.vBytes (bs.extract (off + (k + 1) - 1 - i.val) (off + (k + 1) - i.val))) := by
        apply List.ext_getElem
        · simp
        · intro i h1 h2
          simp only [List.length_ofFn] at h2
          by_cases hi : i < k
          · rw [List.getElem_append_left (by simp; omega)]
            simp only [List.getElem_ofFn]
            congr 2 <;> omega
          · have heq : i = k := by omega
            subst heq
            rw [List.getElem_append_right (by simp)]
            simp only [List.length_ofFn, Nat.sub_self, List.getElem_cons_zero, List.getElem_ofFn]
            congr 2 <;> omega
      congr 1; congr 1
      have hCons : Value.vBytes (bs.extract off (off + 1)) :: acc = [Value.vBytes (bs.extract off (off + 1))] ++ acc := rfl
      rw [hCons, ← List.append_assoc, hFn, hOff]

private theorem runOps_pushTxSwapCatOps_all :
    ∀ (xs : List ByteArray) (top : ByteArray) (rest : List Value) (s : StackState),
      s.stack = .vBytes top :: (xs.map .vBytes ++ rest) →
      runOps (pushTxSwapCatOps xs.length) s =
        .ok { s with stack := .vBytes (xs.foldl (fun a b => a ++ b) top) :: rest }
  | [], top, rest, s, hStk => by
      cases s; simp only at hStk; subst hStk
      simp [pushTxSwapCatOps, runOps]
  | x :: xs, top, rest, s, hStk => by
      cases s with | mk stk alt o p pre =>
      simp only [List.map_cons, List.cons_append] at hStk; subst hStk
      have hStep : runOps [.swap, .opcode "OP_CAT"]
          { stack := .vBytes top :: .vBytes x :: (xs.map .vBytes ++ rest), altstack := alt, outputs := o, props := p, preimage := pre } =
          .ok { stack := .vBytes (top ++ x) :: (xs.map .vBytes ++ rest), altstack := alt, outputs := o, props := p, preimage := pre } := by
        simp [runOps, stepNonIf, applySwap, runOpcode, liftBytesBin, popN,
          StackState.pop?, StackState.push, asBytesNum?, asBytes?]
      have hApp : pushTxSwapCatOps (x :: xs).length = [.swap, .opcode "OP_CAT"] ++ pushTxSwapCatOps xs.length := rfl
      rw [hApp, Stack.Eval.runOps_append, hStep]
      dsimp only
      exact runOps_pushTxSwapCatOps_all xs (top ++ x) rest _ rfl

private theorem byteArray_extract_one_dataList_all (bs : ByteArray) (i : Nat) (hi : i < bs.data.toList.length) :
    (bs.extract i (i + 1)).data.toList = [bs.data.toList[i]] := by
  rw [byteArray_extract_dataList, Nat.add_sub_cancel_left]
  cases hDrop : bs.data.toList.drop i with
  | nil =>
      have := congrArg List.length hDrop
      simp only [List.length_drop, List.length_nil] at this; omega
  | cons x xs =>
      simp only [List.take_succ_cons, List.take_zero]
      have hGet : (bs.data.toList.drop i)[0]'(by rw [List.length_drop]; omega) = x := by simp [hDrop]
      rw [List.getElem_drop] at hGet; simpa using hGet.symm

private theorem foldl_revBytes_eq_reverseBytes_all (bs : ByteArray) (hPos : 0 < bs.size) :
    (List.ofFn (fun i : Fin (bs.size - 1) => bs.extract (bs.size - 1 - 1 - i.val) (bs.size - 1 - i.val))).foldl
      (fun a b => a ++ b) (bs.extract (bs.size - 1) bs.size) = reverseBytes bs := by
  have hLen : bs.data.toList.length = bs.size := (byteArray_size_eq_length bs).symm
  have hStep : ∀ (m : Nat), m ≤ bs.size - 1 →
      ((List.ofFn (fun i : Fin m => bs.extract (bs.size - 1 - 1 - i.val) (bs.size - 1 - i.val))).foldl
        (fun a b => a ++ b) (bs.extract (bs.size - 1) bs.size)).data.toList =
      (bs.data.toList.drop (bs.size - 1 - m)).reverse := by
    intro m
    induction m with
    | zero =>
        intro _
        simp only [List.ofFn_zero, List.foldl_nil, Nat.sub_zero]
        have hEx : bs.extract (bs.size - 1) bs.size = bs.extract (bs.size - 1) ((bs.size - 1) + 1) := by
          congr 1; omega
        rw [hEx, byteArray_extract_one_dataList_all bs (bs.size - 1) (by omega)]
        cases hDrop : bs.data.toList.drop (bs.size - 1) with
        | nil =>
            have := congrArg List.length hDrop
            simp only [List.length_drop, List.length_nil] at this; omega
        | cons x xs =>
            have hLenDrop := congrArg List.length hDrop
            simp only [List.length_drop, List.length_cons] at hLenDrop
            have hNil : xs = [] := List.eq_nil_of_length_eq_zero (by omega)
            subst hNil
            have hGet : (bs.data.toList.drop (bs.size - 1))[0]'(by rw [List.length_drop]; omega) = x := by simp [hDrop]
            rw [List.getElem_drop] at hGet; simp only [Nat.add_zero] at hGet; simp [hGet]
    | succ m ih =>
        intro hm
        have hSplit :
            List.ofFn (fun i : Fin (m + 1) => bs.extract (bs.size - 1 - 1 - i.val) (bs.size - 1 - i.val)) =
            List.ofFn (fun i : Fin m => bs.extract (bs.size - 1 - 1 - i.val) (bs.size - 1 - i.val)) ++
              [bs.extract (bs.size - 1 - 1 - m) (bs.size - 1 - m)] := by
          apply List.ext_getElem
          · simp
          · intro i h1 h2
            simp only [List.length_ofFn] at h1
            by_cases hLt : i < m
            · rw [List.getElem_append_left (by simp; omega)]; simp only [List.getElem_ofFn]
            · have hi : i = m := by omega
              subst hi
              rw [List.getElem_append_right (by simp)]
              simp only [List.length_ofFn, Nat.sub_self, List.getElem_cons_zero, List.getElem_ofFn]
        rw [hSplit, List.foldl_append]
        simp only [List.foldl_cons, List.foldl_nil]
        rw [byteArray_append_dataList, ih (by omega)]
        have hEx : bs.extract (bs.size - 1 - 1 - m) (bs.size - 1 - m) =
            bs.extract (bs.size - 1 - 1 - m) ((bs.size - 1 - 1 - m) + 1) := by congr 1; omega
        rw [hEx, byteArray_extract_one_dataList_all bs (bs.size - 1 - 1 - m) (by omega)]
        have hDropStep : bs.data.toList.drop (bs.size - 1 - 1 - m) =
            bs.data.toList[bs.size - 1 - 1 - m]'(by omega) :: bs.data.toList.drop (bs.size - 1 - m) := by
          rw [List.drop_eq_getElem_cons (by omega)]; congr 2; omega
        rw [show bs.size - 1 - (m + 1) = bs.size - 1 - 1 - m by omega, hDropStep, List.reverse_cons]
  apply byteArray_ext_dataList
  rw [hStep (bs.size - 1) (Nat.le_refl _), Nat.sub_self, List.drop_zero]
  simp [reverseBytes]

private theorem runOps_pushTxRev32_all (h : ByteArray) (rest : List Value) (s : StackState)
    (hSz : h.size = 32) (hStk : s.stack = .vBytes h :: rest) :
    runOps (pushTxSplit1Ops 31 ++ pushTxSwapCatOps 31) s =
      .ok { s with stack := .vBytes (reverseBytes h) :: rest } := by
  rw [Stack.Eval.runOps_append]
  have hS1 := runOps_pushTxSplit1Ops_all 31 h 0 rest s (by omega) (by rw [byteArray_extract_full]; exact hStk)
  rw [hS1]; dsimp only
  let items := List.ofFn (fun i : Fin 31 => h.extract (31 - 1 - i.val) (31 - i.val))
  have hMap : List.ofFn (fun i : Fin 31 => Value.vBytes (h.extract (0 + 31 - 1 - i.val) (0 + 31 - i.val))) =
      items.map Value.vBytes := by
    apply List.ext_getElem; · simp [items]
    · intro i h1 h2; simp [items]
  have hLen : items.length = 31 := by simp [items]
  rw [show pushTxSwapCatOps 31 = pushTxSwapCatOps items.length by rw [hLen]]
  have hS2 := runOps_pushTxSwapCatOps_all items (h.extract 31 h.size) rest
    { s with stack := .vBytes (h.extract (0 + 31) h.size) ::
        (List.ofFn (fun i : Fin 31 => Value.vBytes (h.extract (0 + 31 - 1 - i.val) (0 + 31 - i.val))) ++ rest) }
    (by simp only [Nat.zero_add, hMap])
  rw [hS2]
  have hFold : items.foldl (fun a b => a ++ b) (h.extract 31 h.size) = reverseBytes h := by
    have hF := foldl_revBytes_eq_reverseBytes_all h (by omega)
    dsimp only [items]
    generalize hSzEq : h.size = n at hSz hF ⊢
    subst hSz; exact hF
  rw [hFold]

private theorem runOps_pushTxAllToZPlus1 (h : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes (reverseBytes h) :: rest) :
    runOps pushTxAllToZPlus1Ops s =
      .ok { s with stack := .vBigint (anySAllScalar h) :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp [pushTxAllToZPlus1Ops, anySAllScalar, beUnsignedInt, runOps, stepNonIf, runOpcode,
    liftBytesBin, liftIntUnary, popN, StackState.pop?, StackState.push,
    asBytesNum?, asBytes?, asNum?]

private def minSplitListAll (bs : ByteArray) (off : Nat) : Nat → List ByteArray
  | 0 => []
  | k + 1 =>
      let step := if bs.size - off ≠ 0 then 1 else 0
      minSplitListAll bs (off + step) k ++ [bs.extract off (off + step)]

private theorem minSplitListAll_length (bs : ByteArray) :
    ∀ k off, (minSplitListAll bs off k).length = k
  | 0, _ => rfl
  | k + 1, off => by simp [minSplitListAll, minSplitListAll_length bs k]

private def minSplitRemOffAll (bs : ByteArray) (off : Nat) : Nat → Nat
  | 0 => off
  | k + 1 =>
      let step := if bs.size - off ≠ 0 then 1 else 0
      minSplitRemOffAll bs (off + step) k

private theorem runOps_pushTxMinSplitOps_bytes_all :
    ∀ (k : Nat) (bs : ByteArray) (off : Nat) (acc : List Value) (s : StackState),
      off ≤ bs.size →
      s.stack = .vBytes (bs.extract off bs.size) :: acc →
      runOps (pushTxMinSplitOps k) s =
        .ok { s with
              stack := .vBytes (bs.extract (minSplitRemOffAll bs off k) bs.size) ::
                ((minSplitListAll bs off k).map Value.vBytes ++ acc) }
  | 0, bs, off, acc, s, _, hStk => by
      cases s; simp only at hStk; subst hStk
      simp [pushTxMinSplitOps, minSplitRemOffAll, minSplitListAll, runOps]
  | k + 1, bs, off, acc, s, hLe, hStk => by
      cases s with | mk stk alt o p pre =>
      simp only at hStk; subst hStk
      have hSz : (bs.extract off bs.size).size = bs.size - off := by
        rw [byteArray_size_extract]; omega
      let step : Nat := if bs.size - off ≠ 0 then 1 else 0
      have hStepLe : step ≤ bs.size - off := by dsimp only [step]; split <;> omega
      have hStepRun : runOps [.opcode "OP_SIZE", .opcode "OP_0NOTEQUAL", .opcode "OP_SPLIT"]
          { stack := .vBytes (bs.extract off bs.size) :: acc, altstack := alt, outputs := o, props := p, preimage := pre } =
          .ok { stack := .vBytes (bs.extract (off + step) bs.size) ::
                  .vBytes (bs.extract off (off + step)) :: acc,
                altstack := alt, outputs := o, props := p, preimage := pre } := by
        have hHead : (bs.extract off bs.size).extract 0 step = bs.extract off (off + step) := by
          have h := byteArray_extract_extract bs off (bs.size - off) 0 step (by omega) (by omega) hStepLe
          simpa [show off + (bs.size - off) = bs.size by omega] using h
        have hTail : (bs.extract off bs.size).extract step (bs.extract off bs.size).size =
            bs.extract (off + step) bs.size := by
          rw [hSz]
          have h := byteArray_extract_extract bs off (bs.size - off) step (bs.size - off) (by omega) hStepLe (Nat.le_refl _)
          simpa [show off + (bs.size - off) = bs.size by omega] using h
        by_cases hRem : bs.size - off ≠ 0
        · have hStep1 : step = 1 := by simp [step, hRem]
          rw [hStep1] at hHead hTail ⊢
          simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
            asBytesNum?, asBytes?, asInt?, asNonNegativeNatNum?, asNum?, hRem, hHead]
          rw [← hSz]; exact hTail
        · have hStep0 : step = 0 := by simp [step, hRem]
          have hRem0 : bs.size - off = 0 := by omega
          have hOffEq : off = bs.size := by omega
          rw [hStep0] at hHead hTail ⊢
          simp [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
            asBytesNum?, asBytes?, asInt?, asNonNegativeNatNum?, asNum?, hRem0]
          rw [hOffEq, byteArray_extract_empty]
      have hApp : pushTxMinSplitOps (k + 1) =
          [.opcode "OP_SIZE", .opcode "OP_0NOTEQUAL", .opcode "OP_SPLIT"] ++ pushTxMinSplitOps k := rfl
      rw [hApp, Stack.Eval.runOps_append, hStepRun]
      dsimp only
      have ih := runOps_pushTxMinSplitOps_bytes_all k bs (off + step) (.vBytes (bs.extract off (off + step)) :: acc)
        { stack := .vBytes (bs.extract (off + step) bs.size) :: .vBytes (bs.extract off (off + step)) :: acc,
          altstack := alt, outputs := o, props := p, preimage := pre } (by omega) rfl
      rw [ih]
      simp [minSplitRemOffAll, minSplitListAll, step, List.map_append, List.append_assoc]

private theorem runOps_pushTxMinSplitOps_bigint_all (k : Nat) (v : Int) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBigint v :: rest) :
    runOps (pushTxMinSplitOps (k + 1)) s =
      runOps (pushTxMinSplitOps (k + 1)) { s with stack := .vBytes (encodeMinimalLE v) :: rest } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hApp : pushTxMinSplitOps (k + 1) =
      [.opcode "OP_SIZE", .opcode "OP_0NOTEQUAL", .opcode "OP_SPLIT"] ++ pushTxMinSplitOps k := rfl
  rw [hApp, Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  have hV : asBytesNum? (.vBigint v) = some (encodeMinimalLE v) := asBytesNum_vBigint_all v
  have hB : asBytesNum? (.vBytes (encodeMinimalLE v)) = some (encodeMinimalLE v) := rfl
  have hFirst :
      runOps [.opcode "OP_SIZE", .opcode "OP_0NOTEQUAL", .opcode "OP_SPLIT"]
        { stack := .vBigint v :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      runOps [.opcode "OP_SIZE", .opcode "OP_0NOTEQUAL", .opcode "OP_SPLIT"]
        { stack := .vBytes (encodeMinimalLE v) :: rest, altstack := alt, outputs := o, props := p, preimage := pre } := by
    simp only [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
      asNum?, asInt?, hV, hB]
  rw [hFirst]

private theorem foldl_minSplitListAll_eq_reverseBytes (bs : ByteArray) :
    ∀ (k off : Nat), off ≤ bs.size → bs.size - off ≤ k + 1 →
      (minSplitListAll bs off k).foldl (fun a b => a ++ b)
        (bs.extract (minSplitRemOffAll bs off k) bs.size) =
      reverseBytes (bs.extract off bs.size)
  | 0, off, hLe, hBound => by
      simp only [minSplitListAll, minSplitRemOffAll, List.foldl_nil]
      apply byteArray_ext_dataList
      simp only [reverseBytes, Array.toList_reverse, byteArray_extract_dataList]
      have hLen : ((bs.data.toList.drop off).take (bs.size - off)).length ≤ 1 := by
        rw [List.length_take, List.length_drop, ← byteArray_size_eq_length]; omega
      cases hL : (bs.data.toList.drop off).take (bs.size - off) with
      | nil => rfl
      | cons x xs =>
          rw [hL, List.length_cons] at hLen
          have hNil : xs = [] := List.eq_nil_of_length_eq_zero (by omega)
          subst hNil; rfl
  | k + 1, off, hLe, hBound => by
      by_cases hRem : bs.size - off ≠ 0
      · rw [minSplitListAll, minSplitRemOffAll, if_pos hRem]
        simp only [List.foldl_append, List.foldl_cons, List.foldl_nil]
        rw [foldl_minSplitListAll_eq_reverseBytes bs k (off + 1) (by omega) (by omega)]
        apply byteArray_ext_dataList
        rw [byteArray_append_dataList]
        simp only [reverseBytes, Array.toList_reverse]
        rw [byteArray_extract_one_dataList_all bs off (by rw [← byteArray_size_eq_length]; omega),
          byteArray_extract_dataList, byteArray_extract_dataList]
        have hDropStep : bs.data.toList.drop off =
            bs.data.toList[off]'(by rw [← byteArray_size_eq_length]; omega) :: bs.data.toList.drop (off + 1) :=
          List.drop_eq_getElem_cons (by rw [← byteArray_size_eq_length]; omega)
        have hSub : bs.size - off = (bs.size - (off + 1)) + 1 := by omega
        rw [hSub, hDropStep, List.take_succ_cons, List.reverse_cons]
      · rw [minSplitListAll, minSplitRemOffAll, if_neg hRem]
        simp only [Nat.add_zero, List.foldl_append, List.foldl_cons, List.foldl_nil]
        rw [foldl_minSplitListAll_eq_reverseBytes bs k off hLe (by omega)]
        rw [byteArray_extract_empty, ByteArray.append_empty]

private theorem absToBytesLE_len_le :
    ∀ (k : Nat) (m : Nat), m < 2 ^ (8 * k) → (Stack.absToBytesLE m).length ≤ k
  | 0, m, hm => by
      have hm0 : m = 0 := by simp at hm; omega
      subst hm0; unfold Stack.absToBytesLE; simp
  | k + 1, m, hm => by
      by_cases hm0 : m = 0
      · subst hm0; unfold Stack.absToBytesLE; simp
      · conv => lhs; unfold Stack.absToBytesLE
        simp only [hm0, ↓reduceDIte, List.length_cons]
        have hSLt : m >>> 8 < 2 ^ (8 * k) := by
          rw [Nat.shiftRight_eq_div_pow]
          have hPow : 2 ^ (8 * (k + 1)) = 2 ^ (8 * k) * 2 ^ 8 := by
            rw [show 8 * (k + 1) = 8 * k + 8 by omega, Nat.pow_add]
          rw [hPow] at hm
          exact Nat.div_lt_of_lt_mul (by omega)
        have hRec := absToBytesLE_len_le k (m >>> 8) hSLt
        omega

/-- For EVERY 32-byte digest `h`, `(encodeMinimalLE (anySAllScalar h)).size ≤ 33`.
(Since `anySAllScalar h = beUnsignedInt h + 1 ≤ 2^256 < 2^263`, the 32-round fan-out
`pushTxMinSplitOps 32 ++ pushTxSwapCatOps 32` is guaranteed to reverse all bytes without loss!) -/
theorem encodeMinimalLE_anySAllScalar_size_le_33 (h : ByteArray) (hSz : h.size = 32) :
    (encodeMinimalLE (anySAllScalar h)).size ≤ 33 := by
  have hLo : 0 ≤ beUnsignedInt h := beUnsignedInt_nonneg h
  have hHi : beUnsignedInt h < (2 ^ 256 : Int) := beUnsignedInt_lt_two_pow_256 h hSz
  let s := anySAllScalar h
  have hsPos : 1 ≤ s := by unfold s anySAllScalar; omega
  have hsNe : s ≠ 0 := by omega
  have hsNotNeg : ¬ (s < 0) := by omega
  -- `s ≤ 2^256`, so either `s < 2^256` (≤ 32 raw bytes, +1 sign ≤ 33)
  -- or `s = 2^256` (`absToBytesLE (2^256)` has 33 bytes with last byte `0x01`, MSB bit 7 = 0, so 33 bytes!).
  by_cases hEq256 : s = (2 ^ 256 : Int)
  · have hVal : (encodeMinimalLE (2 ^ 256 : Int)).data.size ≤ 33 := by decide +kernel
    change (encodeMinimalLE s).size ≤ 33
    rw [hEq256]; exact hVal
  · have hLt32 : s.natAbs < 2 ^ (8 * 32) := by
      have hCast : ((2 ^ (8 * 32) : Nat) : Int) = (2 ^ 256 : Int) := by decide
      have hNatEq : (s.natAbs : Int) = s := Int.natAbs_of_nonneg (by omega)
      unfold s anySAllScalar at hEq256 hNatEq ⊢; omega
    have hLen32 : (Stack.absToBytesLE s.natAbs).length ≤ 32 := absToBytesLE_len_le 32 s.natAbs hLt32
    change (encodeMinimalLE s).size ≤ 33
    unfold encodeMinimalLE
    simp only [hsNe, ↓reduceIte, hsNotNeg]
    cases hRev : (Stack.absToBytesLE s.natAbs).reverse with
    | nil => dsimp only; change (0 : Nat) ≤ 33; omega
    | cons last revBody =>
        dsimp only
        have hLenEq : (Stack.absToBytesLE s.natAbs).length = revBody.length + 1 := by
          have := congrArg List.length hRev
          simp only [List.length_reverse, List.length_cons] at this; exact this
        split
        · change (revBody.reverse ++ [last, 0]).toArray.size ≤ 33
          rw [List.size_toArray]
          simp only [List.length_append, List.length_reverse, List.length_cons, List.length_nil]
          omega
        · change (Stack.absToBytesLE s.natAbs).toArray.size ≤ 33
          rw [List.size_toArray]; omega

private theorem runOps_pushTxMinimalBE32 (v : Int) (rest : List Value) (s : StackState)
    (hSz : (encodeMinimalLE v).size ≤ 33) (hStk : s.stack = .vBigint v :: rest) :
    runOps (pushTxMinSplitOps 32 ++ pushTxSwapCatOps 32) s =
      .ok { s with stack := .vBytes (reverseBytes (encodeMinimalLE v)) :: rest } := by
  let bs := encodeMinimalLE v
  rw [Stack.Eval.runOps_append, runOps_pushTxMinSplitOps_bigint_all 31 v rest s hStk]
  have hS1 := runOps_pushTxMinSplitOps_bytes_all 32 bs 0 rest
    { s with stack := .vBytes bs :: rest } (Nat.zero_le _) (by rw [byteArray_extract_full])
  rw [hS1]; dsimp only
  have hLen : (minSplitListAll bs 0 32).length = 32 := minSplitListAll_length bs 32 0
  rw [show pushTxSwapCatOps 32 = pushTxSwapCatOps (minSplitListAll bs 0 32).length by rw [hLen]]
  have hS2 := runOps_pushTxSwapCatOps_all (minSplitListAll bs 0 32)
    (bs.extract (minSplitRemOffAll bs 0 32) bs.size) rest
    { s with stack := .vBytes (bs.extract (minSplitRemOffAll bs 0 32) bs.size) ::
        ((minSplitListAll bs 0 32).map Value.vBytes ++ rest) } rfl
  rw [hS2]
  have hFold := foldl_minSplitListAll_eq_reverseBytes bs 32 0 (Nat.zero_le _) (by omega)
  rw [byteArray_extract_full] at hFold; rw [hFold]

private theorem runOps_prependLen_all (bs : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes bs :: rest) :
    runOps [.opcode "OP_SIZE", .swap, .opcode "OP_CAT"] s =
      .ok { s with stack := .vBytes (encodeMinimalLE bs.size ++ bs) :: rest } := by
  cases s; simp only at hStk; subst hStk
  have hN : asBytesNum? (.vBigint bs.size) = some (encodeMinimalLE bs.size) := asBytesNum_vBigint_all _
  have hB : asBytesNum? (.vBytes bs) = some bs := rfl
  simp only [runOps, stepNonIf, applySwap, runOpcode, liftBytesBin, popN,
    StackState.pop?, StackState.push, hN, hB]

private theorem runOps_prependConst_all (pfx bs : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes bs :: rest) :
    runOps [.push (.bytes pfx), .swap, .opcode "OP_CAT"] s =
      .ok { s with stack := .vBytes (pfx ++ bs) :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp only [runOps, stepNonIf, applySwap, runOpcode, liftBytesBin, popN,
    StackState.pop?, StackState.push, asBytesNum?, asBytes?]

private theorem runOps_pushTxAllDerAndVerify (h pre : ByteArray) (flag : UInt8)
    (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes (reverseBytes (encodeMinimalLE (anySAllScalar h))) :: .vBytes pre :: rest) :
    runOps (pushTxDerPreFlagOps ++ [.push (.bytes (ByteArray.mk #[flag]))] ++ pushTxDerPostFlagOps) s =
      if Crypto.checkSigTx s.preimage (anySAllDerSig h flag) anySPubKey then
        .ok { s with stack := .vBytes pre :: rest }
      else
        .error .assertFailed := by
  have hSplit :
      pushTxDerPreFlagOps ++ [.push (.bytes (ByteArray.mk #[flag]))] ++ pushTxDerPostFlagOps =
      [.opcode "OP_SIZE", .swap, .opcode "OP_CAT"] ++
      ([.push (.bytes anySDerPrefix), .swap, .opcode "OP_CAT"] ++
      ([.opcode "OP_SIZE", .swap, .opcode "OP_CAT"] ++
      ([.push (.bytes (ByteArray.mk #[0x30])), .swap, .opcode "OP_CAT"] ++
      [.push (.bytes (ByteArray.mk #[flag])), .opcode "OP_CAT",
       .push (.bytes anySPubKey), .opcode "OP_CHECKSIGVERIFY"]))) := rfl
  rw [hSplit, Stack.Eval.runOps_append, runOps_prependLen_all _ _ s hStk]; dsimp only
  rw [Stack.Eval.runOps_append, runOps_prependConst_all anySDerPrefix _ _ _ rfl]; dsimp only
  rw [Stack.Eval.runOps_append, runOps_prependLen_all _ _ _ rfl]; dsimp only
  rw [Stack.Eval.runOps_append, runOps_prependConst_all (ByteArray.mk #[0x30]) _ _ _ rfl]; dsimp only
  cases s with | mk stk alt o p preImg =>
  simp only at hStk; subst hStk
  simp only [anySAllDerSig, runOps, stepNonIf, runOpcode, liftBytesBin, popN,
    StackState.pop?, StackState.push, asBytesNum?, asBytes?]
  cases Crypto.checkSigTx preImg _ anySPubKey <;> rfl

/-- **Wave 93 Master Symbolic Execution Theorem for the 376-Byte `@bindingVariant all` Blob:**
For EVERY preimage `pre` with `(Crypto.hash256 pre).size = 32`, EVERY sighash flag byte `flag`,
and EVERY stack tail `rest`, running `pushTxAllOps flag` on `.vBytes pre :: rest` evaluates
deterministically to `OP_CHECKSIGVERIFY(anySAllDerSig (hash256 pre) flag, anySPubKey)` under
`s.preimage` and leaves `s` untouched on acceptance (or `.error .assertFailed` on rejection). -/
theorem runOps_pushTxAllOps_eq (flag : UInt8) (pre : ByteArray) (rest : List Value) (s : StackState)
    (hHash32 : (Crypto.hash256 pre).size = 32)
    (hStk : s.stack = .vBytes pre :: rest) :
    runOps (pushTxAllOps flag) s =
      if Crypto.checkSigTx s.preimage (anySAllDerSig (Crypto.hash256 pre) flag) anySPubKey then .ok s
      else .error .assertFailed := by
  unfold pushTxAllOps pushTxAllPrefixOps
  simp only [List.append_assoc]
  rw [Stack.Eval.runOps_append, runOps_pushTxHashOps_all pre rest s hStk]; dsimp only
  rw [← List.append_assoc (pushTxSplit1Ops 31) (pushTxSwapCatOps 31),
    Stack.Eval.runOps_append, runOps_pushTxRev32_all (Crypto.hash256 pre) (.vBytes pre :: rest) _ hHash32 rfl]
  dsimp only
  rw [Stack.Eval.runOps_append, runOps_pushTxAllToZPlus1 (Crypto.hash256 pre) (.vBytes pre :: rest) _ rfl]
  dsimp only
  rw [← List.append_assoc (pushTxMinSplitOps 32) (pushTxSwapCatOps 32),
    Stack.Eval.runOps_append,
    runOps_pushTxMinimalBE32 (anySAllScalar (Crypto.hash256 pre)) (.vBytes pre :: rest) _
      (encodeMinimalLE_anySAllScalar_size_le_33 _ hHash32) rfl]
  dsimp only
  have hTail := runOps_pushTxAllDerAndVerify (Crypto.hash256 pre) pre flag rest
    { s with stack := .vBytes (reverseBytes (encodeMinimalLE (anySAllScalar (Crypto.hash256 pre)))) :: .vBytes pre :: rest }
    rfl
  simp only [List.append_assoc, List.singleton_append] at hTail ⊢
  rw [hTail]
  have hEqS : ({ s with stack := .vBytes pre :: rest } : StackState) = s := by
    cases s; simp only at hStk; subst hStk; rfl
  rw [hEqS]

/-! ## 5. Direct Zero-Axiom Discharge of `PushTxBindingSoundFor` under Chronicle `nVersion > 1` -/

/-- Transaction-indexed oracle consistency for `@bindingVariant all` under Chronicle `nVersion > 1`. -/
structure PushTxAllOracleConsistentFor (txCtx : ByteArray) (flag : UInt8) : Prop where
  hash256_size : ∀ pre : ByteArray, (Crypto.hash256 pre).size = 32
  checkSig_anySAll_eq_checkPreimage : ∀ pre : ByteArray,
    Crypto.checkSigTx txCtx (anySAllDerSig (Crypto.hash256 pre) flag) anySPubKey =
      Crypto.checkPreimageTx txCtx pre

/-- **Wave 93 Headline Theorem (`pushTxBindingSoundFor_all_chronicleV2`):**
Directly discharges `PushTxBindingSoundFor` for the 376-byte `@bindingVariant all` blob
`Lower.checkPreimageBindingBytesFor flag .all` under Chronicle `nVersion > 1` — zero axioms,
zero `sorry`, zero `native_decide`! -/
theorem pushTxBindingSoundFor_all_chronicleV2 (txCtx : ByteArray) (flag : Option Nat)
    (hf : validPushTxFlagByte (pushTxFlagByte flag))
    (hOracle : PushTxAllOracleConsistentFor txCtx (pushTxFlagByte flag)) :
    PushTxBindingSoundFor txCtx
      (Lower.checkPreimageBindingBytesFor flag .all)
      (pushTxAllOps (pushTxFlagByte flag)) where
  emittable := compEmittableOpsExt_pushTxAllOps (pushTxFlagByte flag)
  emitEq    := emitOps_pushTxAllOps_for flag hf
  canonFix  := canonOpsExt_pushTxAllOps (pushTxFlagByte flag) hf
  runSpec   := fun pre rest s hPre hStk => by
    rw [runOps_pushTxAllOps_eq (pushTxFlagByte flag) pre rest s (hOracle.hash256_size pre) hStk,
      hPre, hOracle.checkSig_anySAll_eq_checkPreimage pre]

/-- **Wave 93 Secp256k1 Chronicle `nVersion > 1` ECDSA Verification Soundness (`ecdsaVerifySecp256k1_anySAll_sound`):**
For EVERY 32-byte digest `h` with `beUnsignedInt h + 1 < CURVE_N` (probability `1 - 2^-128`),
the unreduced `@bindingVariant all` scalar `s = beUnsignedInt h + 1` satisfies
`ecdsaVerifySecp256k1 GEN_X (anySAllScalar h) (makePoint anySPubX anySPubY) (beUnsignedInt h) = true`
under Chronicle `nVersion > 1` (relaxed `LOW_S`)! -/
theorem ecdsaVerifySecp256k1_anySAll_sound (h : ByteArray)
    (hLt : anySAllScalar h < CURVE_N) :
    ecdsaVerifySecp256k1 GEN_X (anySAllScalar h) (makePoint anySPubX anySPubY) (beUnsignedInt h) = true := by
  have hLo : 1 ≤ anySAllScalar h := by
    unfold anySAllScalar; have := beUnsignedInt_nonneg h; omega
  have hOn : ecOnCurve (ecMulGen anySPrivKey) = true := by
    rw [ecMulGen_anySPrivKey]; decide +kernel
  rw [← ecMulGen_anySPrivKey]
  have hCong : (beUnsignedInt h + GEN_X * anySPrivKey) % CURVE_N = anySAllScalar h % CURVE_N := by
    have hMul : (anySPrivKey * GEN_X) % CURVE_N = 1 := anySPrivKey_mul_genX_mod_n
    have hMulComm : (GEN_X * anySPrivKey) % CURVE_N = 1 := by rw [Int.mul_comm]; exact hMul
    have hOneMod : (1 : Int) % CURVE_N = 1 := by decide
    unfold anySAllScalar
    calc (beUnsignedInt h + GEN_X * anySPrivKey) % CURVE_N
        = (beUnsignedInt h % CURVE_N + (GEN_X * anySPrivKey) % CURVE_N) % CURVE_N := Int.add_emod _ _ _
      _ = (beUnsignedInt h % CURVE_N + 1 % CURVE_N) % CURVE_N := by rw [hMulComm, hOneMod]
      _ = (beUnsignedInt h + 1) % CURVE_N := (Int.add_emod _ _ _).symm
  have hModEq : anySAllScalar h % CURVE_N = anySAllScalar h :=
    Int.emod_eq_of_lt (by omega) hLt
  rw [hModEq] at hCong
  exact (ecdsa_k1_verify_eq anySPrivKey (beUnsignedInt h) (anySAllScalar h)
    hLo hLt (Or.inl hCong)).2.2 hOn

/-- **Wave 95 (Audit F7) Complete Single-Method Stateful Active-Pin `compileHexSafe` Theorem
for `@bindingVariant all` (`compileHexSafe_complete_stateful_acceptAgreesClean_all`):**
Certifies BOTH current `0x43` (`SIGHASH_SINGLE|FORKID`, 617B) AND legacy `0x41` (`SIGHASH_ALL|FORKID`,
660B) `@bindingVariant all` contracts with `CLEANSTACK`, `MINIMALDATA`, and exact active-pin
full-wrapper semantics under `PushTxAllOracleConsistentFor` (Chronicle `nVersion > 1`)! -/
theorem compileHexSafe_complete_stateful_acceptAgreesClean_all
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (codePart : ByteArray) (hex : String) (sp : StatefulBodySplit)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hCompileHex : Pipeline.compileHexSafe p = .ok hex)
    (hVer : CompileHexSafeComplete.checkCompileHexCompleteStatefulFor .all p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hSplit : splitStatefulBody m.body = some sp)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hOracle : PushTxAllOracleConsistentFor initialStack.preimage (pushTxFlagByte sp.flag))
    (hEntry : StatefulEntryInv p m (methodUsesCodePart p.methods p.properties m) codePart Γ0 initialAnf initialStack)
    (hGates : CompileHexSafeWrappers.ParamsSatisfyGates p m initialStack)
    (hCodeLen : codePart.size = CompileHexSafeActivePins.compileHexPinLen p)
    (hPinTop : ∀ sm uBody uPre uBlob uPost uPreS uPostS beforePin afterPin s1 sMid,
      Emit.publicMethodsOf (CompileHexSafeWrappers.compileHexStackOf p) = [sm] →
      CompileHexSafeComplete.peelParamGates p m sm.ops = some uBody →
      splitAtRawBytes uBody = some (uPre, uBlob, uPost) →
      structureFlatIfs uPre = some uPreS →
      structureFlatIfs uPost = some uPostS →
      CompileHexSafeActivePins.splitFlatAtActivePin uPostS = some (beforePin, afterPin) →
      runOps uPreS initialStack = .ok s1 →
      runOps (pushTxAllOps (pushTxFlagByte sp.flag)) s1 = .ok sMid →
      CompileHexSafeActivePins.PinTopIsCodePartLen beforePin codePart sMid) :
    ∃ bytes : ByteArray,
      CompileHexSafeCapstone.hexToBytes hex = some bytes ∧
      checkMinimalDataBytes bytes.toList = true ∧
      acceptAgreesClean
        (ANF.Eval.evalBindingsPS p.properties (methodUsesCodePart p.methods p.properties m) codePart p.methods initialAnf m.body)
        (Pipeline.Soundness.runParsedBytes bytes initialStack) ∧
      (∀ sFinal,
        Pipeline.Soundness.runParsedBytes bytes initialStack = .ok sFinal →
        sFinal.stack.length = 1 ∧ sFinal.altstack = []) := by
  have hFlag : validPushTxFlagByte (pushTxFlagByte sp.flag) := by
    unfold CompileHexSafeComplete.checkCompileHexCompleteStatefulFor at hVer
    cases hWF : WF.programIsWF p with
    | false => simp [hWF] at hVer
    | true =>
        cases hAl : CompileHexSafeActivePins.checkCompileHexPinAligned p with
        | false => simp [hWF, hAl] at hVer
        | true =>
            simp only [hWF, hAl, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub, hSplit] at hVer
            cases hPubS : Emit.publicMethodsOf (CompileHexSafeWrappers.compileHexStackOf p) with
            | nil => rw [hPubS] at hVer; cases hVer
            | cons sm rs =>
                cases rs with
                | cons _ _ => rw [hPubS] at hVer; cases hVer
                | nil =>
                    rw [hPubS] at hVer; simp only [Bool.and_eq_true] at hVer
                    have hArm := hVer.1.2
                    unfold CompileHexSafeComplete.checkCompileHexCompleteStatefulArmFor at hArm
                    cases hM : checkStatefulMethodFor .all p m with
                    | false => simp [hM] at hArm
                    | true =>
                        unfold checkStatefulMethodFor at hM
                        rw [hSplit] at hM; simp only [Bool.and_eq_true] at hM
                        exact validPushTxFlagByte_of_B hM.1.2
  exact CompileHexSafeComplete.compileHexSafe_complete_stateful_acceptAgreesClean_for .all
    p m Γ0 codePart hex sp (pushTxAllOps (pushTxFlagByte sp.flag)) initialAnf initialStack
    hCompileHex hVer hPub hSplit hΓ0
    (pushTxBindingSoundFor_all_chronicleV2 initialStack.preimage sp.flag hFlag hOracle)
    hEntry hGates hCodeLen hPinTop

-- Wave 95 (F7): Both current 617B 0x43 and legacy 660B 0x41 StatefulBindingAll pass the
-- strict full-wrapper `@bindingVariant all` theorem gate!
#guard match ANFProgram.fromString BindingVariantGuard.statefulBindingAllAnf with
  | .ok p => CompileHexSafeComplete.checkCompileHexCompleteStatefulFor .all p
  | .error _ => false
#guard match ANFProgram.fromString BindingVariantGuard.statefulBindingAllLegacy0x41Anf with
  | .ok p => CompileHexSafeComplete.checkCompileHexCompleteStatefulFor .all p
  | .error _ => false

/-! ## 6. Concrete End-to-End Chronicle `nVersion = 2` vs `nVersion = 1` Witness on Current 617B `0x43` `StatefulBindingAll` (Audit F7) -/

/-- Execute the CURRENT 617-byte `0x43` (`SIGHASH_SINGLE|FORKID`) `BindingVariantGuard.statefulBindingAllAnf`
on a real **fee-paying, multi-input, multi-output** BIP-143 stateful spend:
- Input 0: 626B `StatefulBindingAll` contract UTXO (`5000` satoshis, `count = 0`)
- Input 1: real ECDSA-signed 25B P2PKH funding UTXO (`1000` satoshis)
- Output 0: 626B continuation contract (`5000` satoshis, `count = 1`, bound by `0x43` at index 0)
- Output 1: sibling 25B P2PKH change output (`500` satoshis; **500-sat fee**, `6000 → 5500`)
Checks BOTH inputs under Chronicle `nVersion = 2` (accepts cleanly), strict `nVersion = 1` (rejects),
and tampered continuation (`count = 99`, rejects), PLUS legacy 660B `0x41` regression! -/
private def runBvAllPair (label : String) (anfJson : String) (shFlag : UInt8) (hasChangeParams : Bool) :
    ConcreteWitnessReport × List ConcreteSpendExport :=
  match ANFProgram.fromString anfJson with
  | .error e =>
      ({ contractName := label, acceptedValid := false, rejectedBadSig := false,
         rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
         detail := s!"ANF parse failed: {e}" }, [])
  | .ok prog =>
      match Pipeline.compileHexSafe prog with
      | .error e =>
          ({ contractName := label, acceptedValid := false, rejectedBadSig := false,
             rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
             detail := s!"compileHexSafe failed: {reprStr e}" }, [])
      | .ok hex =>
          match CompileHexSafeCapstone.hexToBytes hex with
          | none =>
              ({ contractName := label, acceptedValid := false, rejectedBadSig := false,
                 rejectedBadSpend := false, compiledBytes := 0, deployedBytes := 0,
                 detail := "hexToBytes failed" }, [])
          | some codeBytes =>
              let stateOf (c : Int) : ByteArray := ANF.Eval.Crypto.numToBinFixed c 8
              let deployedBytes := codeBytes ++ ByteArray.mk #[0x6a] ++ stateOf 0
              let nextDeployed := codeBytes ++ ByteArray.mk #[0x6a] ++ stateOf 1
              let badNextDeployed := codeBytes ++ ByteArray.mk #[0x6a] ++ stateOf 99
              let fundPriv : Int := 7
              let fundPub := ecEncodeCompressed (ecMulGen fundPriv)
              let fundPkh := ANF.Eval.Crypto.hash160 fundPub
              let p2pkhLock := ByteArray.mk #[0x76, 0xa9, 0x14] ++ fundPkh ++ ByteArray.mk #[0x88, 0xac]
              let baseTx (ver : UInt32) (out0Script : ByteArray) : SpendingTx :=
                { version := ver
                  inputs :=
                    [ { prevTxid := ByteArray.mk (Array.replicate 32 0x93), prevVout := 0, prevSatoshis := 5000, sequence := 0xffffffff }
                    , { prevTxid := ByteArray.mk (Array.replicate 32 0x94), prevVout := 0, prevSatoshis := 1000, sequence := 0xffffffff } ]
                  outputs :=
                    [ { satoshis := 5000, lockingScript := out0Script }
                    , { satoshis := 500, lockingScript := p2pkhLock } ]
                  locktime := 0 }
              let signFundingInput (tx : SpendingTx) : Option SpendingTx :=
                match serializeBip143Preimage tx 1 p2pkhLock 0x41 with
                | none => none
                | some pre1 =>
                    let sig1 := testOnlyInsecureK1SignSecp256k1Der fundPriv (ANF.Eval.Crypto.hash256 pre1) 0x41
                    let unlock1 := encodeSdkUnlockingScript [.bytes sig1, .bytes fundPub] none
                    match tx.inputs with
                    | [i0, i1] => some { tx with inputs := [i0, { i1 with scriptSig := unlock1 }] }
                    | _ => none
              let csOff := initialCodeSepOffset codeBytes
              let scriptCode := deployedBytes.extract csOff deployedBytes.size
              let mkUnlock (pre : ByteArray) : ByteArray :=
                if hasChangeParams then
                  encodeSdkUnlockingScript [.bytes codeBytes, .bytes fundPkh, .bigint 500, .bigint 5000, .bytes pre] none
                else
                  encodeSdkUnlockingScript [.bytes codeBytes, .bigint 5000, .bytes pre] none
              match signFundingInput (baseTx 2 nextDeployed),
                    signFundingInput (baseTx 1 nextDeployed),
                    signFundingInput (baseTx 2 badNextDeployed) with
              | some txV2, some txV1, some txV2Bad =>
                  match serializeBip143Preimage txV2 0 scriptCode shFlag,
                        serializeBip143Preimage txV1 0 scriptCode shFlag,
                        serializeBip143Preimage txV2Bad 0 scriptCode shFlag with
                  | some preV2, some preV1, some preBad =>
                      let runInput (tx : SpendingTx) (idx : Nat) (lockBs unlockBs : ByteArray) : Bool :=
                        let txVer : Int := Int.ofNat tx.version.toNat
                        let flags := bsvExecFlagsForTxVersion true txVer
                        let verifier := ecdsaVerifyDerSecp256k1ForVersion true txVer
                        let env := bsvConsensusEnvOfSpendingTx tx idx lockBs verifier flags
                        let emptyState : StackState :=
                          { stack := [], altstack := [], outputs := [], props := [], preimage := ByteArray.empty }
                        match runBsvConsensusBytes env unlockBs emptyState with
                        | .ok sAfterUnlock =>
                            scriptAcceptsClean (runBsvConsensusBytes env lockBs { sAfterUnlock with altstack := [] })
                        | .error _ => false
                      let uV2 := mkUnlock preV2
                      let uV1 := mkUnlock preV1
                      let uBad := mkUnlock preBad
                      let fundUnlockV2 := (txV2.inputs[1]?.map (·.scriptSig)).getD ByteArray.empty
                      let okV2 := runInput txV2 0 deployedBytes uV2 && runInput txV2 1 p2pkhLock fundUnlockV2
                      let rejV1 := !(runInput txV1 0 deployedBytes uV1)
                      let rejBad := !(runInput txV2Bad 0 deployedBytes uBad)
                      let idPfx := if hasChangeParams then "StatefulBindingAllLegacy0x41" else "StatefulBindingAll"
                      let report : ConcreteWitnessReport :=
                        { contractName := label
                          acceptedValid := okV2
                          rejectedBadSig := rejV1
                          rejectedBadSpend := rejBad
                          compiledBytes := codeBytes.size
                          deployedBytes := deployedBytes.size
                          detail := if okV2 && rejV1 && rejBad then
                                      s!"OK ({codeBytes.size}B, fee=500sat, 2 signed inputs, Chronicle nVersion=2 accepted, nVersion=1 rejected, bad state rejected)"
                                    else s!"FAIL okV2={okV2} rejV1={rejV1} rejBad={rejBad}" }
                      let exports : List ConcreteSpendExport :=
                        [ { id := s!"{idPfx}.chronicleV2.valid"
                            rule := "binding-variant-all-chronicle-v2"
                            tx := txV2, deployedBytes, unlockBytes := uV2
                            expectValid := true, consensus := false
                            extraPrevoutScripts := [p2pkhLock] }
                        , { id := s!"{idPfx}.nVersion1.rejected"
                            rule := "binding-variant-all-nversion1-reject"
                            tx := txV1, deployedBytes, unlockBytes := uV1
                            expectValid := false, consensus := false
                            extraPrevoutScripts := [p2pkhLock] }
                        , { id := s!"{idPfx}.chronicleV2.badState"
                            rule := "binding-variant-all-tampered-state"
                            tx := txV2Bad, deployedBytes, unlockBytes := uBad
                            expectValid := false, consensus := false
                            extraPrevoutScripts := [p2pkhLock] } ]
                      (report, exports)
                  | _, _, _ =>
                      ({ contractName := label, acceptedValid := false, rejectedBadSig := false,
                         rejectedBadSpend := false, compiledBytes := codeBytes.size,
                         deployedBytes := deployedBytes.size, detail := "serializeBip143Preimage failed" }, [])
              | _, _, _ =>
                  ({ contractName := label, acceptedValid := false, rejectedBadSig := false,
                     rejectedBadSpend := false, compiledBytes := codeBytes.size,
                     deployedBytes := deployedBytes.size, detail := "funding input sign failed" }, [])

def runBindingVariantAllConcreteWitness : ConcreteWitnessReport :=
  (runBvAllPair "StatefulBindingAll.bump (current 617B 0x43 @bindingVariant all)"
    BindingVariantGuard.statefulBindingAllAnf 0x43 false).1

def runBindingVariantAllLegacy0x41Witness : ConcreteWitnessReport :=
  (runBvAllPair "StatefulBindingAllLegacy0x41.bump (legacy 660B 0x41 @bindingVariant all)"
    BindingVariantGuard.statefulBindingAllLegacy0x41Anf 0x41 true).1

/-- Export the concrete `@bindingVariant all` spend transactions for BOTH the current 617B `0x43`
fixture AND the labeled legacy 660B `0x41` fixture (each fee-paying with real signed funding input 1)
as `bsvs corpus` JSONL. -/
def exportBindingVariantAllSpends : List ConcreteSpendExport :=
  (runBvAllPair "StatefulBindingAll" BindingVariantGuard.statefulBindingAllAnf 0x43 false).2 ++
  (runBvAllPair "StatefulBindingAllLegacy0x41" BindingVariantGuard.statefulBindingAllLegacy0x41Anf 0x41 true).2

/-! ## 7. Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms anySAll_nVersion1_always_rejected
#audit_axioms compEmittableOpsExt_pushTxAllOps
#audit_axioms canonOpsExt_pushTxAllOps
#audit_axioms emitOps_pushTxAllOps_default
#audit_axioms emitOps_pushTxAllOps_for
#audit_axioms encodeMinimalLE_anySAllScalar_size_le_33
#audit_axioms runOps_pushTxAllOps_eq
#audit_axioms pushTxBindingSoundFor_all_chronicleV2
#audit_axioms ecdsaVerifySecp256k1_anySAll_sound
#audit_axioms compileHexSafe_complete_stateful_acceptAgreesClean_all

end BindingVariantAllProof
end CompSim
end RunarVerification.Stack
