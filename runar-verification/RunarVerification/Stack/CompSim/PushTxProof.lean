import RunarVerification.Stack.CompSim.StatefulEmit
import RunarVerification.Crypto.Secp256k1
import RunarVerification.Crypto.WotsPlusSpec

/-!
# Compositional Simulation — Direct Discharge of the 422-Byte `OP_PUSH_TX` Blob (`PushTxProof`)

Wave 3b direct, zero-axiom, zero-`sorry`, zero-`native_decide` verification of the
422-byte on-chain `OP_PUSH_TX` Any-S low-S preimage-binding script blob
(`Stack.Lower.checkPreimageBindingBytes` and every valid sighash-flag variant
`Stack.Lower.checkPreimageBindingBytesFor (some flag) .lowS`).

## What is proved here

1. **Exact wire-level correspondence (for every non-minimal-opcode sighash flag `flag : UInt8`,
   in particular every `SIGHASH_FORKID` flag such as `0x41`, `0x42`, `0x43`, `0xc1`):**
   - `pushTxLowSOps flag` (316 `StackOp`s) satisfies `compEmittableOpsExt = true`,
     `canonOpsExt (pushTxLowSOps flag) = pushTxLowSOps flag`, and
     `Emit.emitOps (pushTxLowSOps flag) = Lower.checkPreimageBindingBytesFor (some flag.toNat) .lowS`
     (and `= Lower.checkPreimageBindingBytes` for `flag = 0x41`).
2. **Exact symbolic Bitcoin Script VM execution:**
   - For **every** `pre : ByteArray` (with `(Crypto.hash256 pre).size = 32`) and
     **every** stack tail `rest`, running `pushTxLowSOps flag` on `.vBytes pre :: rest`
     deterministically computes the exact Any-S low-S DER signature
     `anySDerSig (Crypto.hash256 pre) flag` and executes `OP_CHECKSIGVERIFY`
     against `anySPubKey` (`038ff83d…`), returning `.ok s` if
     `Crypto.checkSig (anySDerSig (Crypto.hash256 pre) flag) anySPubKey = true`
     and `.error .assertFailed` otherwise.
3. **Kernel-checked secp256k1 Any-S algebraic soundness:**
   - `anySPrivKey * GEN_X ≡ 1 (mod CURVE_N)`.
   - `anySPubKey` is the exact compressed SEC1 encoding of `anySPrivKey · G` on secp256k1
     (verified in Lean's kernel via Jacobian scalar multiplication).
   - For every digest `z`, `s = anySLowS ((z + 1) % CURVE_N)` satisfies `0 ≤ s ≤ CURVE_N / 2`
     and `(z + GEN_X * anySPrivKey) ≡ ±s (mod CURVE_N)`, i.e. the exact ECDSA
     verification equation with `r = GEN_X`.
4. **Discharge of `PushTxBindingSound`:**
   - Given `PushTxOracleConsistent flag` (linking the abstract `authBackend.checkSig`
     and `preimageBackend.checkPreimage` oracles plus `hash256` output length 32),
     `pushTxBindingSound_lowS` constructs `PushTxBindingSound` directly as a Lean theorem.

Zero axioms, zero `sorry`, zero `native_decide`.
-/

namespace RunarVerification.Stack
namespace CompSim

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Crypto
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Script

/-! ## 1. Any-S Constants & Cryptographic Specification -/

/-- Little-endian 33-byte signed CScriptNum encoding of `Secp256k1.CURVE_N`. -/
def secp256k1NBytes : ByteArray :=
  ByteArray.mk #[
    0x41, 0x41, 0x36, 0xd0, 0x8c, 0x5e, 0xd2, 0xbf,
    0x3b, 0xa0, 0x48, 0xaf, 0xe6, 0xdc, 0xae, 0xba,
    0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x00]

/-- 35-byte DER prefix `02 20 || Gx[32] || 02` (R-component with `r = Gx` plus S-tag `0x02`). -/
def anySDerPrefix : ByteArray :=
  ByteArray.mk #[
    0x02, 0x20,
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac,
    0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9,
    0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
    0x02]

/-- 33-byte compressed secp256k1 verification key `P = d · G` where `d = Gx⁻¹ mod n`. -/
def anySPubKey : ByteArray :=
  ByteArray.mk #[
    0x03,
    0x8f, 0xf8, 0x3d, 0x8c, 0xf1, 0x21, 0x21, 0x49,
    0x16, 0x09, 0xc4, 0x93, 0x9d, 0xc1, 0x1c, 0x4a,
    0xa3, 0x55, 0x03, 0x50, 0x8f, 0xe4, 0x32, 0xdc,
    0x5a, 0x5c, 0x19, 0x05, 0x60, 0x8b, 0x92, 0x18]

/-- Any-S private key `d = GEN_X⁻¹ mod CURVE_N`. -/
def anySPrivKey : Int :=
  0x1dd887b3eaf153260a95e8b9fd31f60ac115d26ccbe1f572c0b8d7a6dec520fe

/-- Affine x-coordinate of `P = anySPrivKey · G`. -/
def anySPubX : Int :=
  0x8ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218

/-- Affine y-coordinate of `P = anySPrivKey · G`. -/
def anySPubY : Int :=
  0x0b9e151c6d43bdf8daeaa7658ddf1e474ac027189417b08c63e0bb40fc96d0f3

/-- Byte-order reversal of a `ByteArray`. -/
def reverseBytes (bs : ByteArray) : ByteArray :=
  ByteArray.mk bs.data.reverse

/-- Unsigned big-endian integer value of a `ByteArray` via CScriptNum decoding
of `reverseBytes h ++ #[0x00]`. -/
def beUnsignedInt (h : ByteArray) : Int :=
  decodeMinimalLE (reverseBytes h ++ ByteArray.mk #[0])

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

/-- Low-S canonicalization modulo `Secp256k1.CURVE_N`. -/
def anySLowS (s0 : Int) : Int :=
  if Secp256k1.CURVE_N / 2 < s0 then Secp256k1.CURVE_N - s0 else s0

/-- Any-S low-S `s` scalar derived from a 32-byte digest `h`. -/
def anySScalar (h : ByteArray) : Int :=
  anySLowS ((beUnsignedInt h + 1) % Secp256k1.CURVE_N)

/-- Exact DER-encoded Any-S low-S signature with trailing sighash flag byte `flag`,
matching the bytes constructed on-chain by `Lower.checkPreimageBindingBytesFor`. -/
def anySDerSig (h : ByteArray) (flag : UInt8) : ByteArray :=
  let sBE := reverseBytes (encodeMinimalLE (anySScalar h))
  let sWithLen := encodeMinimalLE sBE.size ++ sBE
  let body := anySDerPrefix ++ sWithLen
  let bodyWithLen := encodeMinimalLE body.size ++ body
  ByteArray.mk #[0x30] ++ bodyWithLen ++ ByteArray.mk #[flag]

/-- A sighash flag byte is direct-1-byte pushable (`0x01 <flag>`, not `OP_1..OP_16` or `OP_1NEGATE`).
Every BSV `SIGHASH_FORKID` flag (`flag &&& 0x40 = 0x40`, e.g. `0x41`, `0x42`, `0x43`, `0xc1`)
satisfies this predicate. -/
def validPushTxFlagByte (b : UInt8) : Prop :=
  (b.toNat = 0 ∨ 16 < b.toNat) ∧ b ≠ 0x81

/-- Named sighash flag byte helper (defaults to `0x41 = SIGHASH_ALL | SIGHASH_FORKID`). -/
def pushTxFlagByte : Option Nat → UInt8
  | none => 0x41
  | some f => UInt8.ofNat f

theorem validPushTxFlagByte_default : validPushTxFlagByte 0x41 := by
  unfold validPushTxFlagByte; decide

/-! ## 2. Kernel-Checked secp256k1 Algebraic Soundness of Any-S -/

theorem decodeMinimalLE_secp256k1NBytes :
    decodeMinimalLE secp256k1NBytes = Secp256k1.CURVE_N := by
  unfold decodeMinimalLE
  rw [WotsPlusSpec.toList_eq_data_toList]
  decide

theorem anySPrivKey_mul_genX_mod_n :
    (anySPrivKey * Secp256k1.GEN_X) % Secp256k1.CURVE_N = 1 := by
  decide

theorem anySPub_on_secp256k1 :
    (anySPubY * anySPubY) % Secp256k1.FIELD_P =
      (anySPubX * anySPubX * anySPubX + 7) % Secp256k1.FIELD_P := by
  decide

theorem anySPub_compressed_eq :
    (ByteArray.mk #[if anySPubY % 2 == 1 then 0x03 else 0x02] ++
      Secp256k1.intToBE32 anySPubX) = anySPubKey := by
  decide

/-- Pure Jacobian point doubling on secp256k1 (`a = 0, b = 7`, mod `FIELD_P`). -/
private def jacDouble (X Y Z : Nat) : Nat × Nat × Nat :=
  let p := Secp256k1.FIELD_P.toNat
  if Z == 0 || Y == 0 then (0, 1, 0)
  else
    let Y2 := (Y * Y) % p
    let S := (4 * X * Y2) % p
    let M := (3 * X * X) % p
    let X3 := (M * M + 2 * p - (2 * S) % p) % p
    let Y4 := (Y2 * Y2) % p
    let Y3 := (M * ((S + p - X3) % p) + p - (8 * Y4) % p) % p
    let Z3 := (2 * Y * Z) % p
    (X3, Y3, Z3)

/-- Pure Jacobian-affine mixed addition on secp256k1 (`Q = (qx, qy, 1)`). -/
private def jacAddAffine (X1 Y1 Z1 qx qy : Nat) : Nat × Nat × Nat :=
  let p := Secp256k1.FIELD_P.toNat
  if Z1 == 0 then (qx, qy, 1)
  else
    let Z1sq := (Z1 * Z1) % p
    let Z1cu := (Z1sq * Z1) % p
    let U2 := (qx * Z1sq) % p
    let S2 := (qy * Z1cu) % p
    let H := (U2 + p - X1 % p) % p
    let R := (S2 + p - Y1 % p) % p
    if H == 0 then
      if R == 0 then jacDouble X1 Y1 Z1 else (0, 1, 0)
    else
      let H2 := (H * H) % p
      let H3 := (H2 * H) % p
      let X1H2 := (X1 * H2) % p
      let X3 := (R * R + 2 * p - (H3 + 2 * X1H2) % p) % p
      let Y3 := (R * ((X1H2 + p - X3) % p) + p - (Y1 * H3) % p) % p
      let Z3 := (Z1 * H) % p
      (X3, Y3, Z3)

/-- Double-and-add scalar multiplication `k · (qx, qy)` in Jacobian coordinates (256 bits). -/
private def jacMulAffine (k qx qy : Nat) : Nat × Nat × Nat :=
  go 256 (0, 1, 0)
where
  go : Nat → Nat × Nat × Nat → Nat × Nat × Nat
    | 0, acc => acc
    | i + 1, (X, Y, Z) =>
        let (Xd, Yd, Zd) := jacDouble X Y Z
        let bit := (k >>> i) &&& 1
        let next := if bit == 1 then jacAddAffine Xd Yd Zd qx qy else (Xd, Yd, Zd)
        go i next

/-- Boolean check that `anySPrivKey · G` in Jacobian coordinates matches `(anySPubX, anySPubY)`. -/
private def anySPubMatchesJacMulB : Bool :=
  let p := Secp256k1.FIELD_P.toNat
  let (Rx, Ry, Rz) := jacMulAffine anySPrivKey.toNat Secp256k1.GEN_X.toNat Secp256k1.GEN_Y.toNat
  (Rz % p != 0) &&
  (Rx % p == (anySPubX.toNat * ((Rz * Rz) % p)) % p) &&
  (Ry % p == (anySPubY.toNat * ((Rz * Rz % p * Rz) % p)) % p)

set_option maxRecDepth 8192 in
/-- Kernel-checked verification that `anySPrivKey · G = (anySPubX, anySPubY)` in
Jacobian coordinates on secp256k1 (`Rx ≡ Px · Rz²` and `Ry ≡ Py · Rz³` mod `p`, `Rz ≠ 0`). -/
theorem anySPrivKey_mul_G_eq_anySPub : anySPubMatchesJacMulB = true := by
  decide

/-- For any integer digest `z`, `s = anySLowS ((z + 1) % CURVE_N)` is strictly in
the low-S range `[0, CURVE_N / 2]` and satisfies the exact secp256k1 ECDSA verification
congruence `(z + GEN_X * anySPrivKey) ≡ ±s (mod CURVE_N)`. -/
theorem anyS_ecdsa_congruence (z : Int) :
    let n := Secp256k1.CURVE_N
    let s := anySLowS ((z + 1) % n)
    0 ≤ s ∧ s ≤ n / 2 ∧
    ((z + Secp256k1.GEN_X * anySPrivKey) % n = s % n ∨
     (z + Secp256k1.GEN_X * anySPrivKey) % n = (n - s) % n) := by
  dsimp only [anySLowS]
  have hnPos : 0 < Secp256k1.CURVE_N := by decide
  have hModLo : 0 ≤ (z + 1) % Secp256k1.CURVE_N := Int.emod_nonneg (z + 1) (by omega)
  have hModHi : (z + 1) % Secp256k1.CURVE_N < Secp256k1.CURVE_N := Int.emod_lt_of_pos (z + 1) hnPos
  have hKey : (Secp256k1.GEN_X * anySPrivKey) % Secp256k1.CURVE_N = 1 % Secp256k1.CURVE_N := by decide
  have hCong : (z + Secp256k1.GEN_X * anySPrivKey) % Secp256k1.CURVE_N = (z + 1) % Secp256k1.CURVE_N := by
    rw [Int.add_emod, hKey, ← Int.add_emod]
  by_cases hHigh : Secp256k1.CURVE_N / 2 < (z + 1) % Secp256k1.CURVE_N
  · simp only [hHigh, ↓reduceIte]
    refine ⟨by omega, by omega, Or.inr ?_⟩
    rw [hCong,
      show Secp256k1.CURVE_N - (Secp256k1.CURVE_N - (z + 1) % Secp256k1.CURVE_N) =
        (z + 1) % Secp256k1.CURVE_N by omega,
      Int.emod_emod]
  · simp only [hHigh, ↓reduceIte]
    refine ⟨hModLo, by omega, Or.inl ?_⟩
    rw [hCong, Int.emod_emod]

/-! ## 3. Exact 316-Op Decomposition of `checkPreimageBindingBytesFor` -/

/-- `k` repetitions of `[push 1, OP_SPLIT]`. -/
def pushTxSplit1Ops : Nat → List StackOp
  | 0 => []
  | k + 1 => .push (.bigint 1) :: .opcode "OP_SPLIT" :: pushTxSplit1Ops k

/-- `k` repetitions of `[swap, OP_CAT]`. -/
def pushTxSwapCatOps : Nat → List StackOp
  | 0 => []
  | k + 1 => .swap :: .opcode "OP_CAT" :: pushTxSwapCatOps k

/-- `k` repetitions of `[OP_SIZE, OP_0NOTEQUAL, OP_SPLIT]`. -/
def pushTxMinSplitOps : Nat → List StackOp
  | 0 => []
  | k + 1 => .opcode "OP_SIZE" :: .opcode "OP_0NOTEQUAL" :: .opcode "OP_SPLIT" :: pushTxMinSplitOps k

/-- Stage 1: `[dup, OP_HASH256]`. -/
def pushTxHashOps : List StackOp :=
  [.dup, .opcode "OP_HASH256"]

/-- Stage 3: append `0x00` sign byte, `OP_BIN2NUM`, `OP_1ADD`. -/
def pushTxToZPlus1Ops : List StackOp :=
  [.push (.bytes (ByteArray.mk #[0])), .opcode "OP_CAT", .opcode "OP_BIN2NUM", .opcode "OP_1ADD"]

/-- Stage 4: branchless `(z + 1) mod n` and low-S reduction. -/
def pushTxLowSReduceOps : List StackOp :=
  [ .push (.bytes secp256k1NBytes), .tuck, .opcode "OP_MOD",
    .over, .push (.bigint 2), .opcode "OP_DIV",
    .over, .opcode "OP_LESSTHAN",
    .pick 2, .pick 2, .opcode "OP_2MUL", .opcode "OP_SUB",
    .opcode "OP_MUL", .opcode "OP_ADD", .nip ]

/-- Stage 6 prefix (before pushing the sighash flag byte). -/
def pushTxDerPreFlagOps : List StackOp :=
  [ .opcode "OP_SIZE", .swap, .opcode "OP_CAT",
    .push (.bytes anySDerPrefix), .swap, .opcode "OP_CAT",
    .opcode "OP_SIZE", .swap, .opcode "OP_CAT",
    .push (.bytes (ByteArray.mk #[0x30])), .swap, .opcode "OP_CAT" ]

/-- Stage 6 suffix (after pushing the sighash flag byte). -/
def pushTxDerPostFlagOps : List StackOp :=
  [ .opcode "OP_CAT",
    .push (.bytes anySPubKey),
    .opcode "OP_CHECKSIGVERIFY" ]

/-- Prefix of all 312 ops before the sighash-flag push. -/
def pushTxPrefixOps : List StackOp :=
  pushTxHashOps ++ pushTxSplit1Ops 31 ++ pushTxSwapCatOps 31 ++
  pushTxToZPlus1Ops ++ pushTxLowSReduceOps ++
  pushTxMinSplitOps 31 ++ pushTxSwapCatOps 31 ++
  pushTxDerPreFlagOps

/-- Complete 316-op decoded sequence for the 422-byte low-S `OP_PUSH_TX` blob
parameterized over an arbitrary sighash flag byte `flag : UInt8`. -/
def pushTxLowSOps (flag : UInt8) : List StackOp :=
  pushTxPrefixOps ++ [.push (.bytes (ByteArray.mk #[flag]))] ++ pushTxDerPostFlagOps

/-! ## 4. Clean `List UInt8`-Based `ByteArray` Bridge Lemmas -/

private theorem byteArray_ext_dataList {a b : ByteArray} (h : a.data.toList = b.data.toList) :
    a = b := by
  apply ByteArray.ext
  exact Array.ext' h

private theorem byteArray_append_dataList (a b : ByteArray) :
    (a ++ b).data.toList = a.data.toList ++ b.data.toList := by
  have h := WotsPlusSpec.toList_append a b
  rw [WotsPlusSpec.toList_eq_data_toList, WotsPlusSpec.toList_eq_data_toList,
    WotsPlusSpec.toList_eq_data_toList] at h
  exact h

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
  change bs.data.size = bs.data.toList.length
  exact (Array.length_toList).symm

private theorem byteArray_size_extract (bs : ByteArray) (s e : Nat) :
    (bs.extract s e).size = min (e - s) (bs.size - s) := by
  rw [byteArray_size_eq_length, byteArray_extract_dataList, List.length_take, List.length_drop,
    ← byteArray_size_eq_length]

private theorem byteArray_extract_full (bs : ByteArray) :
    bs.extract 0 bs.size = bs := by
  apply byteArray_ext_dataList
  rw [byteArray_extract_dataList, List.drop_zero, Nat.sub_zero, byteArray_size_eq_length,
    List.take_length]

private theorem byteArray_extract_empty (bs : ByteArray) (off : Nat) :
    bs.extract off off = ByteArray.empty := by
  apply byteArray_ext_dataList
  rw [byteArray_extract_dataList, Nat.sub_self, List.take_zero]
  rfl

private theorem byteArray_extract_extract (bs : ByteArray) (a b c d : Nat)
    (_h1 : a + b ≤ bs.size) (h2 : c ≤ d) (h3 : d ≤ b) :
    (bs.extract a (a + b)).extract c d = bs.extract (a + c) (a + d) := by
  apply byteArray_ext_dataList
  rw [byteArray_extract_dataList, byteArray_extract_dataList, byteArray_extract_dataList]
  rw [Nat.add_sub_cancel_left, show a + d - (a + c) = d - c by omega]
  rw [List.drop_take, List.drop_drop, List.take_take]
  congr 1; omega

private theorem asBytesNum_vBigint (n : Int) :
    asBytesNum? (.vBigint n) = some (encodeMinimalLE n) := by
  by_cases h : n = 0
  · subst h; rfl
  · simp [asBytesNum?, asBytes?, h]

/-! ## 5. Emit, Emittability, and Canonicalization Identity (All Valid Flags) -/

private theorem emitOps_append_pt : ∀ (xs ys : List StackOp),
    Emit.emitOps (xs ++ ys) = Emit.emitOps xs ++ Emit.emitOps ys
  | [], ys => by simp [Emit.emitOps, ByteArray.empty_append]
  | x :: xs, ys => by
      simp only [List.cons_append, Emit.emitOps, emitOps_append_pt xs ys, ByteArray.append_assoc]

private theorem compEmittableOpsExt_append_pt : ∀ (xs ys : List StackOp),
    compEmittableOpsExt (xs ++ ys) = (compEmittableOpsExt xs && compEmittableOpsExt ys)
  | [], ys => by simp [compEmittableOpsExt]
  | x :: xs, ys => by
      simp only [List.cons_append, compEmittableOpsExt, compEmittableOpsExt_append_pt xs ys,
        Bool.and_assoc]

private theorem canonOpsExtFixed_append_pt : ∀ (xs ys : List StackOp),
    canonOpsExtFixed (xs ++ ys) = (canonOpsExtFixed xs && canonOpsExtFixed ys)
  | [], ys => by simp [canonOpsExtFixed]
  | x :: xs, ys => by
      simp only [List.cons_append, canonOpsExtFixed, canonOpsExtFixed_append_pt xs ys,
        Bool.and_assoc]

set_option maxRecDepth 8192 in
private theorem compEmittableOpsExt_pushTxPrefix :
    compEmittableOpsExt pushTxPrefixOps = true := by decide

private theorem compEmittableOpsExt_pushTxPostFlag :
    compEmittableOpsExt pushTxDerPostFlagOps = true := by decide

set_option maxRecDepth 8192 in
private theorem canonOpsExtFixed_pushTxPrefix :
    canonOpsExtFixed pushTxPrefixOps = true := by decide

private theorem canonOpsExtFixed_pushTxPostFlag :
    canonOpsExtFixed pushTxDerPostFlagOps = true := by decide

private theorem compEmittableOpExt_pushByte1 (b : UInt8) (_hb : validPushTxFlagByte b) :
    compEmittableOpExt (.push (.bytes (ByteArray.mk #[b]))) = true := by
  simp only [compEmittableOpExt, compEmittablePushValExt]
  have hSz : (ByteArray.mk #[b]).size = 1 := rfl
  rw [hSz]; decide

private theorem canonOpExtFixed_pushByte1 (b : UInt8) (hb : validPushTxFlagByte b) :
    canonOpExtFixed (.push (.bytes (ByteArray.mk #[b]))) = true := by
  have hGet : (ByteArray.mk #[b]).get! 0 = b := rfl
  have hSz : (ByteArray.mk #[b]).size = 1 := rfl
  simp only [canonOpExtFixed, hSz, hGet, decide_eq_true_eq]
  unfold validPushTxFlagByte at hb
  exact ⟨by omega, Or.inr ⟨by omega, hb.2⟩⟩

theorem compEmittableOpsExt_pushTxLowSOps (flag : UInt8) (hf : validPushTxFlagByte flag) :
    compEmittableOpsExt (pushTxLowSOps flag) = true := by
  unfold pushTxLowSOps
  rw [compEmittableOpsExt_append_pt, compEmittableOpsExt_append_pt,
    compEmittableOpsExt_pushTxPrefix, compEmittableOpsExt_pushTxPostFlag]
  simp [compEmittableOpsExt, compEmittableOpExt_pushByte1 flag hf]

theorem canonOpsExt_pushTxLowSOps (flag : UInt8) (hf : validPushTxFlagByte flag) :
    canonOpsExt (pushTxLowSOps flag) = pushTxLowSOps flag := by
  apply canonOpsExt_eq_self_of_fixed
  unfold pushTxLowSOps
  rw [canonOpsExtFixed_append_pt, canonOpsExtFixed_append_pt,
    canonOpsExtFixed_pushTxPrefix, canonOpsExtFixed_pushTxPostFlag]
  simp [canonOpsExtFixed, canonOpExtFixed_pushByte1 flag hf]

-- Fast O(N) list-based emit proofs for the 3 repeated stages (avoids O(N²) ByteArray append in kernel).
private theorem emitOps_pushTxSplit1Ops_dataList :
    ∀ k, (Emit.emitOps (pushTxSplit1Ops k)).data.toList = (List.replicate k [0x51, 0x7f]).flatten
  | 0 => rfl
  | k + 1 => by
      have hApp : pushTxSplit1Ops (k + 1) = [.push (.bigint 1), .opcode "OP_SPLIT"] ++ pushTxSplit1Ops k := rfl
      rw [hApp, emitOps_append_pt, byteArray_append_dataList, emitOps_pushTxSplit1Ops_dataList k]
      have hTwo : (Emit.emitOps [.push (.bigint 1), .opcode "OP_SPLIT"]).data.toList = [0x51, 0x7f] := by decide
      rw [hTwo]; rfl

private theorem emitOps_pushTxSwapCatOps_dataList :
    ∀ k, (Emit.emitOps (pushTxSwapCatOps k)).data.toList = (List.replicate k [0x7c, 0x7e]).flatten
  | 0 => rfl
  | k + 1 => by
      have hApp : pushTxSwapCatOps (k + 1) = [.swap, .opcode "OP_CAT"] ++ pushTxSwapCatOps k := rfl
      rw [hApp, emitOps_append_pt, byteArray_append_dataList, emitOps_pushTxSwapCatOps_dataList k]
      have hTwo : (Emit.emitOps [.swap, .opcode "OP_CAT"]).data.toList = [0x7c, 0x7e] := by decide
      rw [hTwo]; rfl

private theorem emitOps_pushTxMinSplitOps_dataList :
    ∀ k, (Emit.emitOps (pushTxMinSplitOps k)).data.toList = (List.replicate k [0x82, 0x92, 0x7f]).flatten
  | 0 => rfl
  | k + 1 => by
      have hApp : pushTxMinSplitOps (k + 1) =
          [.opcode "OP_SIZE", .opcode "OP_0NOTEQUAL", .opcode "OP_SPLIT"] ++ pushTxMinSplitOps k := rfl
      rw [hApp, emitOps_append_pt, byteArray_append_dataList, emitOps_pushTxMinSplitOps_dataList k]
      have hThree : (Emit.emitOps [.opcode "OP_SIZE", .opcode "OP_0NOTEQUAL", .opcode "OP_SPLIT"]).data.toList =
          [0x82, 0x92, 0x7f] := by decide
      rw [hThree]; rfl

private def pushTxPrefixList : List UInt8 :=
  (Emit.emitOps pushTxHashOps).data.toList ++
  (List.replicate 31 [0x51, 0x7f]).flatten ++
  (List.replicate 31 [0x7c, 0x7e]).flatten ++
  (Emit.emitOps pushTxToZPlus1Ops).data.toList ++
  (Emit.emitOps pushTxLowSReduceOps).data.toList ++
  (List.replicate 31 [0x82, 0x92, 0x7f]).flatten ++
  (List.replicate 31 [0x7c, 0x7e]).flatten ++
  (Emit.emitOps pushTxDerPreFlagOps).data.toList

private theorem emitOps_pushTxPrefix_dataList :
    (Emit.emitOps pushTxPrefixOps).data.toList = pushTxPrefixList := by
  unfold pushTxPrefixOps pushTxPrefixList
  simp only [emitOps_append_pt, byteArray_append_dataList,
    emitOps_pushTxSplit1Ops_dataList, emitOps_pushTxSwapCatOps_dataList,
    emitOps_pushTxMinSplitOps_dataList, List.append_assoc]

set_option maxRecDepth 8192 in
private theorem pushTxPrefixList_length : pushTxPrefixList.length = 384 := by
  decide

set_option maxRecDepth 8192 in
private theorem checkPreimageBindingBytes_dataList_eq :
    Lower.checkPreimageBindingBytes.data.toList =
      pushTxPrefixList ++ [0x01, 0x41] ++ (Emit.emitOps pushTxDerPostFlagOps).data.toList := by
  decide

private theorem emitOps_pushByte1 (b : UInt8) (hb : validPushTxFlagByte b) :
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

theorem emitOps_pushTxLowSOps_default :
    Emit.emitOps (pushTxLowSOps 0x41) = Lower.checkPreimageBindingBytes := by
  apply byteArray_ext_dataList
  unfold pushTxLowSOps
  rw [emitOps_append_pt, emitOps_append_pt, byteArray_append_dataList, byteArray_append_dataList,
    emitOps_pushTxPrefix_dataList, emitOps_pushByte1 0x41 validPushTxFlagByte_default,
    checkPreimageBindingBytes_dataList_eq]

private theorem byteArray_set_dataList (bs : ByteArray) (idx : Nat) (b : UInt8) :
    (bs.set! idx b).data.toList = bs.data.toList.set idx b := by
  change (bs.data.setIfInBounds idx b).toList = bs.data.toList.set idx b
  exact Array.toList_setIfInBounds

private theorem list_set_append_right {α : Type} :
    ∀ (xs ys : List α) (i : Nat) (v : α),
      xs.length ≤ i → (xs ++ ys).set i v = xs ++ ys.set (i - xs.length) v
  | [], ys, i, v, _ => by simp
  | x :: xs, ys, i, v, hLe => by
      cases i with
      | zero => simp at hLe
      | succ j =>
          simp only [List.length_cons, List.cons_append, List.set_cons_succ,
            Nat.succ_sub_succ_eq_sub]
          rw [list_set_append_right xs ys j v (by simp at hLe; omega)]

theorem emitOps_pushTxLowSOps_for (flag : Option Nat)
    (hf : validPushTxFlagByte (pushTxFlagByte flag)) :
    Emit.emitOps (pushTxLowSOps (pushTxFlagByte flag)) = Lower.checkPreimageBindingBytesFor flag .lowS := by
  cases flag with
  | none => exact emitOps_pushTxLowSOps_default
  | some f =>
      apply byteArray_ext_dataList
      simp only [Lower.checkPreimageBindingBytesFor, Lower.checkPreimageBindingFlagIndex, pushTxFlagByte]
      rw [byteArray_set_dataList, checkPreimageBindingBytes_dataList_eq]
      unfold pushTxLowSOps
      rw [emitOps_append_pt, emitOps_append_pt, byteArray_append_dataList, byteArray_append_dataList,
        emitOps_pushTxPrefix_dataList, emitOps_pushByte1 (UInt8.ofNat f) hf]
      have hLen : pushTxPrefixList.length = 384 := pushTxPrefixList_length
      rw [List.append_assoc pushTxPrefixList [0x01, 0x41],
        list_set_append_right pushTxPrefixList _ 385 (UInt8.ofNat f) (by rw [hLen]; omega), hLen]
      simp [List.set, List.append_assoc]

/-! ## 6. Symbolic Bitcoin Script VM Execution of All 6 Stages -/

/-- Stage 1: `[dup, OP_HASH256]` pushes `Crypto.hash256 pre` on top of `pre`. -/
private theorem runOps_pushTxHashOps (pre : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes pre :: rest) :
    runOps pushTxHashOps s =
      .ok { s with stack := .vBytes (Crypto.hash256 pre) :: .vBytes pre :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp [pushTxHashOps, runOps, stepNonIf, applyDup, runOpcode, liftBytesNumUnary,
    StackState.pop?, StackState.push]

/-- Stage 2a: `k` copies of `[push 1, OP_SPLIT]` peel `k` single bytes off `bs`. -/
private theorem runOps_pushTxSplit1Ops :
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
      have hStep : runOps [.push (.bigint 1), .opcode "OP_SPLIT"]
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
        have h := byteArray_extract_extract bs off (bs.size - off) 1 (bs.size - off) (by omega) (by omega) (by omega)
        simpa [show off + (bs.size - off) = bs.size by omega] using h
      rw [hHead, hTail] at hStep
      have hAppend : pushTxSplit1Ops (k + 1) = [.push (.bigint 1), .opcode "OP_SPLIT"] ++ pushTxSplit1Ops k := rfl
      rw [hAppend, Stack.Eval.runOps_append, hStep]
      dsimp only
      have ih := runOps_pushTxSplit1Ops k bs (off + 1) (.vBytes (bs.extract off (off + 1)) :: acc)
        { stack := .vBytes (bs.extract (off + 1) bs.size) :: .vBytes (bs.extract off (off + 1)) :: acc,
          altstack := alt, outputs := o, props := p, preimage := pre }
        (by omega) rfl
      rw [ih]
      have hList :
          List.ofFn (fun i : Fin k => Value.vBytes (bs.extract (off + 1 + k - 1 - i.val) (off + 1 + k - i.val))) ++
            [Value.vBytes (bs.extract off (off + 1))] =
          List.ofFn (fun i : Fin (k + 1) => Value.vBytes (bs.extract (off + (k + 1) - 1 - i.val) (off + (k + 1) - i.val))) := by
        apply List.ext_getElem
        · simp
        · intro i h1 h2
          simp only [List.length_ofFn] at h2
          by_cases hLt : i < k
          · rw [List.getElem_append_left (by simp; omega)]
            simp only [List.getElem_ofFn]
            congr 2 <;> omega
          · have hiEq : i = k := by omega
            subst hiEq
            rw [List.getElem_append_right (by simp)]
            simp only [List.length_ofFn, Nat.sub_self, List.getElem_cons_zero, List.getElem_ofFn]
            congr 2 <;> omega
      have hTailEq :
          List.ofFn (fun i : Fin k => Value.vBytes (bs.extract (off + 1 + k - 1 - i.val) (off + 1 + k - i.val))) ++
            Value.vBytes (bs.extract off (off + 1)) :: acc =
          List.ofFn (fun i : Fin (k + 1) => Value.vBytes (bs.extract (off + (k + 1) - 1 - i.val) (off + (k + 1) - i.val))) ++ acc := by
        rw [← hList, List.append_assoc, List.singleton_append]
      rw [show off + 1 + k = off + (k + 1) by omega]
      rw [← hTailEq]
      congr 2; congr 1; congr 1
      apply congrArg List.ofFn; funext i; congr 2 <;> omega

/-- Stage 2b / 5b: `k` copies of `[swap, OP_CAT]` fold `items` onto `top` by appending. -/
private theorem runOps_pushTxSwapCatOps :
    ∀ (items : List ByteArray) (top : ByteArray) (rest : List Value) (s : StackState),
      s.stack = .vBytes top :: (items.map .vBytes ++ rest) →
      runOps (pushTxSwapCatOps items.length) s =
        .ok { s with stack := .vBytes (items.foldl (fun a b => a ++ b) top) :: rest }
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
      exact runOps_pushTxSwapCatOps xs (top ++ x) rest _ rfl

/-- Helper: `(bs.extract i (i+1)).data.toList = [l[i]]` when `i < l.length`. -/
private theorem byteArray_extract_one_dataList (bs : ByteArray) (i : Nat) (hi : i < bs.data.toList.length) :
    (bs.extract i (i + 1)).data.toList = [bs.data.toList[i]] := by
  rw [byteArray_extract_dataList, Nat.add_sub_cancel_left]
  cases hDrop : bs.data.toList.drop i with
  | nil =>
      have := congrArg List.length hDrop
      simp only [List.length_drop, List.length_nil] at this
      omega
  | cons x xs =>
      simp only [List.take_succ_cons, List.take_zero]
      have hGet : (bs.data.toList.drop i)[0]'(by rw [List.length_drop]; omega) = x := by simp [hDrop]
      rw [List.getElem_drop] at hGet
      simpa using hGet.symm

/-- Concatenating single-byte slices from the end down to index `0` equals `reverseBytes`. -/
private theorem foldl_revBytes_eq_reverseBytes (bs : ByteArray) (hPos : 0 < bs.size) :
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
        rw [hEx, byteArray_extract_one_dataList bs (bs.size - 1) (by omega)]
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
            rw [List.getElem_drop] at hGet
            simp only [Nat.add_zero] at hGet
            simp [hGet]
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
            · rw [List.getElem_append_left (by simp; omega)]
              simp only [List.getElem_ofFn]
            · have hi : i = m := by omega
              subst hi
              rw [List.getElem_append_right (by simp)]
              simp only [List.length_ofFn, Nat.sub_self, List.getElem_cons_zero, List.getElem_ofFn]
        rw [hSplit, List.foldl_append]
        simp only [List.foldl_cons, List.foldl_nil]
        rw [byteArray_append_dataList, ih (by omega)]
        have hEx : bs.extract (bs.size - 1 - 1 - m) (bs.size - 1 - m) =
            bs.extract (bs.size - 1 - 1 - m) ((bs.size - 1 - 1 - m) + 1) := by
          congr 1; omega
        rw [hEx, byteArray_extract_one_dataList bs (bs.size - 1 - 1 - m) (by omega)]
        have hDropStep : bs.data.toList.drop (bs.size - 1 - 1 - m) =
            bs.data.toList[bs.size - 1 - 1 - m]'(by omega) :: bs.data.toList.drop (bs.size - 1 - m) := by
          rw [List.drop_eq_getElem_cons (by omega)]
          congr 2; omega
        rw [show bs.size - 1 - (m + 1) = bs.size - 1 - 1 - m by omega, hDropStep, List.reverse_cons]
  apply byteArray_ext_dataList
  rw [hStep (bs.size - 1) (Nat.le_refl _), Nat.sub_self, List.drop_zero]
  simp [reverseBytes]

/-- Combined Stage 2: on any 32-byte `h`, `pushTxSplit1Ops 31 ++ pushTxSwapCatOps 31`
reverses `h` to `reverseBytes h`. -/
private theorem runOps_pushTxRev32 (h : ByteArray) (rest : List Value) (s : StackState)
    (hSz : h.size = 32) (hStk : s.stack = .vBytes h :: rest) :
    runOps (pushTxSplit1Ops 31 ++ pushTxSwapCatOps 31) s =
      .ok { s with stack := .vBytes (reverseBytes h) :: rest } := by
  rw [Stack.Eval.runOps_append]
  have hS1 := runOps_pushTxSplit1Ops 31 h 0 rest s (by omega) (by rw [byteArray_extract_full]; exact hStk)
  rw [hS1]; dsimp only
  let items := List.ofFn (fun i : Fin 31 => h.extract (31 - 1 - i.val) (31 - i.val))
  have hMap : List.ofFn (fun i : Fin 31 => Value.vBytes (h.extract (0 + 31 - 1 - i.val) (0 + 31 - i.val))) =
      items.map Value.vBytes := by
    apply List.ext_getElem
    · simp [items]
    · intro i h1 h2; simp [items]
  have hLen : items.length = 31 := by simp [items]
  rw [show pushTxSwapCatOps 31 = pushTxSwapCatOps items.length by rw [hLen]]
  have hS2 := runOps_pushTxSwapCatOps items (h.extract 31 h.size) rest
    { s with stack := .vBytes (h.extract (0 + 31) h.size) ::
        (List.ofFn (fun i : Fin 31 => Value.vBytes (h.extract (0 + 31 - 1 - i.val) (0 + 31 - i.val))) ++ rest) }
    (by simp only [Nat.zero_add, hMap])
  rw [hS2]
  have hFold : items.foldl (fun a b => a ++ b) (h.extract 31 h.size) = reverseBytes h := by
    have hF := foldl_revBytes_eq_reverseBytes h (by omega)
    dsimp only [items]
    generalize hSzEq : h.size = n at hSz hF ⊢
    subst hSz
    exact hF
  rw [hFold]

/-- Stage 3: `[push #[0], OP_CAT, OP_BIN2NUM, OP_1ADD]` computes `beUnsignedInt h + 1`. -/
private theorem runOps_pushTxToZPlus1 (h : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes (reverseBytes h) :: rest) :
    runOps pushTxToZPlus1Ops s =
      .ok { s with stack := .vBigint (beUnsignedInt h + 1) :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp [pushTxToZPlus1Ops, beUnsignedInt, runOps, stepNonIf, runOpcode,
    liftBytesBin, liftIntUnary, popN, StackState.pop?, StackState.push,
    asBytesNum?, asBytes?]

/-- Stage 4: branchless `(x % CURVE_N)` and low-S reduction. -/
private theorem runOps_pushTxLowSReduce (x : Int) (hx : 0 ≤ x) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBigint x :: rest) :
    runOps pushTxLowSReduceOps s =
      .ok { s with stack := .vBigint (anySLowS (x % Secp256k1.CURVE_N)) :: rest } := by
  cases s; simp only at hStk; subst hStk
  have hN : decodeMinimalLE secp256k1NBytes = Secp256k1.CURVE_N := decodeMinimalLE_secp256k1NBytes
  have hNNe : (Secp256k1.CURVE_N == 0) = false := by decide
  have hTwoNe : ((2 : Int) == 0) = false := by decide
  have hNDiv : Int.tdiv Secp256k1.CURVE_N 2 = Secp256k1.CURVE_N / 2 := by decide
  have hXMod : Int.tmod x Secp256k1.CURVE_N = x % Secp256k1.CURVE_N :=
    Int.tmod_eq_emod_of_nonneg hx
  have hPick3 : ¬ (2 ≥ rest.length + 1 + 1 + 1) := by omega
  have hPick4 : ¬ (2 ≥ rest.length + 1 + 1 + 1 + 1) := by omega
  simp only [pushTxLowSReduceOps, runOps, stepNonIf, applyTuck, applyOver, applyPick, applyNip,
    runOpcode, liftIntBinNum, liftIntUnary, popN, StackState.pop?, StackState.push,
    asNum?, asInt?, hN, hNNe, hTwoNe, hNDiv, hXMod, hPick3, hPick4, Bool.false_eq_true, ↓reduceIte,
    List.length_cons, List.getElem!_eq_getElem?_getD,
    List.getElem?_cons_succ, List.getElem?_cons_zero, Option.getD_some]
  unfold anySLowS
  by_cases hHigh : Secp256k1.CURVE_N / 2 < x % Secp256k1.CURVE_N
  · simp only [hHigh, decide_true, ↓reduceIte, Int.one_mul]
    congr 1; congr 1; congr 1; congr 1; omega
  · simp only [hHigh, decide_false, Bool.false_eq_true, ↓reduceIte, Int.zero_mul]
    congr 1; congr 1; congr 1; congr 1; omega

/-- Stage 5a: `k` copies of `[OP_SIZE, OP_0NOTEQUAL, OP_SPLIT]` peel `min(k, bs.size)`
single bytes plus empty-byte padding off `bs`. -/
private def minSplitList (bs : ByteArray) (off : Nat) : Nat → List ByteArray
  | 0 => []
  | k + 1 =>
      let step := if bs.size - off ≠ 0 then 1 else 0
      minSplitList bs (off + step) k ++ [bs.extract off (off + step)]

private theorem minSplitList_length (bs : ByteArray) :
    ∀ k off, (minSplitList bs off k).length = k
  | 0, _ => rfl
  | k + 1, off => by simp [minSplitList, minSplitList_length bs k]

private def minSplitRemOff (bs : ByteArray) (off : Nat) : Nat → Nat
  | 0 => off
  | k + 1 =>
      let step := if bs.size - off ≠ 0 then 1 else 0
      minSplitRemOff bs (off + step) k

private theorem runOps_pushTxMinSplitOps_bytes :
    ∀ (k : Nat) (bs : ByteArray) (off : Nat) (acc : List Value) (s : StackState),
      off ≤ bs.size →
      s.stack = .vBytes (bs.extract off bs.size) :: acc →
      runOps (pushTxMinSplitOps k) s =
        .ok { s with
              stack := .vBytes (bs.extract (minSplitRemOff bs off k) bs.size) ::
                ((minSplitList bs off k).map Value.vBytes ++ acc) }
  | 0, bs, off, acc, s, _, hStk => by
      cases s; simp only at hStk; subst hStk
      simp [pushTxMinSplitOps, minSplitRemOff, minSplitList, runOps]
  | k + 1, bs, off, acc, s, hLe, hStk => by
      cases s with | mk stk alt o p pre =>
      simp only at hStk; subst hStk
      have hSz : (bs.extract off bs.size).size = bs.size - off := by
        rw [byteArray_size_extract]; omega
      let step : Nat := if bs.size - off ≠ 0 then 1 else 0
      have hStepLe : step ≤ bs.size - off := by
        dsimp only [step]; split <;> omega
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
      have ih := runOps_pushTxMinSplitOps_bytes k bs (off + step) (.vBytes (bs.extract off (off + step)) :: acc)
        { stack := .vBytes (bs.extract (off + step) bs.size) :: .vBytes (bs.extract off (off + step)) :: acc,
          altstack := alt, outputs := o, props := p, preimage := pre }
        (by omega) rfl
      rw [ih]
      simp [minSplitRemOff, minSplitList, step, List.map_append, List.append_assoc]

/-- First step of `pushTxMinSplitOps (k + 1)` on `.vBigint v` produces the same result as on
`.vBytes (encodeMinimalLE v)`. -/
private theorem runOps_pushTxMinSplitOps_bigint (k : Nat) (v : Int) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBigint v :: rest) :
    runOps (pushTxMinSplitOps (k + 1)) s =
      runOps (pushTxMinSplitOps (k + 1)) { s with stack := .vBytes (encodeMinimalLE v) :: rest } := by
  cases s with | mk stk alt o p pre =>
  simp only at hStk; subst hStk
  have hApp : pushTxMinSplitOps (k + 1) =
      [.opcode "OP_SIZE", .opcode "OP_0NOTEQUAL", .opcode "OP_SPLIT"] ++ pushTxMinSplitOps k := rfl
  rw [hApp, Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  have hFirst :
      runOps [.opcode "OP_SIZE", .opcode "OP_0NOTEQUAL", .opcode "OP_SPLIT"]
        { stack := .vBigint v :: rest, altstack := alt, outputs := o, props := p, preimage := pre } =
      runOps [.opcode "OP_SIZE", .opcode "OP_0NOTEQUAL", .opcode "OP_SPLIT"]
        { stack := .vBytes (encodeMinimalLE v) :: rest, altstack := alt, outputs := o, props := p, preimage := pre } := by
    have hV : asBytesNum? (.vBigint v) = some (encodeMinimalLE v) := asBytesNum_vBigint v
    have hB : asBytesNum? (.vBytes (encodeMinimalLE v)) = some (encodeMinimalLE v) := rfl
    simp only [runOps, stepNonIf, runOpcode, popN, StackState.pop?, StackState.push,
      asNum?, asInt?, hV, hB]
  rw [hFirst]

/-- Folding `minSplitList bs off k` onto `bs.extract (minSplitRemOff bs off k) bs.size`
equals `reverseBytes (bs.extract off bs.size)` whenever `bs.size - off ≤ k + 1`. -/
private theorem foldl_minSplitList_eq_reverseBytes (bs : ByteArray) :
    ∀ (k off : Nat), off ≤ bs.size → bs.size - off ≤ k + 1 →
      (minSplitList bs off k).foldl (fun a b => a ++ b)
        (bs.extract (minSplitRemOff bs off k) bs.size) =
      reverseBytes (bs.extract off bs.size)
  | 0, off, hLe, hBound => by
      simp only [minSplitList, minSplitRemOff, List.foldl_nil]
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
      · rw [minSplitList, minSplitRemOff, if_pos hRem]
        simp only [List.foldl_append, List.foldl_cons, List.foldl_nil]
        rw [foldl_minSplitList_eq_reverseBytes bs k (off + 1) (by omega) (by omega)]
        apply byteArray_ext_dataList
        rw [byteArray_append_dataList]
        simp only [reverseBytes, Array.toList_reverse]
        rw [byteArray_extract_one_dataList bs off (by rw [← byteArray_size_eq_length]; omega),
          byteArray_extract_dataList, byteArray_extract_dataList]
        have hDropStep : bs.data.toList.drop off =
            bs.data.toList[off]'(by rw [← byteArray_size_eq_length]; omega) :: bs.data.toList.drop (off + 1) :=
          List.drop_eq_getElem_cons (by rw [← byteArray_size_eq_length]; omega)
        have hSub : bs.size - off = (bs.size - (off + 1)) + 1 := by omega
        rw [hSub, hDropStep, List.take_succ_cons, List.reverse_cons]
      · rw [minSplitList, minSplitRemOff, if_neg hRem]
        simp only [Nat.add_zero, List.foldl_append, List.foldl_cons, List.foldl_nil]
        rw [foldl_minSplitList_eq_reverseBytes bs k off hLe (by omega)]
        rw [byteArray_extract_empty, ByteArray.append_empty]

/-- Size bound for `encodeMinimalLE`: for `n < 2^(8*k + 7)`, `(encodeMinimalLE n).size ≤ k + 1`. -/
private theorem encodeMinimalLE_pos_size_le :
    ∀ (k : Nat) (n : Nat), n < 2 ^ (8 * k + 7) →
      (encodeMinimalLE (n : Int)).size ≤ k + 1 := by
  have hAbsSpec : ∀ (k : Nat) (m : Nat),
      0 < m → m < 2 ^ (8 * k + 7) →
      let bs := Stack.absToBytesLE m
      bs.length ≤ k + 1 ∧
      (bs.length = k + 1 →
        match bs.reverse with
        | last :: _ => (last &&& 0x80) = 0
        | [] => True) := by
    intro k
    induction k with
    | zero =>
        intro m hmPos hmLt
        have hm0 : m ≠ 0 := by omega
        have hm128 : m < 128 := by simpa using hmLt
        have hShift0 : m >>> 8 = 0 := by
          rw [Nat.shiftRight_eq_div_pow]; omega
        have hUnfold : Stack.absToBytesLE m = [UInt8.ofNat (m &&& 0xff)] := by
          conv => lhs; unfold Stack.absToBytesLE
          simp only [hm0, ↓reduceDIte, hShift0]
          unfold Stack.absToBytesLE; simp
        rw [hUnfold]
        refine ⟨by simp, fun _ => ?_⟩
        simp only [List.reverse_cons, List.reverse_nil, List.nil_append]
        have hM : m &&& 0xff = m := by
          have h256 : 0xff = 2 ^ 8 - 1 := by decide
          rw [h256, Nat.and_two_pow_sub_one_eq_mod, Nat.mod_eq_of_lt (by omega)]
        rw [hM]
        have hAndNat : (UInt8.ofNat m &&& 0x80).toNat = 0 := by
          have hOfNat : (UInt8.ofNat m).toNat = m := by
            change m % 256 = m
            exact Nat.mod_eq_of_lt (by omega)
          have h128 : (0x80 : UInt8).toNat = 2 ^ 7 := by decide
          rw [UInt8.toNat_and, hOfNat, h128]
          apply Nat.eq_of_testBit_eq
          intro j
          rw [Nat.testBit_and, Nat.testBit_two_pow, Nat.zero_testBit]
          by_cases hj : 7 = j
          · subst hj
            have h0 : m.testBit 7 = false := Nat.testBit_lt_two_pow (by omega : m < 2 ^ 7)
            simp [h0]
          · simp [hj]
        exact UInt8.toNat_inj.mp (by simpa using hAndNat)
    | succ k ih =>
        intro m hmPos hmLt
        have hm0 : m ≠ 0 := by omega
        have hUnfold : Stack.absToBytesLE m = UInt8.ofNat (m &&& 0xff) :: Stack.absToBytesLE (m >>> 8) := by
          conv => lhs; unfold Stack.absToBytesLE
          simp only [hm0, ↓reduceDIte]
        rw [hUnfold]
        by_cases hS0 : m >>> 8 = 0
        · rw [hS0]
          have hNil : Stack.absToBytesLE 0 = [] := by unfold Stack.absToBytesLE; simp
          rw [hNil]
          refine ⟨by simp, fun hEq => by simp at hEq⟩
        · have hSPos : 0 < m >>> 8 := Nat.pos_of_ne_zero hS0
          have hSLt : m >>> 8 < 2 ^ (8 * k + 7) := by
            rw [Nat.shiftRight_eq_div_pow]
            have hPow : 2 ^ (8 * (k + 1) + 7) = 2 ^ (8 * k + 7) * 2 ^ 8 := by
              rw [show 8 * (k + 1) + 7 = (8 * k + 7) + 8 by omega, Nat.pow_add]
            rw [hPow] at hmLt
            exact Nat.div_lt_of_lt_mul (by omega)
          have hRec := ih (m >>> 8) hSPos hSLt
          refine ⟨by simp only [List.length_cons]; omega, fun hEq => ?_⟩
          simp only [List.length_cons] at hEq
          have hRecLen : (Stack.absToBytesLE (m >>> 8)).length = k + 1 := by omega
          have hRecBit := hRec.2 hRecLen
          cases hRev : (Stack.absToBytesLE (m >>> 8)).reverse with
          | nil =>
              have := congrArg List.length hRev
              simp only [List.length_reverse, List.length_nil] at this
              omega
          | cons last tl =>
              rw [hRev] at hRecBit
              simp only [List.reverse_cons, hRev, List.cons_append]
              exact hRecBit
  intro k n hnLt
  by_cases hn0 : n = 0
  · subst hn0; change (0 : Nat) ≤ k + 1; omega
  · have hnPos : 0 < n := by omega
    have hSpec := hAbsSpec k n hnPos hnLt
    unfold encodeMinimalLE
    have hZ : ¬ ((n : Int) = 0) := by omega
    have hNeg : ¬ ((n : Int) < 0) := by omega
    simp only [hZ, ↓reduceIte, hNeg, Int.natAbs_natCast]
    cases hRev : (Stack.absToBytesLE n).reverse with
    | nil =>
        dsimp only; change (0 : Nat) ≤ k + 1; omega
    | cons last revBody =>
        dsimp only
        have hLenEq : (Stack.absToBytesLE n).length = revBody.length + 1 := by
          have := congrArg List.length hRev
          simp only [List.length_reverse, List.length_cons] at this
          exact this
        by_cases hFull : (Stack.absToBytesLE n).length = k + 1
        · have hBit0 := hSpec.2 hFull
          rw [hRev] at hBit0
          rw [if_neg (by simp [hBit0])]
          change (Stack.absToBytesLE n).toArray.size ≤ k + 1
          rw [List.size_toArray]; omega
        · by_cases hSign : (last &&& 0x80) ≠ 0
          · rw [if_pos hSign]
            change (revBody.reverse ++ [last, 0]).toArray.size ≤ k + 1
            rw [List.size_toArray]
            simp only [List.length_append, List.length_reverse, List.length_cons, List.length_nil]
            omega
          · rw [if_neg hSign]
            change (Stack.absToBytesLE n).toArray.size ≤ k + 1
            rw [List.size_toArray]; omega

theorem encodeMinimalLE_anySLowS_size_le_32 (x : Int) :
    (encodeMinimalLE (anySLowS (x % Secp256k1.CURVE_N))).size ≤ 32 := by
  have ⟨hLo, hHi, _⟩ := anyS_ecdsa_congruence (x - 1)
  have hSub : x - 1 + 1 = x := by omega
  rw [hSub] at hLo hHi
  let s := anySLowS (x % Secp256k1.CURVE_N)
  have hBound : Secp256k1.CURVE_N / 2 < (2 ^ 255 : Int) := by decide
  have hNatLt : s.toNat < 2 ^ (8 * 31 + 7) := by
    have hPowEq : (2 ^ (8 * 31 + 7) : Nat) = 2 ^ 255 := rfl
    rw [hPowEq]
    have h255 : ((2 ^ 255 : Nat) : Int) = (2 ^ 255 : Int) := by decide
    have hCast : (s.toNat : Int) = s := Int.toNat_of_nonneg hLo
    omega
  have hCast : (s.toNat : Int) = s := Int.toNat_of_nonneg hLo
  change (encodeMinimalLE s).size ≤ 32
  rw [← hCast]
  exact encodeMinimalLE_pos_size_le 31 s.toNat hNatLt

/-- Combined Stage 5: on `.vBigint s` with `(encodeMinimalLE s).size ≤ 32`,
`pushTxMinSplitOps 31 ++ pushTxSwapCatOps 31` produces `reverseBytes (encodeMinimalLE s)`. -/
private theorem runOps_pushTxMinimalBE31 (v : Int) (rest : List Value) (s : StackState)
    (hSz : (encodeMinimalLE v).size ≤ 32) (hStk : s.stack = .vBigint v :: rest) :
    runOps (pushTxMinSplitOps 31 ++ pushTxSwapCatOps 31) s =
      .ok { s with stack := .vBytes (reverseBytes (encodeMinimalLE v)) :: rest } := by
  let bs := encodeMinimalLE v
  rw [Stack.Eval.runOps_append, runOps_pushTxMinSplitOps_bigint 30 v rest s hStk]
  have hS1 := runOps_pushTxMinSplitOps_bytes 31 bs 0 rest
    { s with stack := .vBytes bs :: rest } (Nat.zero_le _) (by rw [byteArray_extract_full])
  rw [hS1]; dsimp only
  have hLen : (minSplitList bs 0 31).length = 31 := minSplitList_length bs 31 0
  rw [show pushTxSwapCatOps 31 = pushTxSwapCatOps (minSplitList bs 0 31).length by rw [hLen]]
  have hS2 := runOps_pushTxSwapCatOps (minSplitList bs 0 31)
    (bs.extract (minSplitRemOff bs 0 31) bs.size) rest
    { s with stack := .vBytes (bs.extract (minSplitRemOff bs 0 31) bs.size) ::
        ((minSplitList bs 0 31).map Value.vBytes ++ rest) } rfl
  rw [hS2]
  have hFold := foldl_minSplitList_eq_reverseBytes bs 31 0 (Nat.zero_le _) (by omega)
  rw [byteArray_extract_full] at hFold
  rw [hFold]

/-- Helper: `[OP_SIZE, swap, OP_CAT]` prepends `encodeMinimalLE bs.size` to `bs`. -/
private theorem runOps_prependLen (bs : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes bs :: rest) :
    runOps [.opcode "OP_SIZE", .swap, .opcode "OP_CAT"] s =
      .ok { s with stack := .vBytes (encodeMinimalLE bs.size ++ bs) :: rest } := by
  cases s; simp only at hStk; subst hStk
  have hN : asBytesNum? (.vBigint bs.size) = some (encodeMinimalLE bs.size) := asBytesNum_vBigint _
  have hB : asBytesNum? (.vBytes bs) = some bs := rfl
  simp only [runOps, stepNonIf, applySwap, runOpcode, liftBytesBin, popN,
    StackState.pop?, StackState.push, hN, hB]

/-- Helper: `[push pfx, swap, OP_CAT]` prepends `pfx` to `bs`. -/
private theorem runOps_prependConst (pfx bs : ByteArray) (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes bs :: rest) :
    runOps [.push (.bytes pfx), .swap, .opcode "OP_CAT"] s =
      .ok { s with stack := .vBytes (pfx ++ bs) :: rest } := by
  cases s; simp only at hStk; subst hStk
  simp only [runOps, stepNonIf, applySwap, runOpcode, liftBytesBin, popN,
    StackState.pop?, StackState.push, asBytesNum?, asBytes?]

/-- Stage 6: DER envelope construction + `OP_CHECKSIGVERIFY` against `anySPubKey`. -/
private theorem runOps_pushTxDerAndVerify (h pre : ByteArray) (flag : UInt8)
    (rest : List Value) (s : StackState)
    (hStk : s.stack = .vBytes (reverseBytes (encodeMinimalLE (anySScalar h))) :: .vBytes pre :: rest) :
    runOps (pushTxDerPreFlagOps ++ [.push (.bytes (ByteArray.mk #[flag]))] ++ pushTxDerPostFlagOps) s =
      if Crypto.checkSigTx s.preimage (anySDerSig h flag) anySPubKey then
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
  rw [hSplit, Stack.Eval.runOps_append, runOps_prependLen _ _ s hStk]; dsimp only
  rw [Stack.Eval.runOps_append, runOps_prependConst anySDerPrefix _ _ _ rfl]; dsimp only
  rw [Stack.Eval.runOps_append, runOps_prependLen _ _ _ rfl]; dsimp only
  rw [Stack.Eval.runOps_append, runOps_prependConst (ByteArray.mk #[0x30]) _ _ _ rfl]; dsimp only
  cases s with | mk stk alt o p preImg =>
  simp only at hStk; subst hStk
  simp only [anySDerSig, runOps, stepNonIf, runOpcode, liftBytesBin, popN,
    StackState.pop?, StackState.push, asBytesNum?, asBytes?]
  cases Crypto.checkSigTx preImg _ anySPubKey <;> rfl

/-- **Master Symbolic Execution Theorem for the 422-Byte `OP_PUSH_TX` Blob.**

For **every** preimage `pre` with `(Crypto.hash256 pre).size = 32`, **every** sighash
flag byte `flag : UInt8`, and **every** stack tail `rest`, running the exact decoded
316-op `pushTxLowSOps flag` on `.vBytes pre :: rest` evaluates deterministically to
`OP_CHECKSIGVERIFY(anySDerSig (hash256 pre) flag, anySPubKey)` under `s.preimage` and leaves `s` untouched
on acceptance (or `.error .assertFailed` on rejection). -/
theorem runOps_pushTxLowSOps_eq (flag : UInt8) (pre : ByteArray) (rest : List Value) (s : StackState)
    (hHash32 : (Crypto.hash256 pre).size = 32)
    (hStk : s.stack = .vBytes pre :: rest) :
    runOps (pushTxLowSOps flag) s =
      if Crypto.checkSigTx s.preimage (anySDerSig (Crypto.hash256 pre) flag) anySPubKey then .ok s
      else .error .assertFailed := by
  unfold pushTxLowSOps pushTxPrefixOps
  simp only [List.append_assoc]
  rw [Stack.Eval.runOps_append, runOps_pushTxHashOps pre rest s hStk]; dsimp only
  rw [← List.append_assoc (pushTxSplit1Ops 31) (pushTxSwapCatOps 31),
    Stack.Eval.runOps_append, runOps_pushTxRev32 (Crypto.hash256 pre) (.vBytes pre :: rest) _ hHash32 rfl]
  dsimp only
  rw [Stack.Eval.runOps_append, runOps_pushTxToZPlus1 (Crypto.hash256 pre) (.vBytes pre :: rest) _ rfl]
  dsimp only
  rw [Stack.Eval.runOps_append,
    runOps_pushTxLowSReduce (beUnsignedInt (Crypto.hash256 pre) + 1)
      (by have := beUnsignedInt_nonneg (Crypto.hash256 pre); omega) (.vBytes pre :: rest) _ rfl]
  dsimp only
  rw [← List.append_assoc (pushTxMinSplitOps 31) (pushTxSwapCatOps 31),
    Stack.Eval.runOps_append,
    runOps_pushTxMinimalBE31 (anySScalar (Crypto.hash256 pre)) (.vBytes pre :: rest) _
      (encodeMinimalLE_anySLowS_size_le_32 _) rfl]
  dsimp only
  have hTail := runOps_pushTxDerAndVerify (Crypto.hash256 pre) pre flag rest
    { s with stack := .vBytes (reverseBytes (encodeMinimalLE (anySScalar (Crypto.hash256 pre)))) :: .vBytes pre :: rest }
    rfl
  simp only [List.append_assoc, List.singleton_append] at hTail ⊢
  rw [hTail]
  have hEqS : ({ s with stack := .vBytes pre :: rest } : StackState) = s := by
    cases s; simp only at hStk; subst hStk; rfl
  rw [hEqS]

/-! ## 7. Direct Zero-Axiom Discharge of `PushTxBindingSoundFor` -/

/-- Transaction-indexed semantic consistency between the abstract `authBackend`,
`hashBackend`, and `preimageBackend` oracles for a transaction context `txCtx` and
sighash flag byte `flag`:
1. `hash256` always returns a 32-byte digest.
2. Checking the derived Any-S low-S DER signature `anySDerSig (hash256 pre) flag`
   under `anySPubKey` at `txCtx` agrees with `Crypto.checkPreimageTx txCtx pre`. -/
structure PushTxOracleConsistentFor (txCtx : ByteArray) (flag : UInt8) : Prop where
  hash256_size : ∀ pre : ByteArray, (Crypto.hash256 pre).size = 32
  checkSig_anyS_eq_checkPreimage : ∀ pre : ByteArray,
    Crypto.checkSigTx txCtx (anySDerSig (Crypto.hash256 pre) flag) anySPubKey =
      Crypto.checkPreimageTx txCtx pre

/-- Legacy `ByteArray.empty`-context abbreviation for `PushTxOracleConsistentFor`. -/
abbrev PushTxOracleConsistent (flag : UInt8) : Prop :=
  PushTxOracleConsistentFor ByteArray.empty flag

/-- **Direct Wave 67 Tx-Indexed Discharge of `PushTxBindingSoundFor` for the 422-Byte `OP_PUSH_TX` Blob.** -/
theorem pushTxBindingSoundFor_lowS (txCtx : ByteArray) (flag : Option Nat)
    (hf : validPushTxFlagByte (pushTxFlagByte flag))
    (hOracle : PushTxOracleConsistentFor txCtx (pushTxFlagByte flag)) :
    PushTxBindingSoundFor txCtx
      (Lower.checkPreimageBindingBytesFor flag .lowS)
      (pushTxLowSOps (pushTxFlagByte flag)) where
  emittable := compEmittableOpsExt_pushTxLowSOps (pushTxFlagByte flag) hf
  emitEq    := emitOps_pushTxLowSOps_for flag hf
  canonFix  := canonOpsExt_pushTxLowSOps (pushTxFlagByte flag) hf
  runSpec   := fun pre rest s hPre hStk => by
    rw [runOps_pushTxLowSOps_eq (pushTxFlagByte flag) pre rest s (hOracle.hash256_size pre) hStk,
      hPre, hOracle.checkSig_anyS_eq_checkPreimage pre]

/-- Legacy `ByteArray.empty`-context specialization of `pushTxBindingSoundFor_lowS`. -/
theorem pushTxBindingSound_lowS (flag : Option Nat)
    (hf : validPushTxFlagByte (pushTxFlagByte flag))
    (hOracle : PushTxOracleConsistent (pushTxFlagByte flag)) :
    PushTxBindingSound
      (Lower.checkPreimageBindingBytesFor flag .lowS)
      (pushTxLowSOps (pushTxFlagByte flag)) :=
  pushTxBindingSoundFor_lowS ByteArray.empty flag hf hOracle

end CompSim
end RunarVerification.Stack
