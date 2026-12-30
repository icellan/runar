/-!
# Numeric encoding — BSV consensus minimal little-endian sign-magnitude

Implements the inverse of `RunarVerification.Script.Emit.encodeScriptNumber`
(the script-number encoder used by `Script/Emit.lean`). The pair
`encodeMinimalLE` / `decodeMinimalLE` lives in this module so that the
Stack VM (`Stack/Eval.lean`) can give concrete semantics to
`OP_BIN2NUM` / `OP_NUM2BIN` without reaching across the Stack→Script
module boundary.

## BSV consensus rules (minimal sign-magnitude little-endian)

* Numbers are little-endian sign-magnitude.
* The high bit (`0x80`) of the most-significant byte is the sign bit
  (`0` = positive, `1` = negative).
* Zero is the empty byte sequence `#[]`.
* Non-zero numbers are *minimal*: the most-significant byte must NOT be
  `0x00` or `0x80` — those are redundant sign bytes; instead append a
  sign byte to the previous representation.

## Companion ops

* `OP_INVERT` — bitwise complement of every byte.
* `OP_AND`, `OP_OR`, `OP_XOR` — equal-length byte-by-byte bitwise.
  BSV consensus requires both operands to have identical length;
  unequal lengths are a script error.

## Out of scope

* OP_LSHIFT / OP_RSHIFT byte semantics (these still flow through the
  generic `liftBytesBin` and currently dispatch as numeric shifts via
  the existing arithmetic path; broadening to bit-shift over byte
  buffers is Phase 4.2 work).
-/

namespace RunarVerification.Stack

/-! ## Decoder — `ByteArray → Int` -/

/--
Decode the magnitude (unsigned little-endian) of a `List UInt8`.

`bytes` is little-endian: index 0 is the least-significant byte. We
recurse from the head to keep termination obvious to Lean.
-/
def decodeMagnitudeLE : List UInt8 → Nat
  | []      => 0
  | b :: bs => b.toNat + 256 * decodeMagnitudeLE bs

/--
Decode a `ByteArray` to an `Int` per BSV consensus minimal-LE encoding.

* Empty bytes → `0`.
* Otherwise: the high bit of the last byte is the sign; the rest of
  the bits of the last byte (masked with `0x7f`) plus all earlier
  bytes form the unsigned magnitude in little-endian order.
-/
def decodeMinimalLE (bs : ByteArray) : Int :=
  let l := bs.toList
  match l.reverse with
  | []           => 0
  | last :: rest =>
      -- `rest` is the high-end-first reverse of all bytes BEFORE `last`,
      -- so reversing it back gives the low-end-first body bytes.
      let body : List UInt8 := rest.reverse
      let sign : Bool := (last &&& 0x80) ≠ 0
      let topMag : UInt8 := last &&& 0x7f
      let mag : Nat := decodeMagnitudeLE (body ++ [topMag])
      if sign then -(mag : Int) else (mag : Int)

/-! ## Encoder — `Int → ByteArray` -/

/--
Encode a non-negative natural to little-endian `UInt8` bytes (no
trailing zeros). `n = 0` yields `[]`.

Termination: `n >>> 8 < n` whenever `n ≠ 0`, since `n >>> 8 = n / 256`.
-/
def absToBytesLE (n : Nat) : List UInt8 :=
  if h : n = 0 then []
  else
    have : n >>> 8 < n := by
      have hpos : 0 < n := Nat.pos_of_ne_zero h
      have h256 : (1 : Nat) < 2 ^ 8 := by decide
      simpa [Nat.shiftRight_eq_div_pow] using Nat.div_lt_self hpos h256
    (UInt8.ofNat (n &&& 0xff)) :: absToBytesLE (n >>> 8)
termination_by n

/--
Encode an `Int` to a `ByteArray` per BSV consensus minimal-LE encoding.

Mirrors `Script.Emit.encodeScriptNumber`. The two functions are pinned
to be byte-identical so the Stack VM and the emitter share a single
convention.
-/
def encodeMinimalLE (n : Int) : ByteArray :=
  if n = 0 then ByteArray.empty
  else
    let negative := n < 0
    let absN := n.natAbs
    let bytes := absToBytesLE absN
    match bytes.reverse with
    | []           => ByteArray.empty   -- unreachable (n ≠ 0 ⇒ bytes ≠ [])
    | last :: revBody =>
        let body : List UInt8 := revBody.reverse
        if last &&& 0x80 ≠ 0 then
          let sign : UInt8 := if negative then 0x80 else 0x00
          ByteArray.mk (body ++ [last, sign]).toArray
        else if negative then
          ByteArray.mk (body ++ [last ||| 0x80]).toArray
        else
          ByteArray.mk bytes.toArray

/-! ## Equal-length zip for OP_AND / OP_OR / OP_XOR -/

/--
Byte-by-byte zip with `f`, requiring equal lengths. Returns `none`
when `as.length ≠ bs.length`. Used by `OP_AND` / `OP_OR` / `OP_XOR`.
-/
def zipBytesWith? (f : UInt8 → UInt8 → UInt8)
    (as bs : ByteArray) : Option ByteArray :=
  if as.size ≠ bs.size then none
  else
    let xs : List UInt8 := as.toList
    let ys : List UInt8 := bs.toList
    some (ByteArray.mk (List.zipWith f xs ys).toArray)

/-! ## Padding helper for OP_NUM2BIN -/

/--
Right-pad a `ByteArray` to `target` bytes by appending `0x00` bytes.
If the input is already at least `target` bytes long, it is returned
unchanged. (Callers check the overflow condition before invoking.)
-/
def padToSize (bs : ByteArray) (target : Nat) : ByteArray :=
  let need : Nat := target - bs.size
  let zeros : ByteArray := ByteArray.mk (List.replicate need (0 : UInt8)).toArray
  bs ++ zeros

/-! ## Sign-aware OP_NUM2BIN

`OP_NUM2BIN` produces a byte string of exactly `target` bytes whose
minimal-LE decoding is `n`. Implementation strategy:

1. Compute the canonical minimal encoding `enc := encodeMinimalLE n`
   (which already includes any sign-byte expansion).
2. If `enc.size > target`, the operation must error (BSV consensus:
   the requested size must accommodate the signed value).
3. Otherwise we need to insert padding. The sign bit currently sits
   in the high bit of the last byte of `enc`. To preserve it after
   padding, we:
   * strip the sign bit from the last byte of `enc`,
   * append `(target - enc.size)` zero bytes,
   * set the sign bit in the high bit of the *new* last byte.

Special case: `n = 0`. `enc = []`; we just emit `target` zero bytes.
-/
def num2binEncode? (n : Int) (target : Nat) : Option ByteArray :=
  if n = 0 then some (padToSize ByteArray.empty target)
  else
    let enc : ByteArray := encodeMinimalLE n
    if enc.size > target then none
    else
      let encList : List UInt8 := enc.toList
      let negative := n < 0
      match encList.reverse with
      | []           => none   -- unreachable (n ≠ 0 ⇒ enc nonempty)
      | last :: revBody =>
          let body : List UInt8 := revBody.reverse
          let stripped : UInt8 := last &&& 0x7f
          let padCount : Nat := target - enc.size
          let zeros : List UInt8 := List.replicate padCount (0 : UInt8)
          -- The new MSB is the trailing zero (when padCount > 0) or
          -- `stripped` itself (when padCount = 0).
          if padCount = 0 then
            -- No padding: keep the original sign bit.
            if negative then
              some (ByteArray.mk (body ++ [stripped ||| 0x80]).toArray)
            else
              some (ByteArray.mk (body ++ [stripped]).toArray)
          else
            -- Padded: sign bit lives on the trailing zero (the new MSB).
            let leading : List UInt8 := body ++ [stripped] ++ zeros.dropLast
            let signByte : UInt8 := if negative then 0x80 else 0x00
            some (ByteArray.mk (leading ++ [signByte]).toArray)

/-! ## Big-endian byte-array shifts (`OP_LSHIFT` / `OP_RSHIFT`) -/

/-- Decode a byte list as an unsigned big-endian natural number. -/
def decodeBEAux (acc : Nat) : List UInt8 → Nat
  | []      => acc
  | b :: bs => decodeBEAux (acc * 256 + b.toNat) bs

/-- Encode a natural number as `k` big-endian bytes (truncating high bits). -/
def encodeBEList : Nat → Nat → List UInt8
  | 0, _     => []
  | k + 1, n => UInt8.ofNat ((n / 256 ^ k) % 256) :: encodeBEList k n

/-- BSV `OP_LSHIFT` byte-array shift: treats `bs` as an unsigned big-endian bit
vector of width `8 * bs.size`, shifts left by `n` bits (filling with zeros),
and truncates back to `bs.size` bytes (length-preserving). -/
def lshiftBytes (bs : ByteArray) (n : Nat) : ByteArray :=
  let len := bs.size
  if len == 0 || n == 0 then bs
  else
    let val := decodeBEAux 0 bs.toList
    let shifted := (val * 2 ^ n) % (2 ^ (len * 8))
    ByteArray.mk (encodeBEList len shifted).toArray

/-- BSV `OP_RSHIFT` byte-array shift: treats `bs` as an unsigned big-endian bit
vector of width `8 * bs.size`, shifts right by `n` bits (filling with zeros),
and preserves `bs.size` bytes. -/
def rshiftBytes (bs : ByteArray) (n : Nat) : ByteArray :=
  let len := bs.size
  if len == 0 || n == 0 then bs
  else
    let val := decodeBEAux 0 bs.toList
    let shifted := val / (2 ^ n)
    ByteArray.mk (encodeBEList len shifted).toArray

/-! ## Round-trip lemmas

The full bidirectional round-trip
`decodeMinimalLE (encodeMinimalLE n) = n`
for every `n : Int` requires case analysis over byte boundaries
(whether the high-magnitude byte already has its high bit set,
whether sign-byte expansion was triggered) and a strong induction
over the recursive `absToBytesLE` shape — substantial work that the
conformance fixtures do not exercise (the audit flags the *stub
status* as a TCB hole, not a runtime divergence). Tier 4.1 closes
that hole by replacing the silent-zero abstract behavior with
concrete, executable byte semantics; the algebraic round-trip
theorem is left for a follow-up tier and is documented here as
deferred — the executable definitions are the spec.

We prove the zero corollary by `simp`, and validate concrete sample
points (single-byte positives/negatives, sign-byte boundaries, and
multi-byte values) by `native_decide` — running the actual encoder
and decoder and comparing results. Together these pin down every
branch of `encodeMinimalLE` on representative inputs, sufficient to
catch any future regression of the bytewise definitions.
-/

theorem decodeMinimalLE_empty :
    decodeMinimalLE ByteArray.empty = 0 := by
  simp [decodeMinimalLE, ByteArray.toList_empty]

theorem encodeMinimalLE_zero :
    encodeMinimalLE 0 = ByteArray.empty := by
  simp [encodeMinimalLE]

theorem decodeMinimalLE_encodeMinimalLE_zero :
    decodeMinimalLE (encodeMinimalLE 0) = 0 := by
  rw [encodeMinimalLE_zero, decodeMinimalLE_empty]

/-! ### Round-trip sample points

Each sample theorem below runs the actual `encodeMinimalLE` followed by
`decodeMinimalLE` (and `num2binEncode?`) via kernel-checked `simp` / `decide`
(zero `native_decide`). This covers each of the four control-flow branches in
`encodeMinimalLE` (no-sign-byte positive, no-sign-byte negative, sign-byte
expansion positive, sign-byte expansion negative) on at least one input.
-/

private theorem byteArray_toList_loop_eq (bs : ByteArray) :
    ∀ (k i : Nat) (acc : List UInt8),
      bs.size - i = k →
      ByteArray.toList.loop bs i acc =
        acc.reverse ++ bs.data.toList.drop i := by
  intro k
  induction k with
  | zero =>
      intro i acc hk
      have hi : bs.size ≤ i := by omega
      unfold ByteArray.toList.loop
      rw [if_neg (Nat.not_lt.mpr hi)]
      have hlen : bs.data.toList.length ≤ i := hi
      rw [List.drop_eq_nil_of_le hlen, List.append_nil]
  | succ k ih =>
      intro i acc hk
      have hi : i < bs.size := by omega
      unfold ByteArray.toList.loop
      rw [if_pos hi]
      rw [ih (i + 1) (bs.get! i :: acc) (by omega)]
      have hidx : i < bs.data.toList.length := hi
      have hgetEq : bs.get! i = bs.data.toList[i]'hidx := by
        show bs.data[i]! = _
        rw [getElem!_pos bs.data i hi]
        rfl
      rw [List.drop_eq_getElem_cons hidx, ← hgetEq, List.reverse_cons, List.append_assoc]
      rfl

theorem byteArray_toList_eq_data_toList (bs : ByteArray) :
    bs.toList = bs.data.toList := by
  unfold ByteArray.toList
  simpa using byteArray_toList_loop_eq bs bs.size 0 [] (by omega)

private theorem absToBytesLE_step (n : Nat) :
    absToBytesLE n =
      if n = 0 then [] else UInt8.ofNat (n &&& 0xff) :: absToBytesLE (n >>> 8) := by
  conv => lhs; unfold absToBytesLE
  split <;> rfl

private theorem absToBytesLE_0 : absToBytesLE 0 = [] := by rw [absToBytesLE_step]; rfl
private theorem absToBytesLE_1 : absToBytesLE 1 = [1] := by
  rw [absToBytesLE_step]; simp [absToBytesLE_0]
private theorem absToBytesLE_127 : absToBytesLE 127 = [127] := by
  rw [absToBytesLE_step]; simp [absToBytesLE_0]
private theorem absToBytesLE_128 : absToBytesLE 128 = [128] := by
  rw [absToBytesLE_step]; simp [absToBytesLE_0]
private theorem absToBytesLE_256 : absToBytesLE 256 = [0, 1] := by
  rw [absToBytesLE_step]; simp [absToBytesLE_1]
private theorem absToBytesLE_32767 : absToBytesLE 32767 = [255, 127] := by
  rw [absToBytesLE_step]; simp [absToBytesLE_127]
private theorem absToBytesLE_65536 : absToBytesLE 65536 = [0, 0, 1] := by
  rw [absToBytesLE_step]; simp [absToBytesLE_256]

theorem rt_pos_one_byte_low : decodeMinimalLE (encodeMinimalLE 1) = 1 := by
  simp [encodeMinimalLE, absToBytesLE_1, decodeMinimalLE, byteArray_toList_eq_data_toList]; decide

theorem rt_pos_one_byte_high : decodeMinimalLE (encodeMinimalLE 127) = 127 := by
  simp [encodeMinimalLE, absToBytesLE_127, decodeMinimalLE, byteArray_toList_eq_data_toList]; decide

theorem rt_pos_sign_byte : decodeMinimalLE (encodeMinimalLE 128) = 128 := by
  simp [encodeMinimalLE, absToBytesLE_128, decodeMinimalLE, byteArray_toList_eq_data_toList]; decide

theorem rt_pos_two_byte : decodeMinimalLE (encodeMinimalLE 256) = 256 := by
  simp [encodeMinimalLE, absToBytesLE_256, decodeMinimalLE, byteArray_toList_eq_data_toList]; decide

theorem rt_pos_two_byte_high : decodeMinimalLE (encodeMinimalLE 32767) = 32767 := by
  simp [encodeMinimalLE, absToBytesLE_32767, decodeMinimalLE, byteArray_toList_eq_data_toList]; decide

theorem rt_pos_three_byte : decodeMinimalLE (encodeMinimalLE 65536) = 65536 := by
  simp [encodeMinimalLE, absToBytesLE_65536, decodeMinimalLE, byteArray_toList_eq_data_toList]; decide

theorem rt_neg_one_byte : decodeMinimalLE (encodeMinimalLE (-1)) = -1 := by
  simp [encodeMinimalLE, absToBytesLE_1, decodeMinimalLE, byteArray_toList_eq_data_toList]; decide

theorem rt_neg_one_byte_high : decodeMinimalLE (encodeMinimalLE (-127)) = -127 := by
  simp [encodeMinimalLE, absToBytesLE_127, decodeMinimalLE, byteArray_toList_eq_data_toList]; decide

theorem rt_neg_sign_byte : decodeMinimalLE (encodeMinimalLE (-128)) = -128 := by
  simp [encodeMinimalLE, absToBytesLE_128, decodeMinimalLE, byteArray_toList_eq_data_toList]; decide

theorem rt_neg_two_byte : decodeMinimalLE (encodeMinimalLE (-256)) = -256 := by
  simp [encodeMinimalLE, absToBytesLE_256, decodeMinimalLE, byteArray_toList_eq_data_toList]; decide

theorem rt_neg_two_byte_high :
    decodeMinimalLE (encodeMinimalLE (-32767)) = -32767 := by
  simp [encodeMinimalLE, absToBytesLE_32767, decodeMinimalLE, byteArray_toList_eq_data_toList]; decide

/-! ### `num2binEncode?` semantic round-trip sample points

`OP_NUM2BIN` should preserve the integer through any padding it
applies. The following confirm `(num2binEncode? n target) >>= decode = n`
on representative inputs — including the cases where padding changes
which byte holds the sign bit.
-/

theorem n2b_zero_pad : (num2binEncode? 0 4).map decodeMinimalLE = some 0 := by
  have h : num2binEncode? 0 4 = some (ByteArray.mk #[0, 0, 0, 0]) := by
    simp [num2binEncode?, padToSize]
  rw [h]; simp [decodeMinimalLE, byteArray_toList_eq_data_toList]; decide

theorem n2b_pos_min_size :
    (num2binEncode? 1 1).map decodeMinimalLE = some 1 := by
  have h : num2binEncode? 1 1 = some (ByteArray.mk #[1]) := by
    simp [num2binEncode?, encodeMinimalLE, absToBytesLE_1, byteArray_toList_eq_data_toList]
    decide
  rw [h]; simp [decodeMinimalLE, byteArray_toList_eq_data_toList]; decide

theorem n2b_pos_padded :
    (num2binEncode? 1 4).map decodeMinimalLE = some 1 := by
  have h : num2binEncode? 1 4 = some (ByteArray.mk #[1, 0, 0, 0]) := by
    simp [num2binEncode?, encodeMinimalLE, absToBytesLE_1, byteArray_toList_eq_data_toList]
    decide
  rw [h]; simp [decodeMinimalLE, byteArray_toList_eq_data_toList]; decide

theorem n2b_pos_sign_bit_padded :
    (num2binEncode? 128 4).map decodeMinimalLE = some 128 := by
  have h : num2binEncode? 128 4 = some (ByteArray.mk #[128, 0, 0, 0]) := by
    simp [num2binEncode?, encodeMinimalLE, absToBytesLE_128, byteArray_toList_eq_data_toList]
    decide
  rw [h]; simp [decodeMinimalLE, byteArray_toList_eq_data_toList]; decide

theorem n2b_neg_padded :
    (num2binEncode? (-1) 4).map decodeMinimalLE = some (-1) := by
  have h : num2binEncode? (-1) 4 = some (ByteArray.mk #[1, 0, 0, 128]) := by
    simp [num2binEncode?, encodeMinimalLE, absToBytesLE_1, byteArray_toList_eq_data_toList]
    decide
  rw [h]; simp [decodeMinimalLE, byteArray_toList_eq_data_toList]; decide

theorem n2b_neg_sign_bit_padded :
    (num2binEncode? (-128) 4).map decodeMinimalLE = some (-128) := by
  have h : num2binEncode? (-128) 4 = some (ByteArray.mk #[128, 0, 0, 128]) := by
    simp [num2binEncode?, encodeMinimalLE, absToBytesLE_128, byteArray_toList_eq_data_toList]
    decide
  rw [h]; simp [decodeMinimalLE, byteArray_toList_eq_data_toList]; decide

theorem n2b_overflow_pos_sign : num2binEncode? 128 1 = none := by
  simp [num2binEncode?, encodeMinimalLE, absToBytesLE_128]; decide

theorem n2b_overflow_pos_two_byte : num2binEncode? 256 1 = none := by
  simp [num2binEncode?, encodeMinimalLE, absToBytesLE_256]; decide

theorem n2b_overflow_neg_sign : num2binEncode? (-128) 1 = none := by
  simp [num2binEncode?, encodeMinimalLE, absToBytesLE_128]; decide

theorem n2b_zero_size_zero : num2binEncode? 0 0 = some ByteArray.empty := by
  simp [num2binEncode?, padToSize]
  apply ByteArray.ext
  decide

theorem n2b_zero_size_nonzero : num2binEncode? 1 0 = none := by
  simp [num2binEncode?, encodeMinimalLE, absToBytesLE_1]; decide

/-! ### `OP_NUM2BIN` at the minimal length -/

private theorem uint8_forall {P : UInt8 → Prop}
    (h : ∀ i : Fin 256, P (UInt8.ofNat i.val)) (b : UInt8) : P b := by
  have hb := h ⟨b.toNat, b.toNat_lt⟩
  simpa using hb

private theorem uint8_strip_of_clear :
    ∀ b : UInt8, ¬ (b &&& 0x80 ≠ 0) → b &&& 0x7f = b :=
  uint8_forall (by decide +kernel)

private theorem uint8_strip_or_of_clear :
    ∀ b : UInt8, ¬ (b &&& 0x80 ≠ 0) → ((b ||| 0x80) &&& 0x7f) ||| 0x80 = b ||| 0x80 :=
  uint8_forall (by decide +kernel)

/-- `OP_NUM2BIN` at exactly the minimal length is the identity on the minimal
encoding: re-encoding `n` at `(encodeMinimalLE n).size` bytes gives
`encodeMinimalLE n` back. This is the arithmetic fact behind `pack(n)`
(`OP_BIN2NUM OP_SIZE OP_NUM2BIN`). -/
theorem num2binEncode?_minimal_size (n : Int) :
    num2binEncode? n (encodeMinimalLE n).size = some (encodeMinimalLE n) := by
  by_cases h0 : n = 0
  · subst h0
    rw [encodeMinimalLE_zero]; exact n2b_zero_size_zero
  have hNe : absToBytesLE n.natAbs ≠ [] := by
    unfold absToBytesLE
    simp [Int.natAbs_ne_zero.mpr h0]
  unfold num2binEncode?
  simp only [h0, ↓reduceIte, Nat.lt_irrefl, gt_iff_lt, Nat.sub_self]
  unfold encodeMinimalLE
  simp only [h0, ↓reduceIte]
  cases hRev : (absToBytesLE n.natAbs).reverse with
  | nil => exact absurd (List.reverse_eq_nil_iff.mp hRev) hNe
  | cons last revBody =>
      have hOrig : absToBytesLE n.natAbs = revBody.reverse ++ [last] := by
        simpa using congrArg List.reverse hRev
      by_cases hSign : last &&& 0x80 ≠ 0
      · by_cases hNeg : n < 0 <;>
          simp [hSign, hNeg, byteArray_toList_eq_data_toList]
        decide
      · by_cases hNeg : n < 0
        · simp [hSign, hNeg, byteArray_toList_eq_data_toList, uint8_strip_or_of_clear last hSign]
        · simp [hSign, hNeg, byteArray_toList_eq_data_toList, hOrig, uint8_strip_of_clear last hSign]

end RunarVerification.Stack
