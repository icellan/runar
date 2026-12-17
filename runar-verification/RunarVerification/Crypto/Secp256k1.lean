/-!
# Crypto.Secp256k1 — concrete secp256k1 primitive specs

Concrete `def`s for the 10 secp256k1 EC primitives that previously
appeared as bare `axiom`s in `RunarVerification.ANF.Eval` (`Crypto`
namespace).

This module **does not** depend on the ANF interpreter, the Stack
layer, or the Pipeline. It is a leaf module of pure
`ByteArray` / `Int` algorithms. `ANF/Eval.lean` imports this module
and rebinds the named primitives in its own `Crypto` namespace so the
client surface (`Crypto.ecAdd`, `Crypto.ecMul`, etc.) is unchanged.

## What ships here

* `ecAdd`, `ecMul`, `ecMulGen`, `ecNegate`, `ecOnCurve`,
  `ecModReduce`, `ecEncodeCompressed`, `ecMakePoint`, `ecPointX`,
  `ecPointY` — concrete implementations of the 10 secp256k1 primitives.

## Reference

* SEC 2 v2 secp256k1 parameters: field modulus
  `p = 2^256 − 2^32 − 977`, group order `n`, generator `G`.
* Rúnar `Point` byte convention: 64 bytes `= x[32] || y[32]`, each
  coordinate big-endian unsigned, no SEC prefix byte
  (see `packages/runar-lang/src/ec.ts`).
* TypeScript codegen the spec must agree with at the byte level
  (proved by `Stack.Ec.runOps_emitEc*_eq` at the codegen-to-spec
  tier): `packages/runar-compiler/src/passes/ec-codegen.ts`.

## Totality note

`ecMul` is a 256-iteration square-and-multiply loop with an explicit
`termination_by 256 - iter` measure. Field inversion in `ecAdd`
uses Fermat's little theorem (`a^(p-2) mod p`); this is total but
intentionally inefficient to evaluate — soundness over speed.
Degenerate group-law cases (point at infinity, equal-x with
opposite y) are mapped to a sentinel zero point so every def is a
total `ByteArray → ByteArray` function.

## Scope (B4-a)

This file lands the concrete spec defs only. The codegen-to-spec
linking theorems (`runOps_emitEcAdd_eq`, ...) live in `Stack/Ec.lean`
(currently axioms in `Crypto/Spec.lean §6`). Phase B4 (Tier 3)
discharges those against the spec defs landed here. The result is
−10 axioms in `ANF/Eval.lean` (the ten bare `axiom ec*` lines are
replaced with `def`s that delegate here).
-/

namespace RunarVerification.Crypto.Secp256k1

/-! ## SEC 2 v2 secp256k1 parameters -/

/-- secp256k1 field modulus `p = 2^256 − 2^32 − 977`. -/
def FIELD_P : Int :=
  0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f

/-- secp256k1 group order `n`. -/
def CURVE_N : Int :=
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141

/-- Generator x-coordinate. -/
def GEN_X : Int :=
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798

/-- Generator y-coordinate. -/
def GEN_Y : Int :=
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8

/-! ## Field arithmetic mod `FIELD_P` -/

/-- Canonical mod: `((a % p) + p) % p`, kept in the range `[0, p)`. -/
def fieldMod (a : Int) : Int :=
  ((a % FIELD_P) + FIELD_P) % FIELD_P

def fieldAdd (a b : Int) : Int := fieldMod (a + b)
def fieldSub (a b : Int) : Int := fieldMod (a - b)
def fieldMul (a b : Int) : Int := fieldMod (a * b)

/-- Modular exponentiation by a non-negative `Nat`. Recursive on the
exponent. Used by `fieldInv` (Fermat's little theorem). -/
def fieldPowNat (a : Int) : Nat → Int
  | 0     => 1
  | n + 1 => fieldMul a (fieldPowNat a n)

/-- Modular inverse via Fermat's little theorem: `a^(p-2) mod p`.
Totality is the priority; compiled execution uses `fieldInvFast` via `@[csimp]`. -/
def fieldInv (a : Int) : Int :=
  fieldPowNat (fieldMod a) (FIELD_P - 2).toNat

/-- Fast binary modular exponentiation mod `FIELD_P` (`O(log exp)` steps). -/
def fieldPowFast (fuel : Nat) (base : Int) (exp : Nat) : Int :=
  match fuel with
  | 0 => 1
  | fuel' + 1 =>
      if exp = 0 then 1
      else
        let half := fieldPowFast fuel' base (exp / 2)
        let sq := fieldMul half half
        if exp % 2 = 1 then fieldMul sq base else sq

/-- Executable O(256)-step modular inverse matching `fieldInv`. -/
def fieldInvFast (a : Int) : Int :=
  fieldPowFast 256 (fieldMod a) (FIELD_P - 2).toNat

private theorem fieldMod_eq_emod (x : Int) : fieldMod x = x % FIELD_P := by
  unfold fieldMod
  have hp : (0 : Int) < FIELD_P := by unfold FIELD_P; omega
  have h0 : 0 ≤ x % FIELD_P := Int.emod_nonneg x (by omega)
  have h1 : x % FIELD_P < FIELD_P := Int.emod_lt_of_pos x hp
  rw [Int.add_emod_right, Int.emod_eq_of_lt h0 h1]

private theorem fieldMul_eq_emod (x y : Int) : fieldMul x y = (x * y) % FIELD_P := by
  unfold fieldMul; exact fieldMod_eq_emod (x * y)

private theorem fieldMul_comm (x y : Int) : fieldMul x y = fieldMul y x := by
  rw [fieldMul_eq_emod, fieldMul_eq_emod, Int.mul_comm]

private theorem fieldMul_assoc (x y z : Int) :
    fieldMul (fieldMul x y) z = fieldMul x (fieldMul y z) := by
  rw [fieldMul_eq_emod, fieldMul_eq_emod, fieldMul_eq_emod, fieldMul_eq_emod]
  rw [Int.mul_emod (x * y % FIELD_P) z, Int.emod_emod, ← Int.mul_emod]
  rw [Int.mul_emod x (y * z % FIELD_P), Int.emod_emod, ← Int.mul_emod, Int.mul_assoc]

private theorem fieldMul_one_right (x : Int) : fieldMul x 1 = fieldMod x := by
  rw [fieldMul_eq_emod, fieldMod_eq_emod, Int.mul_one]

private theorem fieldMul_one_left (x : Int) : fieldMul 1 x = fieldMod x := by
  rw [fieldMul_eq_emod, fieldMod_eq_emod, Int.one_mul]

private theorem fieldMod_fieldMul (x y : Int) : fieldMod (fieldMul x y) = fieldMul x y := by
  rw [fieldMod_eq_emod, fieldMul_eq_emod, Int.emod_emod]

private theorem fieldPowNat_mod (b : Int) :
    ∀ n : Nat, fieldMod (fieldPowNat b n) = fieldPowNat b n
  | 0 => by
      simp only [fieldPowNat, fieldMod_eq_emod]
      have hp : (1 : Int) < FIELD_P := by unfold FIELD_P; omega
      exact Int.emod_eq_of_lt (by omega) hp
  | n + 1 => by
      simp only [fieldPowNat]
      exact fieldMod_fieldMul b (fieldPowNat b n)

private theorem fieldPowNat_add (b : Int) :
    ∀ m n : Nat, fieldPowNat b (m + n) = fieldMul (fieldPowNat b m) (fieldPowNat b n)
  | 0, n => by
      simp only [Nat.zero_add, fieldPowNat, fieldMul_one_left]
      exact (fieldPowNat_mod b n).symm
  | m + 1, n => by
      rw [Nat.succ_add, fieldPowNat, fieldPowNat, fieldPowNat_add b m n, fieldMul_assoc]

private theorem fieldPowFast_eq_powNat (b : Int) :
    ∀ (fuel exp : Nat), exp < 2 ^ fuel → fieldPowFast fuel b exp = fieldPowNat b exp
  | 0, exp, hlt => by
      have hexp : exp = 0 := by omega
      subst hexp; rfl
  | fuel + 1, exp, hlt => by
      unfold fieldPowFast
      split
      · rename_i h0; subst h0; rfl
      · rename_i hne
        have hHalfLt : exp / 2 < 2 ^ fuel := by
          have hpow : 2 ^ (fuel + 1) = 2 * 2 ^ fuel := by rw [Nat.pow_succ, Nat.mul_comm]
          omega
        have ih := fieldPowFast_eq_powNat b fuel (exp / 2) hHalfLt
        dsimp only
        rw [ih]
        split
        · rename_i hodd
          rw [← fieldPowNat_add, fieldMul_comm]
          change fieldPowNat b (exp / 2 + exp / 2 + 1) = fieldPowNat b exp
          congr 1; omega
        · rename_i heven
          rw [← fieldPowNat_add]
          congr 1; omega

@[csimp] theorem fieldInv_eq_fieldInvFast : @fieldInv = @fieldInvFast := by
  funext a
  unfold fieldInv fieldInvFast
  have hlt : (FIELD_P - 2).toNat < 2 ^ 256 := by unfold FIELD_P; omega
  exact (fieldPowFast_eq_powNat (fieldMod a) 256 (FIELD_P - 2).toNat hlt).symm

/-! ## Byte / coordinate conversion (32-byte big-endian, unsigned) -/

/-- Encode a non-negative `Int` as 32 big-endian bytes, taking
`fieldMod` first so the result is in `[0, p)`. -/
def intToBE32 (a : Int) : ByteArray :=
  let v := fieldMod a
  let byteAt (i : Nat) : UInt8 :=
    -- High byte is at index 0 (big-endian).
    let shift : Nat := 8 * (31 - i)
    ((v / (2 ^ shift)) % 256).toNat.toUInt8
  ByteArray.mk #[
    byteAt 0,  byteAt 1,  byteAt 2,  byteAt 3,
    byteAt 4,  byteAt 5,  byteAt 6,  byteAt 7,
    byteAt 8,  byteAt 9,  byteAt 10, byteAt 11,
    byteAt 12, byteAt 13, byteAt 14, byteAt 15,
    byteAt 16, byteAt 17, byteAt 18, byteAt 19,
    byteAt 20, byteAt 21, byteAt 22, byteAt 23,
    byteAt 24, byteAt 25, byteAt 26, byteAt 27,
    byteAt 28, byteAt 29, byteAt 30, byteAt 31
  ]

/-- Decode a big-endian byte run `b[start..start+32)` as a non-negative
`Int`. Out-of-range indices read as zero (callers in this module always
pass valid offsets for the 64-byte point payloads). -/
def be32At (b : ByteArray) (start : Nat) : Int :=
  let byte (i : Nat) : Int :=
    if start + i < b.size then (b.get! (start + i)).toNat else 0
  let step (acc : Int) (i : Nat) : Int := acc * 256 + byte i
  let acc := byte 0
  let acc := step acc 1
  let acc := step acc 2
  let acc := step acc 3
  let acc := step acc 4
  let acc := step acc 5
  let acc := step acc 6
  let acc := step acc 7
  let acc := step acc 8
  let acc := step acc 9
  let acc := step acc 10
  let acc := step acc 11
  let acc := step acc 12
  let acc := step acc 13
  let acc := step acc 14
  let acc := step acc 15
  let acc := step acc 16
  let acc := step acc 17
  let acc := step acc 18
  let acc := step acc 19
  let acc := step acc 20
  let acc := step acc 21
  let acc := step acc 22
  let acc := step acc 23
  let acc := step acc 24
  let acc := step acc 25
  let acc := step acc 26
  let acc := step acc 27
  let acc := step acc 28
  let acc := step acc 29
  let acc := step acc 30
  step acc 31

/-! ## Point representation

A `Point` is a 64-byte `ByteArray` `x[32] || y[32]` with both
coordinates big-endian unsigned. The "point at infinity" is represented
as the all-zero 64-byte payload, used as a sentinel for degenerate
group-law cases (the spec does not need to faithfully model O — every
client invariant requires `ecOnCurve` to hold before further EC
operations).
-/

/-- Build a `Point` from `(x, y)` integers. -/
def makePoint (x y : Int) : ByteArray :=
  intToBE32 x ++ intToBE32 y

/-- Sentinel "point at infinity" — 64 zero bytes. Used as a total-
function fallback for degenerate group-law cases. -/
def zeroPoint : ByteArray := makePoint 0 0

/-- Extract the x-coordinate from a 64-byte point. -/
def pointX (p : ByteArray) : Int := be32At p 0

/-- Extract the y-coordinate from a 64-byte point. -/
def pointY (p : ByteArray) : Int := be32At p 32

/-! ## 10 secp256k1 primitives -/

/-- `ecMakePoint x y` — pack `(x, y)` as 64-byte big-endian point.
Mirrors `emitEcMakePoint` (`packages/runar-compiler/src/passes/
ec-codegen.ts`). -/
def ecMakePoint (x y : Int) : ByteArray := makePoint x y

/-- `ecPointX p` — extract the x-coordinate of `p` as an `Int`.
Mirrors `emitEcPointX`. -/
def ecPointX (p : ByteArray) : Int := pointX p

/-- `ecPointY p` — extract the y-coordinate of `p` as an `Int`.
Mirrors `emitEcPointY`. -/
def ecPointY (p : ByteArray) : Int := pointY p

/-- `ecModReduce a m` — `((a mod m) + m) mod m`. Standard signed-aware
modular reduction. Mirrors `emitEcModReduce`. Returns `0` when
`m = 0` (the modulus stays a user input — codegen does not check). -/
def ecModReduce (a m : Int) : Int :=
  if m = 0 then 0 else Int.tmod (Int.tmod a m + m) m

/-- Clamp a byte blob to exactly 64 bytes by right-padding with 64 zero bytes and
taking the 64-byte prefix. Mirrors `emitPointLengthGate` (CL-BUG-095). -/
def clampBytes64 (b : ByteArray) : ByteArray :=
  (b ++ ByteArray.mk (Array.replicate 64 0)).extract 0 64

/-- `ecOnCurve p` — total predicate returning `true` iff `p.size = 64`, both
coordinates are canonical (`< FIELD_P`, GAP-301), and `y² ≡ x³ + 7 (mod p)`.
Mirrors `emitEcOnCurve` (CL-BUG-095 + GAP-301). -/
def ecOnCurve (p : ByteArray) : Bool :=
  let lenOk := decide (p.size = 64)
  let cp := clampBytes64 p
  let x := pointX cp
  let y := pointY cp
  let canon := decide (x < FIELD_P) && decide (y < FIELD_P)
  let lhs := fieldMul y y
  let rhs := fieldAdd (fieldMul (fieldMul x x) x) 7
  let curveEq := decide (lhs = rhs)
  lenOk && (canon && curveEq)

/-- `ecNegate p` — `(x, p − y mod p)`. Mirrors `emitEcNegate`. -/
def ecNegate (p : ByteArray) : ByteArray :=
  let x := pointX p
  let y := pointY p
  makePoint x (fieldSub 0 y)

/-- `ecEncodeCompressed p` — 33-byte SEC compressed encoding:
parity byte (`0x02` if y even, `0x03` if odd) followed by the
32-byte big-endian x-coordinate. Mirrors `emitEcEncodeCompressed`. -/
def ecEncodeCompressed (p : ByteArray) : ByteArray :=
  let x := pointX p
  let y := pointY p
  let parity : UInt8 := if y % 2 = 0 then 0x02 else 0x03
  ByteArray.mk #[parity] ++ intToBE32 x

/-! ### Affine group law -/

/-- Affine point doubling on secp256k1 (`a = 0`, so the standard
formula reduces to `slope = (3 x²) / (2 y)`). Returns the sentinel
`zeroPoint` when the input lies "at infinity" (y = 0). -/
def affineDouble (px py : Int) : Int × Int :=
  if py = 0 then (0, 0)
  else
    let num := fieldMul (fieldMul px px) 3
    let den := fieldMul py 2
    let s := fieldMul num (fieldInv den)
    let rx := fieldSub (fieldMul s s) (fieldMul px 2)
    let ry := fieldSub (fieldMul s (fieldSub px rx)) py
    (rx, ry)

/-- Affine point addition on secp256k1. Falls back to `affineDouble`
when both inputs are the same point; returns `(0, 0)` for the
sentinel-zero / opposite-y cases (point at infinity). -/
def affineAdd (px py qx qy : Int) : Int × Int :=
  -- Identity cases: input "zero point" (both coords 0) means the
  -- sentinel "point at infinity". Return the other operand.
  if px = 0 ∧ py = 0 then (qx, qy)
  else if qx = 0 ∧ qy = 0 then (px, py)
  else
    let pxm := fieldMod px
    let qxm := fieldMod qx
    if pxm = qxm then
      let pym := fieldMod py
      let qym := fieldMod qy
      if pym = qym then affineDouble px py
      else (0, 0)  -- p + (−p) = point at infinity
    else
      let num := fieldSub qy py
      let den := fieldSub qx px
      let s := fieldMul num (fieldInv den)
      let rx := fieldSub (fieldSub (fieldMul s s) px) qx
      let ry := fieldSub (fieldMul s (fieldSub px rx)) py
      (rx, ry)

/-- `ecAdd p q` — affine point addition over secp256k1.
Mirrors `emitEcAdd`. -/
def ecAdd (p q : ByteArray) : ByteArray :=
  let (rx, ry) := affineAdd (pointX p) (pointY p) (pointX q) (pointY q)
  makePoint rx ry

/-- Encode the low 32 bytes of `n` as big-endian unsigned bytes (without `fieldMod`).
Matches `Stack.Ec`'s `33 OP_NUM2BIN 32 OP_SPLIT OP_DROP emitReverse32Ops` on any
`a : Int` with `a.natAbs < 2^263` (`n = a.natAbs`), and agrees with `intToBE32`
whenever `0 ≤ a < FIELD_P`. -/
def be32OfNat (n : Nat) : ByteArray :=
  let byteAt (i : Nat) : UInt8 :=
    let shift : Nat := 8 * (31 - i)
    ((n / (2 ^ shift)) % 256).toUInt8
  ByteArray.mk #[
    byteAt 0,  byteAt 1,  byteAt 2,  byteAt 3,
    byteAt 4,  byteAt 5,  byteAt 6,  byteAt 7,
    byteAt 8,  byteAt 9,  byteAt 10, byteAt 11,
    byteAt 12, byteAt 13, byteAt 14, byteAt 15,
    byteAt 16, byteAt 17, byteAt 18, byteAt 19,
    byteAt 20, byteAt 21, byteAt 22, byteAt 23,
    byteAt 24, byteAt 25, byteAt 26, byteAt 27,
    byteAt 28, byteAt 29, byteAt 30, byteAt 31
  ]

/-- Raw 64-byte point packing matching `Stack.Ec.emitEcMakePoint` on all
`x.natAbs < 2^263 ∧ y.natAbs < 2^263` (agrees with `ecMakePoint` on `[0, FIELD_P)`). -/
def ecMakePointRaw (x y : Int) : ByteArray :=
  be32OfNat x.natAbs ++ be32OfNat y.natAbs

/-- Raw 33-byte compressed encoding matching `Stack.Ec.emitEcEncodeCompressed` on all
`p.size = 64` (reads parity from fixed byte offset 63 = `y[31]`, CL-BUG-095). -/
def ecEncodeCompressedRaw (p : ByteArray) : ByteArray :=
  let parity : UInt8 := if (p.get! 63).toNat % 2 = 0 then 0x02 else 0x03
  ByteArray.mk #[parity] ++ p.extract 0 32

/-- Raw point negation matching `Stack.Ec.emitEcNegate` on all canonical 64-byte points. -/
def ecNegateRaw (p : ByteArray) : ByteArray :=
  be32OfNat (pointX p).natAbs ++ intToBE32 (fieldSub FIELD_P (pointY p))

/-- Decidable validity gate for `ecAdd` (CL-BUG-095 width, R-117 coordinate
canonicity, and N-110 vertical-tangent abort). -/
def ecAddValid (p q : ByteArray) : Bool :=
  let px := pointX p
  let py := pointY p
  let qx := pointX q
  let qy := pointY q
  decide (p.size = 64) && decide (q.size = 64) &&
  decide (px < FIELD_P) && decide (py < FIELD_P) &&
  decide (qx < FIELD_P) && decide (qy < FIELD_P) &&
  !(decide (px = qx ∧ py = qy) && decide (px ≠ 0) && decide (py = 0))

/-- Straight-line affine addition matching `Stack.Ec.affineAdd` (chord/tangent
select, `P == -Q` infinity mask, and CL-BUG-096 infinity-operand selection). -/
def affineAddDirect (px py qx qy : Int) : Int × Int :=
  let xeq := decide (px = qx)
  let yeq := decide (py = qy)
  let cond := xeq && yeq
  let notinf := decide ((if xeq then (1 : Int) else 0) - (if cond then 1 else 0) = 0)
  let numChord := fieldSub qy py
  let denChord := fieldSub qx px
  let numTan := fieldMul (fieldMul px px) 3
  let denTan := fieldMul py 2
  let condInt : Int := if cond then 1 else 0
  let sNum := fieldAdd numChord (fieldMul (fieldSub numTan numChord) condInt)
  let sDen := fieldAdd denChord (fieldMul (fieldSub denTan denChord) condInt)
  let sl := fieldMul sNum (fieldInv sDen)
  let rx0 := fieldSub (fieldSub (fieldMul sl sl) px) qx
  let ry0 := fieldSub (fieldMul sl (fieldSub px rx0)) py
  let pinf := decide (px = 0) && decide (py = 0)
  let qinf := decide (qx = 0) && decide (qy = 0)
  let usep : Int := if (qinf && !pinf) then 1 else 0
  let useq : Int := if pinf then 1 else 0
  let user : Int := if (notinf && !(pinf || qinf)) then 1 else 0
  (px * usep + (qx * useq + rx0 * user), py * usep + (qy * useq + ry0 * user))

/-- Straight-line `ecAdd` matching `Stack.Ec.emitEcAdd` on all `ecAddValid p q = true`. -/
def ecAddDirect (p q : ByteArray) : ByteArray :=
  let (rx, ry) := affineAddDirect (pointX p) (pointY p) (pointX q) (pointY q)
  makePoint rx ry

/-- R-157 point gate for `ecMul`: point must be the 64-byte all-zero infinity
blob OR satisfy `ecOnCurve p`. -/
def ecMulValid (p : ByteArray) : Bool :=
  decide (p.toList = (ByteArray.mk (Array.replicate 64 0)).toList) || ecOnCurve p

/-! ### Scalar multiplication (257-iter MSB-first Jacobian double-and-add on `(k mod n) + 3n`) -/

/-- Jacobian point doubling (`a = 0` on secp256k1), matching `Stack.Ec.jacobianDouble`. -/
def jacobianDouble (jx jy jz : Int) : Int × Int × Int :=
  let A := fieldMul jy jy
  let B := fieldMul (fieldMul jx A) 4
  let C := fieldMul (fieldMul A A) 8
  let D := fieldMul (fieldMul jx jx) 3
  let nx := fieldSub (fieldMul D D) (fieldMul B 2)
  let ny := fieldSub (fieldMul D (fieldSub B nx)) C
  let nz := fieldMul (fieldMul jy jz) 2
  (nx, ny, nz)

/-- Jacobian + affine mixed addition, matching `Stack.Ec.buildJacobianAddAffineBody`. -/
def jacobianAddAffine (jx jy jz ax ay : Int) : Int × Int × Int :=
  let Z1sq := fieldMul jz jz
  let Z1cu := fieldMul jz Z1sq
  let U2 := fieldMul ax Z1sq
  let S2 := fieldMul ay Z1cu
  let H := fieldSub U2 jx
  let R := fieldSub S2 jy
  let H2 := fieldMul H H
  let H3 := fieldMul H H2
  let U1H2 := fieldMul jx H2
  let X3 := fieldSub (fieldSub (fieldMul R R) H3) (fieldMul U1H2 2)
  let Y3 := fieldSub (fieldMul R (fieldSub U1H2 X3)) (fieldMul jy H3)
  let Z3 := fieldMul jz H
  (X3, Y3, Z3)

/-- Final-step (`bit = 0`) Jacobian add-or-double, matching `Stack.Ec.buildJacobianAddOrDoubleBody`:
selects `jacobianDouble jx jy jz` iff `H = 0 ∧ R = 0`, else `jacobianAddAffine`. -/
def jacobianAddOrDouble (jx jy jz ax ay : Int) : Int × Int × Int :=
  let Z1sq := fieldMul jz jz
  let Z1cu := fieldMul jz Z1sq
  let U2 := fieldMul ax Z1sq
  let S2 := fieldMul ay Z1cu
  let H := fieldSub U2 jx
  let R := fieldSub S2 jy
  let (ax3, ay3, az3) := jacobianAddAffine jx jy jz ax ay
  let (dx3, dy3, dz3) := jacobianDouble jx jy jz
  let condInt : Int := if decide (H = 0) && decide (R = 0) then 1 else 0
  let sel (a d : Int) : Int := fieldAdd a (fieldMul (fieldSub d a) condInt)
  (sel ax3 dx3, sel ay3 dy3, sel az3 dz3)

/-- Jacobian → affine conversion `(X / Z², Y / Z³)`, matching `Stack.Ec.jacobianToAffine`. -/
def jacobianToAffine (jx jy jz : Int) : Int × Int :=
  let zinv := fieldInv jz
  let zinv2 := fieldMul zinv zinv
  let zinv3 := fieldMul zinv zinv2
  (fieldMul jx zinv2, fieldMul jy zinv3)

/-- One iteration of the 257-step MSB-first Jacobian double-and-add loop at bit `bit`. -/
def ecMulIterSpec (k' ax ay : Int) (bit : Nat) (jx jy jz : Int) : Int × Int × Int :=
  let (dx, dy, dz) := jacobianDouble jx jy jz
  if (k' / (2 ^ bit)) % 2 ≠ 0 then
    if bit = 0 then jacobianAddOrDouble dx dy dz ax ay
    else jacobianAddAffine dx dy dz ax ay
  else
    (dx, dy, dz)

/-- Structural recursion for bits `n, n - 1, ..., 0`, matching `Stack.Ec.ecMulIterLoop`. -/
def ecMulIterLoopSpec (k' ax ay : Int) : Nat → Int × Int × Int → Int × Int × Int
  | 0,     (jx, jy, jz) => ecMulIterSpec k' ax ay 0 jx jy jz
  | n + 1, (jx, jy, jz) =>
      ecMulIterLoopSpec k' ax ay n (ecMulIterSpec k' ax ay (n + 1) jx jy jz)

/-- `ecMul p k` — scalar multiplication `k · p` via scalar reduction mod `n`
and 257-iteration MSB-first Jacobian double-and-add on `k_r + 3n`.
Matches `Stack.Ec.emitEcMul`. -/
def ecMul (p : ByteArray) (k : Int) : ByteArray :=
  let ax := pointX p
  let ay := pointY p
  let kr := ((k % CURVE_N) + CURVE_N) % CURVE_N
  let k' := kr + CURVE_N + CURVE_N + CURVE_N
  let (jx, jy, jz) := ecMulIterLoopSpec k' ax ay 256 (ax, ay, 1)
  let (rx, ry) := jacobianToAffine jx jy jz
  makePoint rx ry

/-- `ecMulGen k` — scalar multiplication of the generator point `G`
by `k`. Mirrors `emitEcMulGen`. -/
def ecMulGen (k : Int) : ByteArray := ecMul (makePoint GEN_X GEN_Y) k

end RunarVerification.Crypto.Secp256k1
