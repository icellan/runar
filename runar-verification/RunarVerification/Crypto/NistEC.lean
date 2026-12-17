/-!
# Crypto.NistEC — concrete NIST P-256 / P-384 EC specs

Concrete structural `def`s for the fourteen NIST P-256 / P-384 primitive
symbols (`p256Add`, `p256Mul`, `p256MulGen`, `p256Negate`, `p256OnCurve`,
`p256EncodeCompressed`, `verifyECDSA_P256`, and their P-384 peers).

This module **does not** depend on the ANF interpreter, the Stack layer, or
the Pipeline. It is a leaf module of pure `ByteArray` / `Int` algorithms
parameterised by the curve (`Params`) and written with structural recursion
so that `Stack.CompSim.NistEcProof` proves operational equivalence against
`Stack.P256P384` parametrically with zero axioms and zero `native_decide`.

## Encoding convention (matches the codegen)

* **Uncompressed point**: `2 * coordBytes`-byte payload
  `x_be(coordBytes) || y_be(coordBytes)`, big-endian unsigned, no prefix byte.
  (P-256: 64 bytes; P-384: 96 bytes.)
* **Signature**: `2 * coordBytes`-byte payload
  `r_be(coordBytes) || s_be(coordBytes)`.
* **Compressed pubkey**: `1 + coordBytes`-byte payload
  `parity || x_be(coordBytes)` with parity = `0x02` if y is even,
  `0x03` if y is odd.

## Reference

FIPS 186-5 ("Digital Signature Standard (DSS)"), §6.4 (ECDSA verification),
Appendix D.1.2.3 (P-256) and Appendix D.1.2.4 (P-384). Curve constants and
Jacobian/affine formulas match `packages/runar-compiler/src/passes/p256-p384-codegen.ts`
and `RunarVerification/Stack/P256P384.lean`.
-/

namespace RunarVerification.Crypto.NistEC

/-! ## Curve parameters -/

/-- Curve parameters for short-Weierstraß curves with `a = -3`:
`y² ≡ x³ − 3x + b (mod p)`, with generator `(gx, gy)` of order `n`. -/
structure Params where
  /-- Field modulus. -/
  p                 : Int
  /-- Curve constant `b` (the constant `a = -3` is hardcoded). -/
  b                 : Int
  /-- Order of the generator. -/
  n                 : Int
  /-- Generator x-coordinate. -/
  gx                : Int
  /-- Generator y-coordinate. -/
  gy                : Int
  /-- Coordinate length in bytes (32 for P-256, 48 for P-384). -/
  coordBytes        : Nat
  /-- Loop iteration count for Fermat field inversion `a^(p-2) mod p` (`bitLength(p-2) - 1`). -/
  invIterCount      : Nat
  /-- Loop iteration count for Fermat group inversion `a^(n-2) mod n` (`bitLength(n-2) - 1`). -/
  groupInvIterCount : Nat
  /-- Square-root exponent `(p + 1) / 4` (both P-256 and P-384 have `p ≡ 3 (mod 4)`). -/
  sqrtExp           : Int
  /-- Loop iteration count for `a^sqrtExp mod p` (`bitLength(sqrtExp) - 1`). -/
  sqrtIterCount     : Nat
  /-- Top bit index of the scalar-multiplication ladder (`bitLength(4n - 1) - 2`). -/
  mulStartBit       : Nat
  deriving Inhabited

/-! ### P-256 parameters (FIPS 186-5 Appendix D.1.2.3) -/

def p256Params : Params :=
  let p : Int := 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
  { p := p
  , b :=
      0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
  , n :=
      0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
  , gx :=
      0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
  , gy :=
      0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
  , coordBytes := 32
  , invIterCount := 255
  , groupInvIterCount := 255
  , sqrtExp := (p + 1) / 4
  , sqrtIterCount := 253
  , mulStartBit := 256 }

/-! ### P-384 parameters (FIPS 186-5 Appendix D.1.2.4) -/

def p384Params : Params :=
  let p : Int := 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff
  { p := p
  , b :=
      0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef
  , n :=
      0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973
  , gx :=
      0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7
  , gy :=
      0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f
  , coordBytes := 48
  , invIterCount := 383
  , groupInvIterCount := 383
  , sqrtExp := (p + 1) / 4
  , sqrtIterCount := 381
  , mulStartBit := 384 }

/-! ## Structural Byte ⇆ Int conversion (big-endian, unsigned) -/

/-- Read the byte at offset `i` of `b`, returning 0 if out of bounds. -/
def readByte (b : ByteArray) (i : Nat) : Nat :=
  if h : i < b.size then (b.get i h).toNat else 0

/-- Structural accumulator for decoding `len` big-endian unsigned bytes
starting at `off`. -/
def beToIntAux (b : ByteArray) (off : Nat) : Nat → Int → Int
  | 0, acc => acc
  | k + 1, acc => beToIntAux b (off + 1) k (acc * 256 + Int.ofNat (readByte b off))

/-- Decode `len` big-endian unsigned bytes starting at `off` into an `Int`.
Out-of-range bytes are read as 0. -/
def beToInt (b : ByteArray) (off : Nat) (len : Nat) : Int :=
  beToIntAux b off len 0

/-- Structural accumulator for encoding a `Nat` as `len` big-endian unsigned
bytes (low byte pushed first into `acc` so `acc` ends up big-endian). -/
def beOfNatAux : Nat → Nat → List UInt8 → List UInt8
  | 0, _, acc => acc
  | k + 1, n, acc => beOfNatAux k (n / 256) (UInt8.ofNat (n % 256) :: acc)

/-- Encode `n` as `len` big-endian unsigned bytes (truncating high bytes
that don't fit). Negative inputs are treated as 0 via `Int.toNat`. -/
def intToBE (n : Int) (len : Nat) : ByteArray :=
  ByteArray.mk (beOfNatAux len n.toNat []).toArray

/-- Force `v` to exact width `want` by right-padding with `want` zero bytes
and taking the first `want` bytes (mirrors `Stack.P256P384.cEmitLengthGate`). -/
def clampBytes (v : ByteArray) (want : Nat) : ByteArray :=
  (v ++ ByteArray.mk (Array.replicate want (0 : UInt8))).extract 0 want

/-- Boolean-to-integer conversion matching BSV Script `asNum? (.vBool b)`. -/
@[inline] def boolToInt (b : Bool) : Int :=
  if b then 1 else 0

/-! ## Field and group arithmetic -/

/-- `(a mod m + m) mod m` — non-negative canonical residue mod `m`. -/
def modP (m : Int) (a : Int) : Int :=
  ((a % m) + m) % m

def addP (m : Int) (a b : Int) : Int := modP m (a + b)
def subP (m : Int) (a b : Int) : Int := modP m (a - b)
def mulP (m : Int) (a b : Int) : Int := modP m (a * b)
def negP (m : Int) (a : Int) : Int   := modP m (-a)

/-- Test whether bit `i` of `exp` is set (mirrors `Stack.P256P384.bitAt`). -/
def bitAt (exp : Int) (i : Nat) : Bool :=
  ((exp / (2 ^ i)) % 2) = 1

/-- MSB-first square-and-multiply loop over bits `k-1 .. 0` of `exp`,
mirroring `cFieldInvLoop`, `cGroupInvLoop`, and `cFieldPowLoop` in
`Stack.P256P384`. -/
def powBitsLoop (m base exp : Int) : Nat → Int → Int
  | 0, acc => acc
  | k + 1, acc =>
      let sq := mulP m acc acc
      let acc' := if bitAt exp k then mulP m sq base else sq
      powBitsLoop m base exp k acc'

/-- Field arithmetic specialised to the curve's field prime. -/
@[inline] def fMod (c : Params) (a : Int) : Int := modP c.p a
@[inline] def fAdd (c : Params) (a b : Int) : Int := addP c.p a b
@[inline] def fSub (c : Params) (a b : Int) : Int := subP c.p a b
@[inline] def fMul (c : Params) (a b : Int) : Int := mulP c.p a b
@[inline] def fNeg (c : Params) (a : Int) : Int   := negP c.p a

/-- Field inversion `a^(p-2) mod p` via MSB-first Fermat square-and-multiply
(mirrors `Stack.P256P384.cFieldInv`). Yields `0` when `a ≡ 0 (mod p)`. -/
def fInv (c : Params) (a : Int) : Int :=
  powBitsLoop c.p a (c.p - 2) c.invIterCount a

/-- Group-order inversion `a^(n-2) mod n` via MSB-first Fermat square-and-multiply
(mirrors `Stack.P256P384.cGroupInv`). -/
def gInv (c : Params) (a : Int) : Int :=
  powBitsLoop c.n a (c.n - 2) c.groupInvIterCount a

/-- Field square root candidate `a^((p+1)/4) mod p` via MSB-first square-and-multiply
(mirrors `Stack.P256P384.cFieldPow` with `sqrtExp`). -/
def fSqrt (c : Params) (a : Int) : Int :=
  powBitsLoop c.p a c.sqrtExp c.sqrtIterCount a

/-! ## Branchless affine point addition (mirrors `Stack.P256P384.cAffineAdd`) -/

/-- Direct branchless affine addition on `y² ≡ x³ − 3x + b (mod p)`.
Handles distinct points (chord slope), equal points `P = Q` (tangent slope),
and additive inverses `P = −Q` (masked to `(0, 0)`). Mirrors
`Stack.P256P384.cAffineAdd` step-for-step. -/
def affineAddDirect (c : Params) (px py qx qy : Int) : Int × Int :=
  let xeq := decide (px = qx)
  let yeq := decide (py = qy)
  let cond := xeq && yeq
  let notinf := decide (boolToInt xeq = boolToInt cond)
  let numChord := fSub c qy py
  let denChord := fSub c qx px
  let numTan := fSub c (fMul c (fMul c px px) 3) 3
  let denTan := fMod c (2 * py)
  let condI := boolToInt cond
  let sNum := fAdd c numChord (fMul c (fSub c numTan numChord) condI)
  let sDen := fAdd c denChord (fMul c (fSub c denTan denChord) condI)
  let s := fMul c sNum (fInv c sDen)
  let rx0 := fSub c (fSub c (fMul c s s) px) qx
  let ry0 := fSub c (fMul c s (fSub c px rx0)) py
  -- CL-BUG-096: branch-free infinity-operand select (`cEmitAffineInfinitySelect`).
  let pinf := decide (px = 0) && decide (py = 0)
  let qinf := decide (qx = 0) && decide (qy = 0)
  let usep := qinf && !pinf
  let useq := pinf
  let user := notinf && !(pinf || qinf)
  let rx := px * boolToInt usep + (qx * boolToInt useq + rx0 * boolToInt user)
  let ry := py * boolToInt usep + (qy * boolToInt useq + ry0 * boolToInt user)
  (rx, ry)

/-! ## Jacobian scalar multiplication (mirrors `Stack.P256P384.cEmitMulOps`) -/

/-- Jacobian point doubling using the `a = -3` optimization
`A = 3*(X - Z²)*(X + Z²)` (mirrors `Stack.P256P384.cJacobianDouble`). -/
def jacobianDouble (c : Params) (jx jy jz : Int) : Int × Int × Int :=
  let z2 := fMul c jz jz
  let xMinusZ2 := fSub c jx z2
  let xPlusZ2 := fAdd c jx z2
  let prod := fMul c xMinusZ2 xPlusZ2
  let a := fMul c prod 3
  let y2 := fMul c jy jy
  let xy2 := fMul c jx y2
  let b := fMul c xy2 4
  let y4 := fMul c y2 y2
  let cVal := fMul c y4 8
  let a2 := fMul c a a
  let twoB := fMod c (2 * b)
  let x3 := fSub c a2 twoB
  let y3 := fSub c (fMul c a (fSub c b x3)) cVal
  let z3 := fMod c (2 * fMul c jy jz)
  (x3, y3, z3)

/-- Jacobian-affine mixed addition returning `(H, R, X3, Y3, Z3)`
(mirrors `Stack.P256P384.jacobianAddAffineOn`). -/
def jacobianAddAffineHR (c : Params) (ax ay jx jy jz : Int) :
    Int × Int × Int × Int × Int :=
  let z1sq := fMul c jz jz
  let z1cu := fMul c jz z1sq
  let u2 := fMul c ax z1sq
  let s2 := fMul c ay z1cu
  let h := fSub c u2 jx
  let r := fSub c s2 jy
  let h2 := fMul c h h
  let h3 := fMul c h h2
  let u1h2 := fMul c jx h2
  let r2 := fMul c r r
  let x3Tmp := fSub c r2 h3
  let twoU1h2 := fMod c (2 * u1h2)
  let x3 := fSub c x3Tmp twoU1h2
  let y3 := fSub c (fMul c r (fSub c u1h2 x3)) (fMul c jy h3)
  let z3 := fMul c jz h
  (h, r, x3, y3, z3)

/-- Branchless coordinate selection `addV + condI * (dblV - addV) mod p`
(mirrors `Stack.P256P384.cSelectCoord`). -/
def selectCoord (c : Params) (addV dblV condI : Int) : Int :=
  fAdd c addV (fMul c (fSub c dblV addV) condI)

/-- Final-bit mixed-add or double (mirrors `Stack.P256P384.buildJacobianAddOrDoubleBody`). -/
def jacobianAddOrDouble (c : Params) (ax ay jx jy jz : Int) : Int × Int × Int :=
  let (h, r, addX, addY, addZ) := jacobianAddAffineHR c ax ay jx jy jz
  let cond := decide (h = 0) && decide (r = 0)
  let (dblX, dblY, dblZ) := jacobianDouble c jx jy jz
  let condI := boolToInt cond
  ( selectCoord c addX dblX condI
  , selectCoord c addY dblY condI
  , selectCoord c addZ dblZ condI )

/-- Convert Jacobian `(jx, jy, jz)` to affine `(jx / jz², jy / jz³) mod p`
(mirrors `Stack.P256P384.cJacobianToAffine`). -/
def jacobianToAffine (c : Params) (jx jy jz : Int) : Int × Int :=
  let zinv := fInv c jz
  let zinv2 := fMul c zinv zinv
  let zinv3 := fMul c zinv zinv2
  (fMul c jx zinv2, fMul c jy zinv3)

/-- Single MSB-first double-and-add step at `bit`
(mirrors `Stack.P256P384.cMulIter`). -/
def mulStep (c : Params) (ax ay k' : Int) (bit : Nat) (jx jy jz : Int) :
    Int × Int × Int :=
  let (dx, dy, dz) := jacobianDouble c jx jy jz
  let shifted :=
    if bit = 1 then k' / 2
    else if bit > 1 then k' / (2 ^ bit)
    else k'
  if shifted % 2 ≠ 0 then
    if bit = 0 then jacobianAddOrDouble c ax ay dx dy dz
    else
      let (_, _, nx, ny, nz) := jacobianAddAffineHR c ax ay dx dy dz
      (nx, ny, nz)
  else
    (dx, dy, dz)

/-- Iterate `mulStep` from `startBit` down to `0`
(mirrors `Stack.P256P384.cMulIterLoop`). -/
def mulIterLoop (c : Params) (ax ay k' : Int) :
    Nat → Int × Int × Int → Int × Int × Int
  | 0, (jx, jy, jz) => mulStep c ax ay k' 0 jx jy jz
  | n + 1, (jx, jy, jz) => mulIterLoop c ax ay k' n (mulStep c ax ay k' (n + 1) jx jy jz)

/-- Coordinate-level scalar multiplication matching `Stack.P256P384.cEmitMulOps`:
reduces `k` mod `n`, shifts `k' = kr + 3n`, runs the MSB-first Jacobian ladder
from `c.mulStartBit` down to `0`, and converts back to affine coordinates. -/
def cMulCoords (c : Params) (ax ay k : Int) : Int × Int :=
  let kr := modP c.n k
  let k' := kr + c.n + c.n + c.n
  let (fx, fy, fz) := mulIterLoop c ax ay k' c.mulStartBit (ax, ay, 1)
  jacobianToAffine c fx fy fz

/-! ## Compressed pubkey decompression (mirrors `Stack.P256P384.decompressPubKey`) -/

/-- Decompress a clamped `(coordBytes + 1)`-byte compressed public key into
`(qx, qy, dkValid)` where `dkValid` checks quadratic residue (`qy² == y²`),
coordinate canonicity (`qx < p`), and SEC 1 prefix (`0x02` or `0x03`). -/
def decompressPubKeySpec (c : Params) (clampedPk : ByteArray) : Int × Int × Bool :=
  let b0 := readByte clampedPk 0
  let pfxOk := decide (b0 = 2 ∨ b0 = 3)
  let parity : Int := Int.ofNat (b0 % 2)
  let qx := beToInt clampedPk 1 c.coordBytes
  let x2 := fMul c qx qx
  let x3 := fMul c x2 qx
  let threeX := fMul c qx 3
  let y2 := fAdd c (fSub c x3 threeX) c.b
  let yCand := fSqrt c y2
  let matchPar := decide (yCand % 2 = parity)
  let qy := if matchPar then yCand else c.p - yCand
  let dkValid := (decide (fMul c qy qy = y2) && decide (qx < c.p)) && pfxOk
  (qx, qy, dkValid)

/-! ## Public API (matching all 14 P-256 / P-384 builtins) -/

/-- Point addition on the `2 * coordBytes`-byte uncompressed wire form. -/
def cAdd (c : Params) (a b : ByteArray) : ByteArray :=
  let px := beToInt a 0 c.coordBytes
  let py := beToInt a c.coordBytes c.coordBytes
  let qx := beToInt b 0 c.coordBytes
  let qy := beToInt b c.coordBytes c.coordBytes
  let (rx, ry) := affineAddDirect c px py qx qy
  intToBE rx c.coordBytes ++ intToBE ry c.coordBytes

/-- Scalar multiplication on the `2 * coordBytes`-byte uncompressed wire form. -/
def cMul (c : Params) (a : ByteArray) (k : Int) : ByteArray :=
  let ax := beToInt a 0 c.coordBytes
  let ay := beToInt a c.coordBytes c.coordBytes
  let (rx, ry) := cMulCoords c ax ay k
  intToBE rx c.coordBytes ++ intToBE ry c.coordBytes

/-- Generator scalar multiplication. -/
def cMulGen (c : Params) (k : Int) : ByteArray :=
  let (rx, ry) := cMulCoords c c.gx c.gy k
  intToBE rx c.coordBytes ++ intToBE ry c.coordBytes

/-- Point negation `(x, y) → (x, (p - y) mod p)` on the uncompressed wire form. -/
def cNegate (c : Params) (a : ByteArray) : ByteArray :=
  let x := beToInt a 0 c.coordBytes
  let y := beToInt a c.coordBytes c.coordBytes
  intToBE x c.coordBytes ++ intToBE (fSub c c.p y) c.coordBytes

/-- Curve membership test (total, CL-BUG-095): `a.size = 2 * coordBytes` and
(clamped) `x < p ∧ y < p ∧ y² ≡ x³ − 3x + b (mod p)`. -/
def cOnCurve (c : Params) (a : ByteArray) : Bool :=
  let lenOk := decide (a.size = 2 * c.coordBytes)
  let clamped := clampBytes a (2 * c.coordBytes)
  let x := beToInt clamped 0 c.coordBytes
  let y := beToInt clamped c.coordBytes c.coordBytes
  let canon := decide (x < c.p) && decide (y < c.p)
  let y2 := fMul c y y
  let x2 := fMul c x x
  let x3 := fMul c x2 x
  let threeX := fMul c x 3
  let rhs := fAdd c (fSub c x3 threeX) c.b
  lenOk && (canon && decide (y2 = rhs))

/-- Valid-operand guard for `p256Add` / `p384Add` (CL-BUG-095 width, R-117
coordinate canonicity, N-252 no vertical tangent on off-curve `y = 0`). -/
def cAddValid (c : Params) (a b : ByteArray) : Prop :=
  a.size = 2 * c.coordBytes ∧ b.size = 2 * c.coordBytes ∧
  beToInt a 0 c.coordBytes < c.p ∧
  beToInt a c.coordBytes c.coordBytes < c.p ∧
  beToInt b 0 c.coordBytes < c.p ∧
  beToInt b c.coordBytes c.coordBytes < c.p ∧
  ¬ (beToInt a 0 c.coordBytes = beToInt b 0 c.coordBytes ∧
     beToInt a c.coordBytes c.coordBytes = beToInt b c.coordBytes c.coordBytes ∧
     beToInt a 0 c.coordBytes ≠ 0 ∧
     beToInt a c.coordBytes c.coordBytes = 0)

instance (c : Params) (a b : ByteArray) : Decidable (cAddValid c a b) := by
  unfold cAddValid; infer_instance

/-- Valid-operand guard for `p256Mul` / `p384Mul` (R-157 point gate):
point is either the all-zero infinity blob or passes `cOnCurve`. -/
def cMulValid (c : Params) (p : ByteArray) : Prop :=
  p = ByteArray.mk (Array.replicate (2 * c.coordBytes) (0 : UInt8)) ∨ cOnCurve c p = true

instance (c : Params) (p : ByteArray) : Decidable (cMulValid c p) := by
  unfold cMulValid; infer_instance

/-- SEC 1 §2.3.3 compressed encoding: `parity || x_be(coordBytes)` where
`parity` is `0x03` if the last byte of `y` is odd and `0x02` if even. -/
def cEncodeCompressed (c : Params) (a : ByteArray) : ByteArray :=
  let xBytes := a.extract 0 c.coordBytes
  let lastByte := readByte a (2 * c.coordBytes - 1)
  let pfx : UInt8 := if lastByte % 2 = 1 then 0x03 else 0x02
  ByteArray.mk #[pfx] ++ xBytes

/-- ECDSA verification matching `Stack.P256P384.cEmitVerifyECDSAOps`
(FIPS 186-5 §6.4 over compressed pubkey `pubkey`, raw `r ‖ s` signature `sig`,
and message `preimage` hashed with `sha256`). -/
def cVerifyECDSA (c : Params) (sha256 : ByteArray → ByteArray)
    (sig pubkey preimage : ByteArray) : Bool :=
  let pkLenOk := decide (pubkey.size = c.coordBytes + 1)
  let clampedPk := clampBytes pubkey (c.coordBytes + 1)
  let sigLenOk := decide (sig.size = 2 * c.coordBytes)
  let clampedSig := clampBytes sig (2 * c.coordBytes)
  let lenOk := pkLenOk && sigLenOk
  let e := beToInt (sha256 preimage) 0 32
  let r := beToInt clampedSig 0 c.coordBytes
  let s := beToInt clampedSig c.coordBytes c.coordBytes
  let rOk := decide (r ≠ 0) && decide (r < c.n)
  let sOk := decide (s ≠ 0) && decide (s < c.n)
  let rangeOk := rOk && sOk
  let (qx, qy, dkValid) := decompressPubKeySpec c clampedPk
  let inputOk := (lenOk && rangeOk) && dkValid
  let w := gInv c s
  let u1 := mulP c.n e w
  let u2 := mulP c.n r w
  let (r1x, r1y) := cMulCoords c c.gx c.gy u1
  let (r2x, r2y) := cMulCoords c qx qy u2
  let (rx, _) := affineAddDirect c r1x r1y r2x r2y
  let rxModN := modP c.n rx
  let sigOk := decide (rxModN = r)
  inputOk && sigOk

end RunarVerification.Crypto.NistEC
