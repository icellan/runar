package runar

import (
	"fmt"
	"math/big"
)

// secp256k1 curve parameters
var (
	ecP, _  = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
	ecN, _  = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	ecGX, _ = new(big.Int).SetString("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16)
	ecGY, _ = new(big.Int).SetString("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16)
)

// pointToCoords extracts (x, y) big.Ints from a 64-byte Point.
func pointToCoords(p Point) (*big.Int, *big.Int) {
	b := []byte(p)
	if len(b) != 64 {
		panic("runar: Point must be exactly 64 bytes")
	}
	x := new(big.Int).SetBytes(b[:32])
	y := new(big.Int).SetBytes(b[32:])
	return x, y
}

// coordsToPoint serializes (x, y) into a 64-byte Point.
func coordsToPoint(x, y *big.Int) Point {
	buf := make([]byte, 64)
	xb := x.Bytes()
	yb := y.Bytes()
	copy(buf[32-len(xb):32], xb)
	copy(buf[64-len(yb):64], yb)
	return Point(buf)
}

// fieldInv computes modular inverse mod p using Fermat's little theorem.
func fieldInv(a *big.Int) *big.Int {
	// a^(p-2) mod p
	exp := new(big.Int).Sub(ecP, big.NewInt(2))
	return new(big.Int).Exp(a, exp, ecP)
}

// ecAddCoords performs point addition on secp256k1.
func ecAddCoords(x1, y1, x2, y2 *big.Int) (*big.Int, *big.Int) {
	// Point at infinity checks (represented by (0, 0))
	if x1.Sign() == 0 && y1.Sign() == 0 {
		return new(big.Int).Set(x2), new(big.Int).Set(y2)
	}
	if x2.Sign() == 0 && y2.Sign() == 0 {
		return new(big.Int).Set(x1), new(big.Int).Set(y1)
	}

	// Same x, different y is O — the compiled affineAdd's `notinf` selector
	// tests exactly this (N-111), not y1 + y2 == p, so an off-curve pair
	// like (5, 7) + (5, 8) is O on-chain and a (x, 0) doubling is not.
	if x1.Cmp(x2) == 0 && y1.Cmp(y2) != 0 {
		return big.NewInt(0), big.NewInt(0)
	}

	var slope *big.Int
	if x1.Cmp(x2) == 0 && y1.Cmp(y2) == 0 {
		// N-110: the compiled tangent OP_VERIFYs py != 0 (O + O returned above).
		if y1.Sign() == 0 {
			panic("runar: EcAdd: cannot double a point with y = 0 (the tangent is vertical)")
		}
		// Point doubling: slope = (3*x1^2) / (2*y1)
		num := new(big.Int).Mul(x1, x1)
		num.Mul(num, big.NewInt(3))
		num.Mod(num, ecP)
		den := new(big.Int).Mul(big.NewInt(2), y1)
		den.Mod(den, ecP)
		slope = new(big.Int).Mul(num, fieldInv(den))
		slope.Mod(slope, ecP)
	} else {
		// Point addition: slope = (y2-y1) / (x2-x1)
		num := new(big.Int).Sub(y2, y1)
		num.Mod(num, ecP)
		den := new(big.Int).Sub(x2, x1)
		den.Mod(den, ecP)
		slope = new(big.Int).Mul(num, fieldInv(den))
		slope.Mod(slope, ecP)
	}

	// rx = slope^2 - x1 - x2
	rx := new(big.Int).Mul(slope, slope)
	rx.Sub(rx, x1)
	rx.Sub(rx, x2)
	rx.Mod(rx, ecP)

	// ry = slope * (x1 - rx) - y1
	ry := new(big.Int).Sub(x1, rx)
	ry.Mul(ry, slope)
	ry.Sub(ry, y1)
	ry.Mod(ry, ecP)

	return rx, ry
}

// scalarMulCoords performs scalar multiplication using double-and-add.
func scalarMulCoords(bx, by *big.Int, k *big.Int) (*big.Int, *big.Int) {
	// Reduce k mod n
	k = new(big.Int).Mod(k, ecN)
	if k.Sign() < 0 {
		k.Add(k, ecN)
	}
	if k.Sign() == 0 {
		return big.NewInt(0), big.NewInt(0)
	}

	rx, ry := big.NewInt(0), big.NewInt(0) // point at infinity
	started := false

	for i := k.BitLen() - 1; i >= 0; i-- {
		if started {
			rx, ry = ecAddCoords(rx, ry, rx, ry) // double
		}
		if k.Bit(i) == 1 {
			if !started {
				rx = new(big.Int).Set(bx)
				ry = new(big.Int).Set(by)
				started = true
			} else {
				rx, ry = ecAddCoords(rx, ry, bx, by) // add
			}
		}
	}
	return rx, ry
}

// requireCanonicalCoords panics unless x < p and y < p — the R-117 gate the
// compiled EcAdd / EcNegate OP_VERIFY before any field arithmetic (N-111), and
// EcPointX / EcPointY / EcEncodeCompressed before they return (F-0044).
func requireCanonicalCoords(fn string, x, y *big.Int) {
	if x.Cmp(ecP) >= 0 || y.Cmp(ecP) >= 0 {
		panic("runar: " + fn + ": point coordinate is not a canonical field element (x and y must be < p)")
	}
}

// EcAdd performs point addition on secp256k1.
func EcAdd(a, b Point) Point {
	ax, ay := pointToCoords(a)
	bx, by := pointToCoords(b)
	requireCanonicalCoords("EcAdd", ax, ay)
	requireCanonicalCoords("EcAdd", bx, by)
	rx, ry := ecAddCoords(ax, ay, bx, by)
	return coordsToPoint(rx, ry)
}

// EcMul performs scalar multiplication: k * P.
func EcMul(p Point, k Bigint) Point {
	px, py := pointToCoords(p)
	// R-157 (N-111): the compiled EcMul OP_VERIFYs `onCurve(P) OR P == O`
	// before its ladder, whose +3n trick is sound only for points of order n.
	if !(px.Sign() == 0 && py.Sign() == 0) && !EcOnCurve(p) {
		panic("runar: EcMul: point is neither on secp256k1 nor the point at infinity")
	}
	rx, ry := scalarMulCoords(px, py, big.NewInt(k))
	return coordsToPoint(rx, ry)
}

// EcMulGen performs scalar multiplication with the generator: k * G.
func EcMulGen(k Bigint) Point {
	rx, ry := scalarMulCoords(ecGX, ecGY, big.NewInt(k))
	return coordsToPoint(rx, ry)
}

// EcNegate returns the negated point (x, p - y).
func EcNegate(p Point) Point {
	px, py := pointToCoords(p)
	requireCanonicalCoords("EcNegate", px, py)
	negY := new(big.Int).Sub(ecP, py)
	negY.Mod(negY, ecP)
	return coordsToPoint(px, negY)
}

// EcOnCurve checks if a point is on the secp256k1 curve: y^2 = x^3 + 7 (mod p).
func EcOnCurve(p Point) bool {
	// N-184: a predicate over untrusted bytes must stay total. The compiled
	// emitPointLengthGate ANDs a width flag into the result instead of
	// aborting, so a 63- or 65-byte blob is `false`, not a panic — matching
	// `if (ecOnCurve(p)) {...} else {...}`, the idiom the codegen itself
	// documents for this builtin. pointToCoords panics on the wrong width,
	// which is correct for ecAdd/ecMul/ecNegate (the script aborts there too)
	// but wrong here, so this check must run before it.
	if len([]byte(p)) != 64 {
		return false
	}
	x, y := pointToCoords(p)
	// CL-BUG-161 / F-243: coordinate canonicity. pointToCoords parses each
	// half as an unsigned big.Int with no range check, so a coordinate
	// written as x0 + ecP (still exactly 32 bytes) reaches the field
	// arithmetic below, which reduces it mod ecP and accepts it as if it
	// were x0. The compiled script range-checks x < p AND y < p BEFORE the
	// curve-equation check (GAP-301), so this mock must reject what the
	// script rejects.
	if x.Cmp(ecP) >= 0 || y.Cmp(ecP) >= 0 {
		return false
	}
	// y^2 mod p
	lhs := new(big.Int).Mul(y, y)
	lhs.Mod(lhs, ecP)
	// x^3 + 7 mod p
	rhs := new(big.Int).Mul(x, x)
	rhs.Mul(rhs, x)
	rhs.Add(rhs, big.NewInt(7))
	rhs.Mod(rhs, ecP)
	return lhs.Cmp(rhs) == 0
}

// EcModReduce computes non-negative modular reduction: ((value % m) + m) % m.
func EcModReduce(value, m Bigint) Bigint {
	// D12 SECP-F1: the compiled script computes ((v tmod m) + m) tmod m
	// (ec-codegen.ts emitEcModReduce) and aborts on m == 0 (OP_MOD by zero).
	// Computed in big.Int so v tmod m + m cannot overflow int64.
	if m == 0 {
		panic("ecModReduce: modulus is zero (OP_MOD by zero aborts the script)")
	}
	bm := big.NewInt(m)
	r := new(big.Int).Rem(big.NewInt(value), bm)
	r.Add(r, bm)
	r.Rem(r, bm)
	return r.Int64()
}

// EcEncodeCompressed encodes a point as a 33-byte compressed public key.
func EcEncodeCompressed(p Point) ByteString {
	x, y := pointToCoords(p)
	requireCanonicalCoords("EcEncodeCompressed", x, y)
	buf := make([]byte, 33)
	if new(big.Int).And(y, big.NewInt(1)).Sign() == 0 {
		buf[0] = 0x02
	} else {
		buf[0] = 0x03
	}
	xb := x.Bytes()
	copy(buf[33-len(xb):33], xb)
	return ByteString(buf)
}

// EcMakePoint constructs a Point from two coordinate integers.
//
// The coordinates are BigintBig (*big.Int) and not Bigint (int64) because a
// secp256k1 coordinate is 256 bits: an int64 parameter cannot accept one, so
// the only points this could build were ones no curve contains. Contract
// source spells the type `runar.BigintBig`, which every .runar.go parser maps
// to the same `bigint` primitive as `runar.Bigint` — the emitted Script is
// unchanged. See EcPointX for the other half of the round-trip.
func EcMakePoint(x, y BigintBig) Point {
	if x == nil {
		x = new(big.Int)
	}
	if y == nil {
		y = new(big.Int)
	}
	if x.Sign() < 0 || y.Sign() < 0 {
		panic(fmt.Sprintf("runar: EcMakePoint needs unsigned coordinates, got (%s, %s) — "+
			"a Point is x[32]||y[32] big-endian unsigned", x, y))
	}
	if x.BitLen() > 256 || y.BitLen() > 256 {
		panic(fmt.Sprintf("runar: EcMakePoint coordinate wider than 32 bytes (x %d bits, y %d bits) — "+
			"it would not fit the Point encoding the script builds", x.BitLen(), y.BitLen()))
	}
	// N-183 / R-156: the script requires each coordinate to be a field
	// element, 0 <= v < p (OP_WITHIN + OP_VERIFY), not merely to fit 32 bytes.
	if x.Cmp(ecP) >= 0 || y.Cmp(ecP) >= 0 {
		panic(fmt.Sprintf("runar: EcMakePoint coordinate is not a field element (0 <= v < p), got (%s, %s)", x, y))
	}
	return coordsToPoint(x, y)
}

// EcPointX extracts the x-coordinate from a Point.
//
// Returns BigintBig. It used to return Bigint (int64) and reach it through
// big.Int.Int64(), which keeps the low 8 bytes of a 256-bit coordinate and
// reads them as signed: EcPointX(3G) came back as -8790479930575014151 while
// the compiled OP_SPLIT/OP_BIN2NUM pair left the whole 32-byte coordinate on
// the stack. The divergence was recorded as `knownDivergent` in
// mock_script_agreement_test.go; that row now has to agree.
func EcPointX(p Point) BigintBig {
	x, y := pointToCoords(p)
	requireCanonicalCoords("EcPointX", x, y)
	return x
}

// EcPointY extracts the y-coordinate from a Point. See EcPointX.
func EcPointY(p Point) BigintBig {
	x, y := pointToCoords(p)
	requireCanonicalCoords("EcPointY", x, y)
	return y
}
