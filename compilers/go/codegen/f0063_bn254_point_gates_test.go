package codegen

import (
	"fmt"
	"math/big"
	"strings"
	"testing"
)

// F-0063: bn254G1ScalarMul multiplied base points that are not on the curve.
// The ladder computes ((k mod r) + 3r)*P, which is k*P only when ord(P)
// divides r. An off-curve P lies on another curve y^2 = x^3 + b', so the
// result was a different point, and for P = (x, 0) it was the all-zero O for
// every k.
//
// F-0084: bn254G1Add had no case for the point at infinity as an operand.
// O + G ran to completion with the unified-slope value, which is not G.
//
// Every case runs on the go-sdk interpreter.
//
// What this proves: the ladder aborts in OP_VERIFY for off-curve bases and
// still answers for O and for curve points; bn254G1Add returns the other
// operand when one operand is O. What it does not prove: anything about an
// off-curve operand of bn254G1Add or bn254G1Negate, which are not gated.

func TestF0063_BN254G1ScalarMulBasePointGate(t *testing.T) {
	run := func(x, y, k *big.Int, tail ...StackOp) error {
		ops := []StackOp{pushPoint(x, y), pushBigInt(k)}
		ops = append(ops, gatherOps(EmitBN254G1ScalarMul)...)
		return buildAndExecute(t, append(ops, tail...))
	}
	b := big.NewInt
	pm1 := new(big.Int).Sub(bn254FieldP, b(1))

	for _, p := range []struct {
		name string
		x, y *big.Int
	}{
		{"(5,7) off curve", b(5), b(7)},
		{"(5,0) order 2 on another curve", b(5), b(0)},
		{"(0,1) x is zero", b(0), b(1)},
		{"(1,0) y is zero", b(1), b(0)},
		{"(p-1,p-1) largest coordinates", pm1, pm1},
	} {
		for _, k := range []*big.Int{b(0), b(1), b(12345), bn254CurveR} {
			t.Run(fmt.Sprintf("abort/%s/k=%s", p.name, k), func(t *testing.T) {
				// DROP 1 cannot fail, so an error can only come from the builtin.
				err := run(p.x, p.y, k, opcode("OP_DROP"), opcode("OP_1"))
				if err == nil {
					t.Fatal("bn254G1ScalarMul returned a value for a base point that is not on the curve")
				}
				if !strings.Contains(err.Error(), "OP_VERIFY failed") {
					t.Fatalf("script failed, but not at a VERIFY gate: %v", err)
				}
			})
		}
	}

	zx, zy := bn254AllZeroPoint()
	x5, y5 := bn254ComputeKG(t, 5)
	x7, y7 := bn254ComputeKG(t, 7)
	x35, y35 := bn254ComputeKG(t, 35)
	for _, c := range []struct {
		name            string
		x, y, k, ex, ey *big.Int
	}{
		{"5*G", b(1), b(2), b(5), x5, y5},
		{"7*(5G)", x5, y5, b(7), x35, y35},
		{"5*(7G)", x7, y7, b(5), x35, y35},
		{"0*O", zx, zy, b(0), zx, zy},
		{"1*O", zx, zy, b(1), zx, zy},
		{"2*O", zx, zy, b(2), zx, zy},
		{"12345*O", zx, zy, b(12345), zx, zy},
	} {
		t.Run("accept/"+c.name, func(t *testing.T) {
			if err := run(c.x, c.y, c.k, pushPoint(c.ex, c.ey), opcode("OP_EQUALVERIFY"), opcode("OP_1")); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestF0084_BN254G1AddIdentityOperand(t *testing.T) {
	b := big.NewInt
	zx, zy := bn254AllZeroPoint()
	x2, y2 := bn254ComputeKG(t, 2)
	x7, y7 := bn254ComputeKG(t, 7)
	negY := new(big.Int).Sub(bn254FieldP, b(2))

	points := []struct {
		name string
		x, y *big.Int
	}{
		{"G", b(1), b(2)}, {"-G", b(1), negY}, {"2G", x2, y2}, {"7G", x7, y7}, {"O", zx, zy},
	}
	eq := func(x, y *big.Int) []StackOp {
		return []StackOp{pushPoint(x, y), opcode("OP_EQUALVERIFY"), opcode("OP_1")}
	}
	for _, p := range points {
		t.Run("O+"+p.name, func(t *testing.T) {
			if err := runG1Add(t, zx, zy, p.x, p.y, eq(p.x, p.y)...); err != nil {
				t.Fatal(err)
			}
		})
		t.Run(p.name+"+O", func(t *testing.T) {
			if err := runG1Add(t, p.x, p.y, zx, zy, eq(p.x, p.y)...); err != nil {
				t.Fatal(err)
			}
		})
	}

	// The builtins produce O themselves, so their outputs must compose:
	// (G + (-G)) + 7G == 7G and 0*G + 7G == 7G.
	t.Run("(G+(-G))+7G", func(t *testing.T) {
		ops := []StackOp{pushPoint(b(1), b(2)), pushPoint(b(1), negY)}
		ops = append(ops, gatherOps(EmitBN254G1Add)...)
		ops = append(ops, pushPoint(x7, y7))
		ops = append(ops, gatherOps(EmitBN254G1Add)...)
		if err := buildAndExecute(t, append(ops, eq(x7, y7)...)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("0*G+7G", func(t *testing.T) {
		ops := []StackOp{pushPoint(b(1), b(2)), pushBigInt(b(0))}
		ops = append(ops, gatherOps(EmitBN254G1ScalarMul)...)
		ops = append(ops, pushPoint(x7, y7))
		ops = append(ops, gatherOps(EmitBN254G1Add)...)
		if err := buildAndExecute(t, append(ops, eq(x7, y7)...)); err != nil {
			t.Fatal(err)
		}
	})

	// Negative control: the comparison rejects a wrong answer.
	t.Run("O+G is not 2G", func(t *testing.T) {
		if err := runG1Add(t, zx, zy, b(1), b(2), eq(x2, y2)...); err == nil {
			t.Fatal("the script accepted 2G as O + G")
		}
	})
}
