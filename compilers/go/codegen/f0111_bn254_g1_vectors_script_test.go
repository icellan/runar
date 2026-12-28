package codegen

// F-0111: script-level consumer for the BN254 G1 research vectors.
//
// Until F-0111 nothing executed tests/vectors/bn254_g1.json against the
// compiled bn254G1Add / bn254G1ScalarMul / bn254G1OnCurve scripts; the only
// consumer was the native Go mock (packages/runar-go/bn254_vectors_test.go).
// This runs every vector in bn254_g1.json and bn254_g1_adversarial.json on the
// go-sdk interpreter through the same harness the other BN254 script tests use
// (buildAndExecute):
//
//   add / scalar_mul : push inputs, builtin, push expected, OP_EQUALVERIFY OP_1
//   expect_abort     : push inputs, builtin, OP_DROP OP_1 -- must FAIL with
//                      "OP_VERIFY failed", the F-091 omega gate's opcode (the
//                      tail cannot fail, and every coordinate is canonical so
//                      the R-141 canon verify does not fire)
//   on_curve         : push point, builtin, OP_NOT if false is expected
//
// The vector files deliberately omit any O operand to add (O + O, O + Q,
// Q + O: F-0084, executed in f0063_bn254_point_gates_test.go) and non-canonical
// encodings (the script's R-141 gate rejects what the mock accepts), so
// nothing here is skipped.
//
// What this proves: the compiled scripts agree with gnark-crypto (and the
// independent bigint check in tests/f0111-bn254-g1-adversarial-vectors.test.ts)
// on every checked-in G1 vector, including P + (-P) = O, k = 0 / r / 2r,
// scalars >= r, non-generator bases, invalid-curve points and the omega abort.
// What it does not prove: behaviour on O operands, on off-curve inputs to
// add / scalar_mul (f0063_bn254_point_gates_test.go covers O operands and
// off-curve scalar_mul inputs), or anything in another tier.

import (
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
)

type f0111G1Vec struct {
	Op              string  `json:"op"`
	Ax              string  `json:"ax"`
	Ay              string  `json:"ay"`
	Bx              *string `json:"bx,omitempty"`
	By              *string `json:"by,omitempty"`
	Scalar          *string `json:"scalar,omitempty"`
	ExpectedX       *string `json:"expected_x,omitempty"`
	ExpectedY       *string `json:"expected_y,omitempty"`
	ExpectedOnCurve *bool   `json:"expected_on_curve,omitempty"`
	ExpectAbort     bool    `json:"expect_abort,omitempty"`
	Desc            string  `json:"description"`
}

func f0111Load(t *testing.T, name string) []f0111G1Vec {
	t.Helper()
	data, err := os.ReadFile("../../../tests/vectors/" + name)
	if err != nil {
		t.Fatalf("load %s: %v", name, err)
	}
	var f struct {
		Vectors []f0111G1Vec `json:"vectors"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	if len(f.Vectors) == 0 {
		t.Fatalf("no vectors in %s", name)
	}
	return f.Vectors
}

// f0111Ops builds the script for one vector, or nil for an unknown op.
func f0111Ops(t *testing.T, v f0111G1Vec, expX, expY *big.Int) []StackOp {
	h := func(s string) *big.Int { return bn254Hex(t, s) }
	var ops []StackOp
	ops = append(ops, pushPoint(h(v.Ax), h(v.Ay)))
	switch v.Op {
	case "add":
		ops = append(ops, pushPoint(h(*v.Bx), h(*v.By)))
		ops = append(ops, gatherOps(EmitBN254G1Add)...)
	case "scalar_mul":
		ops = append(ops, pushBigInt(h(*v.Scalar)))
		ops = append(ops, gatherOps(EmitBN254G1ScalarMul)...)
	case "on_curve":
		ops = append(ops, gatherOps(EmitBN254G1OnCurve)...)
		if !*v.ExpectedOnCurve {
			ops = append(ops, opcode("OP_NOT"))
		}
		return ops
	default:
		return nil
	}
	if v.ExpectAbort {
		return append(ops, opcode("OP_DROP"), opcode("OP_1"))
	}
	return append(ops, pushPoint(expX, expY), opcode("OP_EQUALVERIFY"), opcode("OP_1"))
}

func TestBN254G1Vectors_Script(t *testing.T) {
	for _, file := range []string{"bn254_g1.json", "bn254_g1_adversarial.json"} {
		for _, v := range f0111Load(t, file) {
			v := v
			t.Run(file+"/"+v.Desc, func(t *testing.T) {
				var ex, ey *big.Int
				if v.ExpectedX != nil {
					ex, ey = bn254Hex(t, *v.ExpectedX), bn254Hex(t, *v.ExpectedY)
				}
				ops := f0111Ops(t, v, ex, ey)
				if ops == nil {
					t.Fatalf("unknown op %q", v.Op)
				}
				err := buildAndExecute(t, ops)
				if v.ExpectAbort {
					if err == nil {
						t.Fatal("script returned a value; the builtin must abort on this input")
					}
					if !strings.Contains(err.Error(), "OP_VERIFY failed") {
						t.Fatalf("script failed, but not at a VERIFY gate: %v", err)
					}
					return
				}
				if err != nil {
					t.Fatalf("script disagrees with the vector: %v", err)
				}
			})
		}
	}
}

// Negative controls: the harness must reject a wrong answer, or every pass
// above is vacuous. P + (-P) is checked against G instead of O; every on_curve
// vector is run with its expectation inverted (so a falsy final stack item
// must fail the run); and the first add of two random wide points
// ("adversarial: wide P + wide Q") is checked against its expected x + 1.
func TestBN254G1Vectors_Script_WrongResult(t *testing.T) {
	foundNeg, onCurve := false, 0
	for _, v := range f0111Load(t, "bn254_g1_adversarial.json") {
		if !foundNeg && v.Op == "add" && !v.ExpectAbort && bn254Hex(t, *v.ExpectedX).Sign() == 0 && bn254Hex(t, v.Ax).Sign() != 0 {
			foundNeg = true
			if err := buildAndExecute(t, f0111Ops(t, v, big.NewInt(1), big.NewInt(2))); err == nil {
				t.Errorf("%s: script accepted G as the result", v.Desc)
			}
		}
		if v.Op == "on_curve" {
			onCurve++
			flipped := !*v.ExpectedOnCurve
			v.ExpectedOnCurve = &flipped
			if err := buildAndExecute(t, f0111Ops(t, v, nil, nil)); err == nil {
				t.Errorf("%s: script accepted the inverted on_curve answer", v.Desc)
			}
		}
	}
	if !foundNeg || onCurve == 0 {
		t.Fatalf("negative-control vectors missing: P+(-P)=O found %v, on_curve %d", foundNeg, onCurve)
	}
	for _, v := range f0111Load(t, "bn254_g1.json") {
		if v.Op == "add" && strings.HasPrefix(v.Desc, "adversarial: wide P + wide Q") {
			ex := new(big.Int).Add(bn254Hex(t, *v.ExpectedX), big.NewInt(1))
			if err := buildAndExecute(t, f0111Ops(t, v, ex, bn254Hex(t, *v.ExpectedY))); err == nil {
				t.Errorf("%s: script accepted expected_x + 1", v.Desc)
			}
			return
		}
	}
	t.Fatal("no wide-point add vector found for the negative control")
}
