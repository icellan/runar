package codegen

// F-1400: script-level consumer for tests/vectors/bn254_pairing.json.
//
// Until F-1400 the only reader of the gnark-crypto pairing corpus was
// conformance/scripts/check-bn254-pairing-invariants.mjs, which checks gnark's
// recorded outputs against each other and never runs a script. This runs
// vectors on the go-sdk interpreter. By default it runs the fixed subset in
// f1400DefaultRows, to keep the ./codegen CI step inside its timeout; set
// RUNAR_BN254_FULL_CORPUS=1 to run every row (several minutes more).
//
//   single_pairing   : EmitBN254PairingRaw, the 12 Fp limbs equal expected_gt
//   product_pairing  : EmitBN254MultiPairing4Raw (same). A two-pair row is
//                      padded with (G1, G2) and (-G1, G2), which contribute
//                      the GT identity. The four-pair rows also check that the
//                      boolean EmitBN254MultiPairing4 agrees with is_one (not
//                      every row: one execution takes several seconds).
//   any all-zero point (the corpus records e(O,Q) = e(P,O) = 1): the script
//                      has no encoding for the point at infinity and must
//                      reject it at input validation.
//
// What this proves: the pairing codegen (go tier) reproduces gnark-crypto's GT
// value limb for limb on every finite row it runs, and rejects the two infinity
// rows. What it does not prove: the rows outside the default subset when
// RUNAR_BN254_FULL_CORPUS is unset, anything about other tiers, the DSL
// lowering that calls these emitters, EmitBN254Pairing without the Raw tail,
// or inputs outside the corpus.

import (
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
)

// The default subset, by description: four single pairings, both infinity rows,
// two two-pair products (one is one, one is not) and both four-pair rows.
const (
	f1400RowK1        = "e(1*G1, G2) — bilinearity class k=1"
	f1400RowTwoPairs  = "e(65537*G1, G2) * e(-G1, 65537*G2) = 1 (Groth16-style product)"
	f1400RowFourPairs = "e(A,B) * e(-alpha,beta) * e(-C,delta) * e(-vk_x,gamma) = 1 — the four-term Groth16 verification shape"
)

var f1400DefaultRows = []string{
	f1400RowK1,
	"e(2*G1, 3*G2) — same class, 2*3 = 6",
	"e(12*G1, 144*G2) — same class, 12*144 = 1728",
	"e((r+2)*G1, G2) — scalar reduces mod r into class k=2",
	"e(O, G2) = 1 — G1 argument is the point at infinity",
	"e(G1, O) = 1 — G2 argument is the point at infinity",
	f1400RowTwoPairs,
	f1400RowFourPairs,
	"NEGATIVE CONTROL: the same four-term product with A off by one generator — must NOT be 1",
	"NEGATIVE CONTROL: e(1*G1, G2) * e(-G1, 2*G2) != 1 (exponents 1 and 2 disagree)",
}

// f1400Row returns the vector with this description, failing if it is gone.
func f1400Row(t *testing.T, vecs []f1400Vec, desc string) f1400Vec {
	t.Helper()
	for _, v := range vecs {
		if v.Desc == desc {
			return v
		}
	}
	t.Fatalf("bn254_pairing.json has no row %q", desc)
	return f1400Vec{}
}

type f1400Vec struct {
	Op         string   `json:"op"`
	G1         []string `json:"g1_points"` // x, y per point
	G2         []string `json:"g2_points"` // x0, x1, y0, y1 per point
	ExpectedGT []string `json:"expected_gt"`
	IsOne      bool     `json:"is_one"`
	Desc       string   `json:"description"`
}

func f1400Load(t *testing.T) []f1400Vec {
	t.Helper()
	data, err := os.ReadFile("../../../tests/vectors/bn254_pairing.json")
	if err != nil {
		t.Fatalf("load bn254_pairing.json: %v", err)
	}
	var f struct {
		Vectors []f1400Vec `json:"vectors"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("parse bn254_pairing.json: %v", err)
	}
	if len(f.Vectors) == 0 {
		t.Fatal("no vectors in bn254_pairing.json")
	}
	return f.Vectors
}

func f1400HasInfinity(t *testing.T, v f1400Vec) bool {
	t.Helper()
	zero := func(limbs []string, width int) bool {
		for i := 0; i < len(limbs); i += width {
			all := true
			for _, l := range limbs[i : i+width] {
				all = all && bn254Hex(t, l).Sign() == 0
			}
			if all {
				return true
			}
		}
		return false
	}
	return zero(v.G1, 2) || zero(v.G2, 4)
}

// f1400Inputs pushes the row's (G1, G2) pairs in the emitters' argument order.
func f1400Inputs(t *testing.T, v f1400Vec) []StackOp {
	t.Helper()
	pairs := len(v.G1) / 2
	if len(v.G2) != 4*pairs {
		t.Fatalf("%s: %d G1 limbs but %d G2 limbs", v.Desc, len(v.G1), len(v.G2))
	}
	var ops []StackOp
	for i := 0; i < pairs; i++ {
		ops = append(ops, pushPoint(bn254Hex(t, v.G1[2*i]), bn254Hex(t, v.G1[2*i+1])))
		for _, l := range v.G2[4*i : 4*i+4] {
			ops = append(ops, pushBigInt(bn254Hex(t, l)))
		}
	}
	if v.Op != "product_pairing" {
		return ops
	}
	if pairs != 2 && pairs != 4 {
		t.Fatalf("%s: unsupported pair count %d", v.Desc, pairs)
	}
	if pairs == 2 {
		x0, x1, y0, y1 := bn254G2Gen()
		for _, gy := range []*big.Int{big.NewInt(2), new(big.Int).Sub(bn254FieldP, big.NewInt(2))} {
			ops = append(ops, pushPoint(big.NewInt(1), gy),
				pushBigInt(x0), pushBigInt(x1), pushBigInt(y0), pushBigInt(y1))
		}
	}
	return ops
}

// f1400ExpectGT runs the Raw emitter and compares all 12 limbs. The emitter
// leaves them with C0.B0.A0 deepest and C1.B2.A1 on top; expected_gt is
// gnark's GT.Marshal order, C1.B2.A1 first, so it is consumed front to back.
func f1400ExpectGT(t *testing.T, v f1400Vec, expected []string) []StackOp {
	t.Helper()
	if len(expected) != 12 {
		t.Fatalf("%s: expected_gt has %d limbs", v.Desc, len(expected))
	}
	ops := f1400Inputs(t, v)
	if v.Op == "product_pairing" {
		ops = append(ops, gatherOps(EmitBN254MultiPairing4Raw)...)
	} else {
		ops = append(ops, gatherOps(EmitBN254PairingRaw)...)
	}
	for _, l := range expected {
		ops = append(ops, pushBigInt(bn254Hex(t, l)), opcode("OP_NUMEQUALVERIFY"))
	}
	return append(ops, opcode("OP_1"))
}

func TestBN254PairingCorpus_Script(t *testing.T) {
	all := f1400Load(t)
	rows := all
	if os.Getenv("RUNAR_BN254_FULL_CORPUS") != "1" {
		rows = nil
		for _, desc := range f1400DefaultRows {
			rows = append(rows, f1400Row(t, all, desc))
		}
	}
	t.Logf("running %d of %d pairing vectors (RUNAR_BN254_FULL_CORPUS=1 for all)", len(rows), len(all))
	for _, v := range rows {
		v := v
		t.Run(v.Desc, func(t *testing.T) {
			if v.Op != "single_pairing" && v.Op != "product_pairing" {
				t.Fatalf("unknown op %q", v.Op)
			}
			if f1400HasInfinity(t, v) {
				err := buildAndExecute(t, f1400ExpectGT(t, v, v.ExpectedGT))
				if err == nil {
					t.Fatal("script accepted an all-zero point")
				}
				// Input validation aborts with OP_EQUALVERIFY; the limb
				// comparison above uses OP_NUMEQUALVERIFY.
				if !strings.Contains(err.Error(), "OP_EQUALVERIFY") {
					t.Fatalf("rejected, but not by input validation: %v", err)
				}
				return
			}
			if err := buildAndExecute(t, f1400ExpectGT(t, v, v.ExpectedGT)); err != nil {
				t.Fatalf("script GT differs from expected_gt: %v", err)
			}
			if v.Op != "product_pairing" || len(v.G1) != 8 {
				return
			}
			ops := append(f1400Inputs(t, v), gatherOps(EmitBN254MultiPairing4)...)
			if !v.IsOne {
				ops = append(ops, opcode("OP_NOT"))
			}
			if err := buildAndExecute(t, ops); err != nil {
				t.Fatalf("boolean verifier disagrees with is_one=%v: %v", v.IsOne, err)
			}
		})
	}
}

// Negative controls: a wrong limb and a wrong boolean must both fail, or every
// pass above is vacuous. Each uses a row whose unmodified form passes above.
func TestBN254PairingCorpus_Script_WrongResult(t *testing.T) {
	vecs := f1400Load(t)
	for _, c := range []struct {
		desc  string
		limbs []int
	}{
		{f1400RowK1, []int{0, 11}},   // single-pairing emitter
		{f1400RowTwoPairs, []int{0}}, // four-pair Raw emitter
	} {
		v := f1400Row(t, vecs, c.desc)
		for _, limb := range c.limbs {
			wrong := append([]string(nil), v.ExpectedGT...)
			wrong[limb] = new(big.Int).Add(bn254Hex(t, wrong[limb]), big.NewInt(1)).Text(16)
			if err := buildAndExecute(t, f1400ExpectGT(t, v, wrong)); err == nil {
				t.Errorf("%s: script accepted limb %d + 1", v.Desc, limb)
			}
		}
	}

	v := f1400Row(t, vecs, f1400RowFourPairs)
	if !v.IsOne {
		t.Fatalf("%s: expected an is_one row", v.Desc)
	}
	ops := append(f1400Inputs(t, v), gatherOps(EmitBN254MultiPairing4)...)
	err := buildAndExecute(t, append(ops, opcode("OP_NOT")))
	if err == nil {
		t.Fatalf("%s: boolean verifier accepted the inverted is_one", v.Desc)
	}
	if !strings.Contains(err.Error(), "false stack entry") {
		t.Fatalf("%s: inverted boolean failed for another reason: %v", v.Desc, err)
	}
}
