package compiler

// F-1360: the shipped DSL Groth16Verifier took publicInput as a spend argument
// and bound nothing to it, so one deployed verification key accepted a valid
// proof of ANY statement. The contract is compiled here with publicInput = 1
// among its constructor arguments and executed under the go-sdk interpreter.
//
// Proves: the honest proof for statement 1 is accepted, and a proof that is
// valid for statement 2 under the same key is refused at the pairing result,
// including when the spender offers 2 as an argument. Does not prove anything
// about a node, or that a deployer picks the right publicInput.
//
// The name starts with TestF058 so that ci.yml runs it with the F-058 tests,
// outside the -race step: compiling this script under -race takes ~8 GB.

import (
	"math/big"
	"path/filepath"
	"testing"
)

func TestF058_F1360_Groth16VerifierDSL_BindsPublicInput(t *testing.T) {
	k := func(v int64) *big.Int { return big.NewInt(v) }
	const a, b, g, d, i0, i1, s, c = 11, 13, 17, 19, 23, 29, 1, 31
	neg := func(x int64) f058G2 { return f058FromG2(f058G2Mul(new(big.Int).Sub(f058R, k(x)))) }
	bn, gn, dn := neg(b), neg(g), neg(d)
	art, err := CompileFromSource(filepath.Join("..", "..", "..", "integration", "go", "contracts", "Groth16Verifier.runar.go"),
		CompileOptions{ConstructorArgs: map[string]interface{}{
			"alphaG1":     f058PointHex(f058G1Mul(k(a))),
			"betaNegG2X0": bn.x0, "betaNegG2X1": bn.x1, "betaNegG2Y0": bn.y0, "betaNegG2Y1": bn.y1,
			"gammaNegG2X0": gn.x0, "gammaNegG2X1": gn.x1, "gammaNegG2Y0": gn.y0, "gammaNegG2Y1": gn.y1,
			"deltaNegG2X0": dn.x0, "deltaNegG2X1": dn.x1, "deltaNegG2Y0": dn.y0, "deltaNegG2Y1": dn.y1,
			"iC0": f058PointHex(f058G1Mul(k(i0))), "iC1": f058PointHex(f058G1Mul(k(i1))),
			"publicInput": k(1),
		}})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	// A spender supplies the statement only if the contract takes it.
	takesStatement := false
	for _, m := range art.ABI.Methods {
		for _, p := range m.Params {
			takesStatement = takesStatement || p.Name == "publicInput"
		}
	}

	for _, pub := range []int64{1, 2} {
		inst := &f058Instance{lockHex: art.Script}
		if takesStatement {
			inst.pub = k(pub)
		}
		proofA := f058G1Mul(k(a*b + (i0+pub*i1)*g + c*d))
		err := f058Spend(t, inst, proofA, f058FromG2(f058G2Mul(k(s))), f058G1Mul(k(c)))
		switch {
		case pub == 1 && err != nil:
			t.Fatalf("honest proof of statement 1 REJECTED: %v", err)
		case pub == 2 && err == nil:
			t.Fatal("proof of statement 2 ACCEPTED by a verifier deployed for statement 1")
		case pub == 2 && f058IsInputAssertionFailure(err):
			t.Fatalf("statement 2 refused by an input assertion, not the pairing result: %v", err)
		}
	}
}
