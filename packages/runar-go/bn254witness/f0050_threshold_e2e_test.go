package bn254witness_test

import (
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bn254"

	"github.com/icellan/runar/compilers/go/codegen"
	"github.com/icellan/runar/packages/runar-go/bn254witness"
)

// F-0050 (CL-BUG-050): the witness-assisted Groth16 verifier built with
// ModuloThreshold = 2048 (the value DefaultGroth16Config and
// Groth16ConfigFromGnark set) must accept an honest proof on the go-sdk
// script VM. Before the fix the BN254 flat adapters restarted every slot's
// size estimate at 48 bytes, no deferred reduction ever fired, and unreduced
// Fp12 accumulators doubled in size each Miller-loop squaring, so the script
// could not finish (the existing end-to-end tests all pin ModuloThreshold = 0
// and never saw it).
//
// Proves: an honest trivial-instance proof verifies at threshold 2048 on the
// raw (no MSM binding) verifier.
// Does not prove: anything about the SP1 v6 fixture or the MSM-bound
// verifier CompileGroth16WA deploys; those run at 2048 in
// compilers/go/codegen/f0050_threshold2048_sp1_test.go.
func TestF0050_GrothWA_Threshold2048_HonestProofAccepts(t *testing.T) {
	vk, proof, publicInputs := trivialGroth16Instance(t)
	w, err := bn254witness.GenerateWitness(vk, proof, publicInputs)
	if err != nil {
		t.Fatal(err)
	}
	ops := append(w.ToStackOps(), f0050RawVerifier2048(t, vk)...)
	t0 := time.Now()
	err = codegen.BuildAndExecuteOps(ops)
	t.Logf("threshold-2048 verifier executed in %v", time.Since(t0))
	if err != nil {
		t.Fatalf("honest proof rejected at ModuloThreshold=2048: %v", err)
	}
}

func f0050RawVerifier2048(t *testing.T, vk bn254witness.VerifyingKey) []codegen.StackOp {
	t.Helper()
	ab, err := bn254witness.PrecomputeAlphaNegBeta(vk.AlphaG1, vk.BetaNegG2)
	if err != nil {
		t.Fatal(err)
	}
	config := codegen.Groth16Config{ModuloThreshold: 2048, AlphaNegBetaFp12: ab, GammaNegG2: vk.GammaNegG2, DeltaNegG2: vk.DeltaNegG2}
	var vops []codegen.StackOp
	codegen.EmitGroth16VerifierWitnessAssisted(func(op codegen.StackOp) { vops = append(vops, op) }, config)
	return vops
}

// TestF0050_GrothWA_Threshold2048_TamperedWitnessRejected: the threshold-2048
// verifier is executable only since the F-0050 fix, so before it no rejection
// had ever been tested on this configuration (the tampered-proof tests in
// groth16_script_test.go run at threshold 0). Each case below changes ONE
// witness element of the honest trivial instance, or proves a false public
// input with the honest generator, and must be rejected by the threshold-2048
// verifier on the go-sdk VM. Every rejection must come from a verify opcode
// (OP_VERIFY / OP_EQUALVERIFY / ...), not from a size or resource limit:
// a script that dies of an oversized value would "reject" a forgery and lock
// an honest proof alike, which is the bug this item fixes.
//
// Proves: on the raw verifier at threshold 2048, a wrong Miller gradient
// (first, middle, last), a wrong residue coefficient, a wrong in-range
// scaling index, a swapped prepared-inputs point and an honest witness for a
// false public input are each rejected by a check, not by a resource abort.
// Does not prove: rejection of every possible forgery, or anything about the
// MSM-bound verifier (see compilers/go/codegen/f0050_threshold2048_sp1_test.go).
func TestF0050_GrothWA_Threshold2048_TamperedWitnessRejected(t *testing.T) {
	if testing.Short() {
		t.Skip("several interpreter runs of the full verifier")
	}
	vk, proof, publicInputs := trivialGroth16Instance(t)
	verifier := f0050RawVerifier2048(t, vk)
	honest := func(t *testing.T) *bn254witness.Witness {
		t.Helper()
		w, err := bn254witness.GenerateWitness(vk, proof, publicInputs)
		if err != nil {
			t.Fatalf("GenerateWitness: %v", err)
		}
		return w
	}
	mustReject := func(t *testing.T, w *bn254witness.Witness) {
		t.Helper()
		err := codegen.BuildAndExecuteOps(append(w.ToStackOps(), verifier...))
		if err == nil {
			t.Fatal("threshold-2048 verifier ACCEPTED a tampered witness")
		}
		if !f0050IsVerifyFailure(err) {
			t.Fatalf("rejected, but not by a verify opcode: %v", err)
		}
		t.Logf("rejected: %v", err)
	}
	plusOne := func(v *big.Int) *big.Int { return new(big.Int).Add(v, big.NewInt(1)) }

	t.Run("Control_HonestAccepted", func(t *testing.T) {
		if err := codegen.BuildAndExecuteOps(append(honest(t).ToStackOps(), verifier...)); err != nil {
			t.Fatalf("honest proof rejected: %v", err)
		}
	})
	for _, pos := range []string{"first", "middle", "last"} {
		pos := pos
		t.Run("MillerGradientPlusOne_"+pos, func(t *testing.T) {
			w := honest(t)
			i := map[string]int{"first": 0, "middle": len(w.MillerGradients) / 2, "last": len(w.MillerGradients) - 1}[pos]
			w.MillerGradients[i] = plusOne(w.MillerGradients[i])
			mustReject(t, w)
		})
	}
	t.Run("ResidueC3PlusOne", func(t *testing.T) {
		w := honest(t)
		w.ResidueC[3] = plusOne(w.ResidueC[3])
		mustReject(t, w)
	})
	t.Run("ResidueScalingRotated", func(t *testing.T) {
		w := honest(t)
		w.ResidueScaling = (w.ResidueScaling + 1) % 3
		mustReject(t, w)
	})
	t.Run("PreparedInputsSwappedForOtherOnCurvePoint", func(t *testing.T) {
		w := honest(t)
		_, _, g1, _ := bn254.Generators()
		var p bn254.G1Affine
		p.ScalarMultiplication(&g1, big.NewInt(5))
		pi := bn254witness.G1AffineToBig(p)
		if pi[0].Cmp(w.PreparedInputs[0]) == 0 && pi[1].Cmp(w.PreparedInputs[1]) == 0 {
			t.Fatal("premise: 5*G1 is the honest prepared-inputs point")
		}
		w.PreparedInputs = pi
		mustReject(t, w)
	})
	t.Run("HonestWitnessForFalsePublicInput", func(t *testing.T) {
		falsePubs := make([]*big.Int, len(publicInputs))
		for i, v := range publicInputs {
			falsePubs[i] = new(big.Int).Set(v)
		}
		falsePubs[0] = plusOne(falsePubs[0])
		w, err := bn254witness.GenerateWitness(vk, proof, falsePubs)
		if err != nil {
			t.Fatalf("GenerateWitness(false public input): %v", err)
		}
		mustReject(t, w)
	})
}

// f0050IsVerifyFailure reports whether a script error is a failed check
// rather than a resource or size limit.
func f0050IsVerifyFailure(err error) bool {
	s := err.Error()
	for _, k := range []string{"OP_VERIFY", "OP_EQUALVERIFY", "OP_NUMEQUALVERIFY", "OP_CHECKSIGVERIFY", "false stack entry"} {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}
