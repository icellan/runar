package codegen_test

// F-0050 (CL-BUG-050): the SP1 v6 fixture against the MSM-bound
// witness-assisted verifier at ModuloThreshold = 2048, the value
// DefaultGroth16Config and Groth16ConfigFromGnark return. Before the F-0050
// fix that verifier never finished on the go-sdk VM (no deferred reduction
// fired, Fp12 values doubled every Miller-loop squaring), so neither an
// honest accept nor any rejection had ever been observed on it.
//
// The verifier here is EmitGroth16VerifierWitnessAssistedWithMSM followed by
// OptimizeStackOps + OptimizeBN254Ops: the ops CompileGroth16WA deploys. The
// MSM-binding branch runs in its own sub-trackers (emitWAGroth16MSMBind), so
// it is the path where the F-0050 size table is copied and discarded.
//
// Proves, at threshold 2048 on the real SP1 v6 VK + proof:
//   - the honest proof is accepted by the optimized MSM-bound verifier;
//   - every GK-BUG-005 forgery (false statement with the honest generator,
//     forged residue c / c^-1, out-of-range and wrong in-range scaling) is
//     rejected, on the optimized MSM-bound and on the raw verifier;
//   - a wrong mid-loop Miller gradient, a negated proof A, and an on-chain
//     public input that disagrees with the honest prepared-inputs point are
//     rejected by a verify opcode, not by a size or resource abort.
// Does not prove: that the F-0050 size table is an upper bound on every path
// (not provable by test), or anything about F-0051 (single-mod fSub in
// fp2MulByNonResidue).

import (
	"math/big"
	"strings"
	"testing"

	"github.com/icellan/runar/compilers/go/codegen"
	"github.com/icellan/runar/packages/runar-go/bn254witness"
)

func TestF0050_GKBUG005_WithMSMOptimized_Threshold2048(t *testing.T) {
	gk005CaseThr(t, true, true, 2048)
}

func TestF0050_GKBUG005_Raw_Threshold2048(t *testing.T) {
	gk005CaseThr(t, false, false, 2048)
}

func TestF0050_SP1_WithMSMOptimized_Threshold2048_TamperedRejected(t *testing.T) {
	if testing.Short() {
		t.Skip("several interpreter runs of the full verifier")
	}
	vk, proof, pubs := gk005LoadSP1(t)
	cfg := gk005MSMConfig(t, vk)
	cfg.ModuloThreshold = 2048
	verifier := gk005OptimizedVerifier(cfg)

	mustReject := func(t *testing.T, w *bn254witness.Witness) {
		t.Helper()
		err := gk005Run(verifier, w)
		if err == nil {
			t.Fatal("threshold-2048 optimized MSM verifier ACCEPTED a tampered witness")
		}
		s := err.Error()
		if !strings.Contains(s, "VERIFY failed") && !strings.Contains(s, "false stack entry") {
			t.Fatalf("rejected, but not by a verify opcode: %v", err)
		}
		t.Logf("rejected: %v", err)
	}

	t.Run("Control_HonestAccepted", func(t *testing.T) {
		if err := gk005Run(verifier, gk005Witness(t, true, vk, proof, pubs)); err != nil {
			t.Fatalf("honest SP1 v6 proof rejected at ModuloThreshold=2048: %v", err)
		}
	})
	t.Run("MidLoopMillerGradientPlusOne", func(t *testing.T) {
		w := gk005Witness(t, true, vk, proof, pubs)
		i := len(w.MillerGradients) / 2
		w.MillerGradients[i] = new(big.Int).Add(w.MillerGradients[i], big.NewInt(1))
		mustReject(t, w)
	})
	t.Run("NegatedProofA", func(t *testing.T) {
		bad := proof
		bad.A = [2]*big.Int{
			new(big.Int).Set(proof.A[0]),
			new(big.Int).Sub(codegen.Bn254FieldPrime(), proof.A[1]),
		}
		// The generator builds an honest-shaped witness for the negated
		// point (it does not check the pairing), so only the script decides.
		mustReject(t, gk005Witness(t, true, vk, bad, pubs))
	})
	t.Run("OnChainPublicInputDisagreesWithPreparedInputs", func(t *testing.T) {
		// Honest witness (prepared inputs for the TRUE statement) but the
		// on-chain pub_0 the MSM binding recomputes against is pub_0 + 1.
		w := gk005Witness(t, true, vk, proof, pubs)
		w.PublicInputs[0] = new(big.Int).Add(w.PublicInputs[0], big.NewInt(1))
		mustReject(t, w)
	})
}
