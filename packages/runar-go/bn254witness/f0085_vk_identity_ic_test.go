package bn254witness_test

// F-0085 (GK-BUG-001 identity-IC sub-case, AG-BUG-030): VerifyingKey.Validate
// used to accept an IC entry encoded as (0,0), the point at infinity.
//
// The on-chain MSM-binding verifier (compilers/go/codegen/bn254_groth16.go)
// bakes the IC points in as affine constants and has no identity handling for
// them:
//   - IC[0] = (0,0) makes groth16MSMStart's starting accumulator the point at
//     infinity, and the compiler panics while emitting the script.
//   - IC[i+1] = (0,0) is pushed as the affine base (0,0) of an on-chain scalar
//     ladder that assumes an on-curve base. For a non-zero pub_i it yields a
//     deterministic off-curve value, not pub_i·O = O, so the on-chain
//     accumulator stops agreeing with the off-chain computePreparedInputs (which
//     handles the identity correctly) and that slot's scalar is not bound by
//     the MSM.
// A real SP1 key has no identity IC entry. The loader now refuses one.
//
// What these tests prove: LoadSP1VKFromFile and VerifyingKey.Validate refuse
// an identity IC entry at index 0, 1 and 5 with an error naming the entry, and
// the two real SP1 v6.0.0 keys still load with every IC entry a non-identity
// G1 point.
// What they do not prove: anything about keys that bypass Validate (struct
// literals, NewVerifyingKeyFromPositive, direct callers of
// codegen.EmitGroth16VerifierWitnessAssistedWithMSM), or the separate
// single-slot "pin at least one" gate of GK-BUG-001.

import (
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	bn254 "github.com/consensys/gnark-crypto/ecc/bn254"

	"github.com/icellan/runar/packages/runar-go/bn254witness"
)

func TestF0085_LoaderRejectsIdentityICEntry(t *testing.T) {
	for _, idx := range []int{0, 1, 5} {
		m := readVKJSON(t)
		ic, ok := m["ic"].([]any)
		if !ok || len(ic) != 6 {
			t.Fatalf("fixture ic is not a 6-entry array")
		}
		ic[idx] = map[string]any{"x": "0", "y": "0"}
		want := "ic[" + string(rune('0'+idx)) + "]: point at infinity"
		mustRejectBecause(t, writeVK(t, m), want+" (identity IC entry)", want)
	}
}

func TestF0085_ValidateRejectsIdentityICEntry(t *testing.T) {
	path := filepath.Join(sp1FixtureDir(t), "vk.json")
	for _, idx := range []int{0, 1, 5} {
		vk, err := bn254witness.LoadSP1VKFromFile(path)
		if err != nil {
			t.Fatalf("load real fixture: %v", err)
		}
		vk.IC[idx] = &[2]*big.Int{big.NewInt(0), big.NewInt(0)}
		err = vk.Validate()
		if err == nil {
			t.Fatalf("Validate accepted IC[%d] = (0,0)", idx)
		}
		want := "ic[" + string(rune('0'+idx)) + "]: point at infinity"
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("IC[%d] = (0,0) rejected, but not by the identity guard: want %q, got: %v", idx, want, err)
		}
	}
}

// Over-strictness control: both real keys load and no IC entry is the identity.
func TestF0085_RealKeysHaveNoIdentityIC(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	repoRoot := filepath.Join(wd, "..", "..", "..")
	for _, p := range []string{
		filepath.Join(repoRoot, "tests", "vectors", "sp1", "v6.0.0", "vk.json"),
		filepath.Join(repoRoot, "examples", "go", "SP1Verifier.groth16.vk.json"),
	} {
		vk, err := bn254witness.LoadSP1VKFromFile(p)
		if err != nil {
			t.Fatalf("real VK %s rejected: %v", p, err)
		}
		for i, ic := range vk.IC {
			var g bn254.G1Affine
			g.X.SetBigInt(ic[0])
			g.Y.SetBigInt(ic[1])
			if g.IsInfinity() || !g.IsOnCurve() {
				t.Fatalf("%s: ic[%d] is not a non-identity G1 point", p, i)
			}
		}
	}
}
