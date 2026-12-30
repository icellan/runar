package bn254witness_test

import (
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/icellan/runar/packages/runar-go/bn254witness"
)

// F-1669: only LoadSP1VKFromFile validated a verifying key. A key built with
// the gnark converters reached the witness generator and
// PrecomputeAlphaNegBeta unchecked, apart from an on-curve check of alpha and
// -beta.
//
// Proves: GenerateWitness and BuildFromProofWithInputs refuse a key with a
// malformed point, and PrecomputeAlphaNegBeta refuses a malformed alpha or
// -beta. Does not prove: anything about a codegen.Groth16Config filled in by
// hand, which never passes through this package.
func TestF1669_WitnessRefusesMalformedVK(t *testing.T) {
	x0, x1, y0, y1 := nonSubgroupG2(t)
	off := [4]*big.Int{x0, x1, y0, y1}
	cases := []struct {
		name, want string
		mutate     func(vk *bn254witness.VerifyingKey)
	}{
		{"off-subgroup gamma", "gammaNegG2", func(vk *bn254witness.VerifyingKey) { vk.GammaNegG2 = off }},
		{"off-subgroup delta", "deltaNegG2", func(vk *bn254witness.VerifyingKey) { vk.DeltaNegG2 = off }},
		{"non-canonical alpha", "alphaG1.x", func(vk *bn254witness.VerifyingKey) {
			vk.AlphaG1[0] = new(big.Int).Add(vk.AlphaG1[0], vkFieldModulus())
		}},
		{"identity ic[1]", "ic[1]", func(vk *bn254witness.VerifyingKey) {
			vk.IC[1] = &[2]*big.Int{new(big.Int), new(big.Int)}
		}},
	}
	dir := sp1FixtureDir(t)
	rawHex, err := os.ReadFile(filepath.Join(dir, "groth16_raw_proof.hex"))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := bn254witness.ParseSP1RawProof(strings.TrimSpace(string(rawHex)))
	if err != nil {
		t.Fatal(err)
	}
	inputs, err := bn254witness.LoadSP1PublicInputs(filepath.Join(dir, "groth16_public_inputs.txt"))
	if err != nil {
		t.Fatal(err)
	}
	generators := map[string]func(bn254witness.VerifyingKey) error{
		"GenerateWitness": func(vk bn254witness.VerifyingKey) error {
			_, err := bn254witness.GenerateWitness(vk, proof, inputs)
			return err
		},
		"BuildFromProofWithInputs": func(vk bn254witness.VerifyingKey) error {
			_, err := bn254witness.BuildFromProofWithInputs(vk, proof, inputs)
			return err
		},
	}
	for gen, run := range generators {
		for _, tc := range cases {
			t.Run(gen+"/"+tc.name, func(t *testing.T) {
				vk, err := bn254witness.LoadSP1VKFromFile(filepath.Join(dir, "vk.json"))
				if err != nil {
					t.Fatal(err)
				}
				if err := run(vk); err != nil {
					t.Fatalf("the real key must be accepted: %v", err)
				}
				tc.mutate(&vk)
				err = run(vk)
				if err == nil || !strings.Contains(err.Error(), "verifying key: "+tc.want) {
					t.Fatalf("want a verifying key error naming %s, got %v", tc.want, err)
				}
			})
		}
	}
}

func TestF1669_PrecomputeRefusesMalformedPoints(t *testing.T) {
	vk, err := bn254witness.LoadSP1VKFromFile(filepath.Join(sp1FixtureDir(t), "vk.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bn254witness.PrecomputeAlphaNegBeta(vk.AlphaG1, vk.BetaNegG2); err != nil {
		t.Fatalf("the real key must be accepted: %v", err)
	}
	x0, x1, y0, y1 := nonSubgroupG2(t)
	if _, err := bn254witness.PrecomputeAlphaNegBeta(vk.AlphaG1, [4]*big.Int{x0, x1, y0, y1}); err == nil || !strings.Contains(err.Error(), "subgroup") {
		t.Errorf("off-subgroup -beta: want a subgroup error, got %v", err)
	}
	shifted := [2]*big.Int{new(big.Int).Add(vk.AlphaG1[0], vkFieldModulus()), vk.AlphaG1[1]}
	if _, err := bn254witness.PrecomputeAlphaNegBeta(shifted, vk.BetaNegG2); err == nil || !strings.Contains(err.Error(), "canonical") {
		t.Errorf("alpha.x + p: want a canonicity error, got %v", err)
	}
}
