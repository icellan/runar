package bn254witness

// F-1171 (CL-DOC-060): stale or false documentation across the Groth16
// witness / SDK surface. This file pins the corrected statements:
//
//   - the deployed verifier (EmitGroth16VerifierWitnessAssistedWithMSM) does
//     NOT merely on-curve-check prepared_inputs; it recomputes the
//     accumulator on chain, so no doc may say it never runs a variable-base
//     MSM or "simply on-curve-checks" the point (msm.go, witness.go, README);
//   - the README no longer says the Fp12 constant is multiplied in "before
//     running the shared final exponentiation" (the residue check replaced
//     it);
//   - miller_loop.go documents the pair order its caller really passes
//     ((A, B), (prepared, -gamma), (C, -delta));
//   - sdk_groth16.go no longer says the public inputs are baked in
//     unconditionally (only pinned ones are);
//   - the VK schema and LoadSP1VKFromFile agree that numPubInputs 0 is
//     invalid;
//   - the Groth16Verifier contract header no longer claims witness-assisted
//     codegen and ~50-100 KB (it uses bn254MultiPairing4 and compiles to a
//     multi-megabyte script);
//   - the R-141 execution-test header no longer says there is no bn254
//     fixture under conformance/tests.
//
// Proves: each stale phrase is gone from its file, and the schema minimum and
// the loader's numPubInputs <= 0 refusal agree. Does not prove that the
// replacement prose is accurate beyond the phrases checked below; that was
// read against compilers/go/codegen/bn254_groth16.go and
// compilers/go/compiler/groth16_wa.go.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var f1171Marker = regexp.MustCompile(`(?m)^\s*(//|#|\*)+ ?`)

// f1171Flat strips leading comment markers and collapses whitespace so a
// phrase that a line wrap split still matches.
func f1171Flat(s string) string {
	s = f1171Marker.ReplaceAllString(s, "")
	return strings.Join(strings.Fields(s), " ")
}

func TestF1171_StalePhrasesAreGone(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	cases := []struct {
		file   string
		phrase string
	}{
		{"packages/runar-go/bn254witness/msm.go", "simply on-curve-checks this point"},
		{"packages/runar-go/bn254witness/witness.go", "does not have to run variable-base scalar multiplication"},
		{"packages/runar-go/bn254witness/README.md", "never has to run variable-base G1 scalar multiplication"},
		{"packages/runar-go/bn254witness/README.md", "running the shared final exponentiation"},
		{"packages/runar-go/bn254witness/miller_loop.go", "typically (prepared_inputs, gamma_G2)"},
		{"packages/runar-go/sdk_groth16.go", "and public inputs are baked into the script at compile time"},
		{"integration/go/contracts/Groth16Verifier.runar.go", "produces ~50-100 KB of Bitcoin Script"},
		{"conformance/r141_bn254_point_canonicity_execution_test.go", "There is no bn254 fixture under conformance/tests"},
	}
	for _, c := range cases {
		b, err := os.ReadFile(filepath.Join(root, c.file))
		if err != nil {
			t.Fatalf("read %s: %v", c.file, err)
		}
		if strings.Contains(f1171Flat(string(b)), c.phrase) {
			t.Errorf("%s still says %q", c.file, c.phrase)
		}
	}
}

func TestF1171_MillerLoopDocNamesTheRealPairOrder(t *testing.T) {
	b, err := os.ReadFile("miller_loop.go")
	if err != nil {
		t.Fatal(err)
	}
	doc := f1171Flat(string(b))
	for _, want := range []string{"(proof_A, proof_B)", "(prepared_inputs, -gamma_G2)", "(proof_C, -delta_G2)"} {
		if !strings.Contains(doc, want) {
			t.Errorf("miller_loop.go does not document pair %s", want)
		}
	}
}

// The VK schema said numPubInputs has minimum 0 while LoadSP1VKFromFile
// refuses <= 0 (and the MSM-binding compile path accepts exactly 5).
func TestF1171_SchemaMinimumAgreesWithLoader(t *testing.T) {
	dir := t.TempDir()
	vk := filepath.Join(dir, "vk0.json")
	if err := os.WriteFile(vk, []byte(`{"version":"t","curve":"bn254","numPubInputs":0,"ic":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSP1VKFromFile(vk); err == nil || !strings.Contains(err.Error(), "numPubInputs must be > 0") {
		t.Fatalf("loader must refuse numPubInputs 0 with the > 0 diagnostic, got %v", err)
	}

	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "spec", "groth16_wa_vk.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties struct {
			NumPubInputs struct {
				Minimum *float64 `json:"minimum"`
			} `json:"numPubInputs"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	min := schema.Properties.NumPubInputs.Minimum
	if min == nil || *min < 1 {
		t.Fatalf("schema allows numPubInputs 0 (minimum=%v) but LoadSP1VKFromFile refuses it", min)
	}
}
