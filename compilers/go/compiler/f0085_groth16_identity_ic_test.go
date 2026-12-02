package compiler

// F-0085 (GK-BUG-001 identity-IC sub-case, AG-BUG-030): a verifying key with an
// IC entry at (0,0), the point at infinity, must be refused when the Groth16 WA
// verifier is loaded, with an error and not a panic.
//
// Before the fix:
//   - IC[0] = (0,0) made groth16MSMStart's folded accumulator the identity, and
//     CompileGroth16WA panicked while emitting the MSM-binding script.
//   - A vk.json whose pinnedPublicInputs pins only a slot whose IC column is
//     (0,0) loaded cleanly. That pin contributes nothing to the MSM, yet
//     HasPinnedPublicInputs reports the statement as pinned.
//
// What this proves: both shapes are refused at VK load (LoadSP1VKFromFile ->
// VerifyingKey.Validate), before any script emission, through both the
// standalone CompileGroth16WA path and the shared loadGroth16WAConfig used by
// the Mode 3 preamble. The synthetic key with no identity entry still loads
// (control).
// What this does not prove: the separate "pin at least one slot" gate of
// GK-BUG-001 (any one pinned slot still counts as bound), or keys handed to
// codegen.EmitGroth16VerifierWitnessAssistedWithMSM without going through the
// loader.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	bn254 "github.com/consensys/gnark-crypto/ecc/bn254"

	"github.com/icellan/runar/packages/runar-go/bn254witness"
)

// f0085SynthVKWithIdentityIC writes the synthetic 5-input key with IC[idx]
// replaced by the identity, plus optional pinnedPublicInputs.
func f0085SynthVKWithIdentityIC(t *testing.T, idx int, pinned map[string]string) string {
	t.Helper()
	s := newSynthGroth16(t)
	ic := make([]bn254.G1Affine, 6)
	for i := range ic {
		if i != idx {
			ic[i] = synthScalarMulG1(s.icScal[i])
		}
	}
	vk := bn254witness.NewVerifyingKeyFromPositive(
		synthScalarMulG1(s.aExp), synthScalarMulG2(s.bExp),
		synthScalarMulG2(s.cExp), synthScalarMulG2(s.dExp), ic,
	)
	if got := vk.IC[idx]; got[0].Sign() != 0 || got[1].Sign() != 0 {
		t.Fatalf("setup: IC[%d] is not encoded as (0,0)", idx)
	}
	path := filepath.Join(t.TempDir(), "identity-ic.vk.json")
	writeSP1VKJSON(t, vk, path)
	if pinned != nil {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		m["pinnedPublicInputs"] = pinned
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, out, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func TestF0085_CompileGroth16WA_RefusesIdentityIC0WithoutPanic(t *testing.T) {
	path := f0085SynthVKWithIdentityIC(t, 0, nil)
	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("CompileGroth16WA panicked on IC[0] = (0,0) instead of refusing the key: %v", r)
			}
		}()
		_, err = CompileGroth16WA(path, Groth16WAOpts{PublicInputs: honestPublicInputs(t)})
	}()
	if err == nil {
		t.Fatal("CompileGroth16WA accepted a verifying key with IC[0] = (0,0)")
	}
	if !strings.Contains(err.Error(), "ic[0]: point at infinity") {
		t.Fatalf("refused, but not by the identity-IC guard: %v", err)
	}
}

func TestF0085_LoadConfig_RefusesPinOnIdentityICColumn(t *testing.T) {
	// Slot 2 uses IC[3]. Pin only that slot, with a non-zero value.
	path := f0085SynthVKWithIdentityIC(t, 3, map[string]string{"2": "7"})
	_, err := loadGroth16WAConfig(path)
	if err == nil {
		t.Fatal("loadGroth16WAConfig accepted a key whose only pinned slot has an identity IC column")
	}
	if !strings.Contains(err.Error(), "ic[3]: point at infinity") {
		t.Fatalf("refused, but not by the identity-IC guard: %v", err)
	}
}

func TestF0085_LoadConfig_SynthKeyWithoutIdentityStillLoads(t *testing.T) {
	s := newSynthGroth16(t)
	if _, err := loadGroth16WAConfig(s.vkPath); err != nil {
		t.Fatalf("control: synthetic key rejected: %v", err)
	}
}
