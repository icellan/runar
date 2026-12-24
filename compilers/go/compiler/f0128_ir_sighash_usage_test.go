package compiler

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// F-0128 — CompileFromIRBytes enforces the @sighash field-usage rules (#123)
// that the source validator applies, with the diagnostics shared by all seven
// tiers (conformance/runner/__tests__/f0128-ir-sighash-usage-cases.json, also
// driven through every tier's CLI by f0128-ir-sighash-usage.test.ts there).
//
// Before: IR declaring sigHashType 0x42 (NONE|FORKID) with extractOutputHash
// or a state continuation, 0xc1 with extractHashPrevouts, 0x43 with two
// add_outputs, ... compiled, because --ir never runs the validator.
//
// Proves: every refuse case is refused with its exact diagnostic, and the
// sound modes (ALL, ANYONECANPAY extractOutpoint, mutate-only / one-output
// SINGLE) still compile. Does not prove: anything about an IR that rebuilds
// extractPrevOutputScript / requireOutputP2PKH under other parameter names,
// or a relaxed check_preimage flag hidden in a private helper of a method
// that declares no sigHashType.
func TestF0128_IRSighashUsage(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "conformance", "runner", "__tests__", "f0128-ir-sighash-usage-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Refuse []struct {
			Name  string          `json:"name"`
			IR    json.RawMessage `json:"ir"`
			Error string          `json:"error"`
		} `json:"refuse"`
		Accept []struct {
			Name string          `json:"name"`
			IR   json.RawMessage `json:"ir"`
		} `json:"accept"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Refuse) < 9 || len(corpus.Accept) < 4 {
		t.Fatalf("corpus too small: %d refuse, %d accept", len(corpus.Refuse), len(corpus.Accept))
	}
	for _, a := range corpus.Accept {
		if _, err := CompileFromIRBytes(a.IR); err != nil {
			t.Errorf("%s must compile: %v", a.Name, err)
		}
	}
	for _, c := range corpus.Refuse {
		_, err := CompileFromIRBytes(c.IR)
		if err == nil {
			t.Errorf("%s: accepted; want %q", c.Name, c.Error)
		} else if err.Error() != c.Error {
			t.Errorf("%s: got %q; want %q", c.Name, err.Error(), c.Error)
		}
	}
}
