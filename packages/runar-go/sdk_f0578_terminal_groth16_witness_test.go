package runar

import (
	"strings"
	"testing"

	"github.com/icellan/runar/packages/runar-go/bn254witness"
)

// F-0578: PrepareCall with CallOptions.TerminalOutputs routes to
// prepareCallTerminal, which never read CallOptions.Groth16WAWitness, so the
// Mode-3 witness pushes were silently dropped: the terminal spend was built
// without its witness and failed on chain with no SDK error. The terminal path
// now refuses the combination up front instead.
//
// What this proves: PrepareCall returns an error naming Groth16WAWitness when
// both options are set, and still succeeds for the same call without the
// witness. What it does not prove: that a Mode-3 terminal spend can be
// built (the fix refuses rather than supports it).
func TestF0578_PrepareCall_TerminalWithGroth16Witness_Refused(t *testing.T) {
	art := compileTwoMethodReadonly(t)
	signer, addr, _, primary, provider := n433Setup(t, &art)
	contract, err := FromUtxo(&art, primary)
	if err != nil {
		t.Fatal(err)
	}
	term := []TerminalOutput{{ScriptHex: BuildP2PKHScript(addr), Satoshis: 4000}}

	if _, err := contract.PrepareCall("methodB", []interface{}{nil, nil}, provider, signer,
		&CallOptions{TerminalOutputs: term}); err != nil {
		t.Fatalf("terminal call without a witness must still prepare: %v", err)
	}

	_, err = contract.PrepareCall("methodB", []interface{}{nil, nil}, provider, signer,
		&CallOptions{TerminalOutputs: term, Groth16WAWitness: &bn254witness.Witness{}})
	if err == nil {
		t.Fatal("PrepareCall accepted TerminalOutputs + Groth16WAWitness and silently dropped the witness")
	}
	if !strings.Contains(err.Error(), "Groth16WAWitness") {
		t.Fatalf("error should name Groth16WAWitness, got: %v", err)
	}
}
