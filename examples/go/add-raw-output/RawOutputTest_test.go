package contract

import (
	"strings"
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

// RawOutputTest.runar.go uses self.AddRawOutput and self.AddOutput — Rúnar
// intrinsics the compiler materialises into emitted Bitcoin Script. The
// cross-compiler conformance boundary we care about is the Rúnar frontend
// (parse → validate → typecheck), so we exercise that directly via
// CompileCheck.

func TestRawOutputTest_Compile(t *testing.T) {
	if err := runar.CompileCheck("RawOutputTest.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}

// F-1024: behavioural check. The Compile test above stops at frontend
// acceptance; this one runs the method natively and reads the recorded outputs
// from the embedded StatefulSmartContract. From count 4, one call must record
// exactly two outputs in order: the 1000-satoshi raw output carrying the
// caller's bytes, then a zero-satoshi continuation carrying the incremented
// count 5, and the live count must be 5.
//
// It proves the Go struct's native output bookkeeping (count, order, amount,
// bytes, continuation state). It does NOT prove the compiled Script enforces
// that output set; that is covered by conformance/script_execution_test.go.
func TestRawOutputTest_SendToScript_Outputs(t *testing.T) {
	c := &RawOutputTest{Count: 4}
	script := runar.ByteString("76a914" + strings.Repeat("00", 20) + "88ac")
	c.SendToScript(script)

	if c.Count != 5 {
		t.Fatalf("live count: got %d, want 5", c.Count)
	}
	outs := c.Outputs()
	if len(outs) != 2 {
		t.Fatalf("outputs: got %d entries, want exactly 2: %+v", len(outs), outs)
	}
	if len(c.DataOutputs()) != 0 {
		t.Fatalf("data outputs: got %+v, want none", c.DataOutputs())
	}

	raw := outs[0]
	if raw.Satoshis != 1000 {
		t.Errorf("outputs[0] satoshis: got %d, want 1000", raw.Satoshis)
	}
	if len(raw.Values) != 1 || raw.Values[0] != script {
		t.Errorf("outputs[0] values: got %#v, want exactly the caller's bytes %q", raw.Values, script)
	}

	cont := outs[1]
	if cont.Satoshis != 0 {
		t.Errorf("outputs[1] satoshis: got %d, want 0 (continuation)", cont.Satoshis)
	}
	if len(cont.Values) != 1 || cont.Values[0] != runar.Bigint(5) {
		t.Errorf("outputs[1] values: got %#v, want [5] (incremented count, independent of live c.Count)", cont.Values)
	}
}
