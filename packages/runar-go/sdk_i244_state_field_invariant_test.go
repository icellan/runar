package runar

import (
	"encoding/json"
	"testing"
)

// #244: the SDK keeps stateFields[].invariant. Only a literal true sets it; an
// absent flag (an older artifact, or a field that may change) reads as false.
func TestI244_StateFieldInvariantIsLoaded(t *testing.T) {
	var a RunarArtifact
	if err := json.Unmarshal([]byte(`{"contractName":"C","stateFields":[
		{"name":"keep","type":"bigint","index":0,"ctorParamIndex":0,"invariant":true},
		{"name":"n","type":"bigint","index":1,"ctorParamIndex":1}]}`), &a); err != nil {
		t.Fatal(err)
	}
	if !a.StateFields[0].Invariant || a.StateFields[1].Invariant {
		t.Fatalf("invariant = %v, %v; want true, false", a.StateFields[0].Invariant, a.StateFields[1].Invariant)
	}
}
