package compiler

import (
	"encoding/json"
	"os"
	"testing"
)

// F-0204 / F-0250: the artifact records which part of the locking script each
// Sig and SigHashPreimage param is checked against.
//
// Proves: the exact JSON text of `scriptCodeParams` (key order included), or
// its absence, for every contract in the `shapes` list of
// conformance/sdk-call/script-code-params.json, whose expectations are written
// by hand.
// Does not prove: what an SDK does with the field.
func TestF0204_ScriptCodeParams(t *testing.T) {
	raw, err := os.ReadFile("../../../conformance/sdk-call/script-code-params.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Shapes []struct {
			Name, Source     string
			ScriptCodeParams *string
		}
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.Shapes) == 0 {
		t.Fatal("no shapes")
	}
	for _, s := range vector.Shapes {
		t.Run(s.Name, func(t *testing.T) {
			got, present := pqArtifactJSON(t, s.Source)["scriptCodeParams"]
			if s.ScriptCodeParams == nil {
				if present {
					t.Fatalf("scriptCodeParams = %s, want none", got)
				}
				return
			}
			if string(got) != *s.ScriptCodeParams {
				t.Errorf("scriptCodeParams = %s, want %s", got, *s.ScriptCodeParams)
			}
		})
	}
}
