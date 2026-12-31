package compiler

import (
	"encoding/json"
	"os"
	"testing"
)

// F-0204 / F-0250: the artifact records which part of the locking script each
// Sig and SigHashPreimage param is checked against.
//
// Proves: the exact JSON text of `scriptCodeParams` and `scriptCodePaths` (key
// order included), or their absence, for every contract in the `shapes` list of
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
			ScriptCodePaths  *string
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
			artifact := pqArtifactJSON(t, s.Source)
			for field, want := range map[string]*string{
				"scriptCodeParams": s.ScriptCodeParams, "scriptCodePaths": s.ScriptCodePaths,
			} {
				got, present := artifact[field]
				if want == nil {
					if present {
						t.Errorf("%s = %s, want none", field, got)
					}
				} else if string(got) != *want {
					t.Errorf("%s = %s, want %s", field, got, *want)
				}
			}
		})
	}
}
