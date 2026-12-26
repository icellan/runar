package analyzer

import "testing"

// UNBALANCED_IF_ENDIF carried no offset and no opcode in this tier alone, so
// the same script gave a different report here than in the other six.
//
// Proves: the three forms of the finding name the opcode and where it is.
func TestUnbalancedFindingsNameTheOpcode(t *testing.T) {
	for _, tc := range []struct {
		script, opcode string
		offset         int
	}{
		{"5167", "OP_ELSE", 1},
		{"5168", "OP_ENDIF", 1},
		{"515164", "OP_NOTIF", 2},
	} {
		r, err := AnalyzeScript(tc.script)
		if err != nil {
			t.Fatal(err)
		}
		f := r.Findings[0]
		if f.Code != "UNBALANCED_IF_ENDIF" || !f.HasOffset || f.Offset != tc.offset || !f.HasOpcode || f.Opcode != tc.opcode {
			t.Errorf("%s: got %+v, want %s at %d", tc.script, f, tc.opcode, tc.offset)
		}
	}
}
