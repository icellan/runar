package analyzer

import "testing"

// F-0481 (CL-BUG-459): everything after a top-level OP_RETURN is data, never
// executed, but the analyzers matched OP_IF/OP_ENDIF and looked for OP_CHECKSIG
// in it. A data byte 0x63 gave a false UNBALANCED_IF_ENDIF and lost every path;
// a data byte 0xac hid a missing signature check.
//
// Proves: control flow and signature opcodes after a top-level OP_RETURN do not
// count, the unreachable opcodes are still reported, and an OP_RETURN inside an
// OP_IF does not end the script.
func TestBytesAfterTopLevelReturnAreData(t *testing.T) {
	analyze := func(script string) AnalyzerReport {
		r, err := AnalyzeScript(script)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, script := range []string{"51ac6a63", "6a68", "6a67", "51635168ac6a6363"} {
		if containsCode(analyze(script), "UNBALANCED_IF_ENDIF") {
			t.Errorf("%s: reported as unbalanced", script)
		}
	}
	if r := analyze("516a635168"); len(r.Paths) != 1 {
		t.Errorf("a branch in the data made %d paths", len(r.Paths))
	}
	if r := analyze("516aac"); r.Paths[0].HasCheckSig || !containsCode(r, "NO_SIG_CHECK") || !containsCode(r, "UNREACHABLE_AFTER_RETURN") {
		t.Errorf("a CHECKSIG in the data counted as a signature check: %+v", r)
	}
	if !containsCode(analyze("636a63"), "UNBALANCED_IF_ENDIF") {
		t.Error("OP_RETURN inside OP_IF ended the script")
	}
	if !analyze("636a68ac").Paths[0].HasCheckSig {
		t.Error("OP_CHECKSIG after a conditional OP_RETURN was ignored")
	}
}
