package analyzer

import "testing"

// INEFFICIENT_PUSH judged a truncated push by the bytes that were left, not by
// the length it declares (spec §6.2), so this tier alone reported it for a push
// that needs its encoding.
//
// Proves: a truncated OP_PUSHDATA1/2/4 that declares a length its encoding is
// right for is not reported, and one that declares a short length is.
func TestInefficientPushUsesTheDeclaredLength(t *testing.T) {
	for script, want := range map[string]bool{
		"4cff01":       false,
		"4d000101":     false,
		"4e0000010001": false,
		"4c0201":       true,
		"4c":           true,
	} {
		r, err := AnalyzeScript(script)
		if err != nil {
			t.Fatal(err)
		}
		if got := containsCode(r, "INEFFICIENT_PUSH"); got != want {
			t.Errorf("%s: INEFFICIENT_PUSH = %v, want %v", script, got, want)
		}
	}
}
