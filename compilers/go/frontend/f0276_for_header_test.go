package frontend

import (
	"strings"
	"testing"
)

// F-0276 (CX-BUG-048): a for-loop initializer survived only if it converted
// to a declaration. `for j = 0; j < 3; j++` (assignment to an already
// declared variable) converted fine and was then dropped, leaving the same
// zero init used for an omitted clause; the loop validator later refused it
// with a misleading "condition must compare the loop variable ''".
//
// Proves: the dropped initializer is now reported AT the initializer
// (line 14, column 6 0-based) with goForInitMessage. Does NOT prove the
// other tiers (see conformance/negatives/f0276-go-for-header-parity.test.ts),
// nor the condition / update arms, which only fire for an expression the
// converter rejects without a diagnostic of its own.
func TestF0276AssignmentInitializerReported(t *testing.T) {
	src := "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" +
		"type L struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n" +
		"func (c *L) Unlock(a runar.Bigint) {\n\ts := runar.Bigint(0)\n\tfor i := 0; i < 2; i++ {\n\t\tj := 5\n\t\tfor j = 0; j < 3; j++ {\n\t\t\ts = s + j\n\t\t}\n\t}\n\trunar.Assert(s == c.K)\n}\n"
	res := ParseSource([]byte(src), "L.runar.go")
	want := "L.runar.go:14:6: " + goForInitMessage
	if !strings.Contains(strings.Join(res.ErrorStrings(), "\n"), want) {
		t.Fatalf("want %q, got %v", want, res.ErrorStrings())
	}
}
