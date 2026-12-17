package frontend

import (
	"strings"
	"testing"
)

// F-0275 (CX-BUG-047): an `else if` whose condition failed to convert
// without its own diagnostic (here unary `+`, which convertExpression returns
// nil for silently) was dropped. The else block stayed nil, which is also how
// an absent else is spelled, so `} else if +a == 0 { runar.Assert(false) }`
// compiled as if the branch did not exist (Go tier only; the other six refuse
// the `+` at parse time).
//
// Proves: the failed `else if` is now a parse error. The `if <init>; <cond>`
// half of the item was fixed by F-0014 (parser_gocontract_if_init_test.go).
// Does NOT prove the other tiers (see
// conformance/negatives/f0275-go-else-if-dropped-parity.test.ts).
func TestF0275FailedElseIfIsReported(t *testing.T) {
	src := "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" +
		"type E struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n" +
		"func (c *E) Unlock(a runar.Bigint) {\n\tif a > 10 {\n\t\trunar.Assert(a == c.K)\n\t} else if +a == 0 {\n\t\trunar.Assert(false)\n\t}\n\trunar.Assert(a > 0)\n}\n"
	res := ParseSource([]byte(src), "E.runar.go")
	want := "unsupported Go statement at E.runar.go:13:8"
	if !strings.Contains(strings.Join(res.ErrorStrings(), "\n"), want) {
		t.Fatalf("want an error containing %q, got %v", want, res.ErrorStrings())
	}
}
