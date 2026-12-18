package frontend

import (
	"strings"
	"testing"
)

// F-0747 (CX-BUG-051): a .runar.go expression that fails to convert is
// reported where it fails, and never leaves a hole in the AST.
//
// Pre-fix convertExpression returned nil without a diagnostic for a unary
// operator other than `!`, `-` and `^` (here `+`), and the return, index and
// member constructors wrapped a nil child without noticing: `return c.B[+i]`
// became a return of IndexAccessExpr{Index: nil}, `return +i` became a bare
// `return`, and the call converter's nil check saw a non-nil wrapper. The
// contract was then refused only later, by the type checker, with a message
// about something else ("array index must be bigint, got '<unknown>'",
// "declares return type 'bigint' but does not return"). The other six tiers
// refuse the `+` at parse time.
//
// Proves: each shape gets the parse error "unsupported expression at
// <file>:<line>:<col>" at the subexpression that failed (1-based line,
// 0-based column: the index operand, the return value, the selector's
// operand), at parse time rather than in the type checker; `return c.B[i]`
// still parses clean. The `else if +a` shape keeps F-0275's diagnostic (the binary
// condition is not a child that reports).
// Does NOT prove the other tiers
// (conformance/negatives/f0747-go-failed-expression-parity.test.ts).
func f0747Src(body string) string {
	return "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" +
		"type A struct {\n\trunar.SmartContract\n\tB [3]runar.Bigint `runar:\"readonly\"`\n}\n\n" +
		"func (c *A) init() {\n\tc.B = [3]runar.Bigint{1, 2, 3}\n}\n\n" +
		"func (c *A) pick(i runar.Bigint) runar.Bigint {\n\t" + body + "\n}\n\n" +
		"func (c *A) Unlock(x runar.Bigint) {\n\trunar.Assert(c.pick(x) == 2)\n}\n"
}

func TestF0747FailedSubexpressionIsReportedWhereItFails(t *testing.T) {
	cases := []struct{ body, want string }{
		{"return c.B[+i]", "unsupported expression at A.runar.go:15:12"},
		{"return +i", "unsupported expression at A.runar.go:15:8"},
		{"return (+i).X", "unsupported expression at A.runar.go:15:8"},
	}
	for _, tc := range cases {
		res := ParseSource([]byte(f0747Src(tc.body)), "A.runar.go")
		got := strings.Join(res.ErrorStrings(), "\n")
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: want an error containing %q, got %v", tc.body, tc.want, res.ErrorStrings())
		}
	}
	ok := ParseSource([]byte(f0747Src("return c.B[i]")), "A.runar.go")
	if len(ok.ErrorStrings()) != 0 {
		t.Fatalf("control refused: %v", ok.ErrorStrings())
	}
}
