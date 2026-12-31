package frontend

import (
	"strings"
	"testing"
)

// F-0278: an array composite literal is checked against its declared type.
//
// Pre-fix the converter kept the elements and dropped the length and element
// type, so `[2]runar.Sig{s1}` (in Go: s1 and an empty signature) compiled as a
// one-signature list, and `[-1]runar.Sig{s1}` compiled as well.
//
// Proves: each shape is refused at the literal (1-based line, 0-based column)
// with the shared sentence, or with this tier's own one for a keyed element;
// the controls parse. Does not prove: the other tiers
// (conformance/negatives/parser-refusal-parity.test.ts).
func TestF0278ArrayLiteralMatchesItsType(t *testing.T) {
	src := func(expr string) string {
		return "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" +
			"type A struct {\n\trunar.SmartContract\n}\n\n" +
			"func (c *A) Unlock(s runar.Sig, x runar.Bigint) {\n\tp := " + expr + "\n\t_ = p\n\trunar.Assert(x > 0)\n}\n"
	}
	const at = "A.runar.go:10:6: "
	for _, tc := range []struct{ expr, want string }{
		{"[2]runar.Sig{s}", at + goArrayLiteralCountMessage("2", 1)},
		{"[1]runar.Sig{s, s}", at + goArrayLiteralCountMessage("1", 2)},
		{"[2]runar.Sig{}", at + goArrayLiteralCountMessage("2", 0)},
		{"[010]runar.Bigint{x, x}", at + goArrayLiteralCountMessage("8", 2)},
		{"[99999999999999999999]runar.Bigint{x}", at + goArrayLiteralCountMessage("99999999999999999999", 1)},
		{"[2][2]runar.Bigint{{x, x}, {x}}", at + goArrayLiteralCountMessage("2", 1)},
		{"[...][2]runar.Bigint{{x}}", at + goArrayLiteralCountMessage("2", 1)},
		{"[2]runar.Bigint{{x}, {x}}", at + goArrayLiteralNestingMessage},
		{"[2][1]runar.Bigint{x, x}", at + goArrayLiteralNestingMessage},
		{"[2]runar.Sig{1: s, 0: s}", at + goArrayLiteralKeyedMessage},
		{"[-1]runar.Sig{s}", at + goArrayLengthMessage},
		{"[1+1]runar.Sig{s, s}", at + goArrayLengthMessage},
		{"[1]runar.Bogus{s}", at + goArrayLiteralElementTypeMessage("runar.Bogus")},
		{"[1]*runar.Sig{s}", at + goArrayLiteralElementTypeMessage("*runar.Sig")},
		{"[2]bigint{x, x}", at + goArrayLiteralElementTypeMessage("bigint")},
		{"[2]runar.int64{x, x}", at + goArrayLiteralElementTypeMessage("runar.int64")},
		{"[1]string{s}", at + goArrayLiteralElementTypeMessage("string")},
	} {
		got := ParseSource([]byte(src(tc.expr)), "A.runar.go").ErrorStrings()
		if !strings.Contains(strings.Join(got, "\n"), tc.want) {
			t.Errorf("%s: want %q, got %q", tc.expr, tc.want, got)
		}
	}
	for _, expr := range []string{
		"[2]runar.Sig{s, s}", "[0x2]bool{true, false}", "[02]int64{x, 1}", "[1]runar.Bigint{x,\n\t}",
		"[2][1]runar.Bigint{{x}, {x}}", "[2][1]runar.Bigint{[1]runar.Bigint{x}, [1]runar.Bigint{x}}",
		"[...]runar.Sig{s}", "[]runar.Sig{s}",
	} {
		if got := ParseSource([]byte(src(expr)), "A.runar.go").ErrorStrings(); len(got) != 0 {
			t.Errorf("%s: want no error, got %q", expr, got)
		}
	}
}
