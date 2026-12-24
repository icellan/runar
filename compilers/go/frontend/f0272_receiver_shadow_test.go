package frontend

import (
	"strings"
	"testing"
)

// F-0272 (CX-BUG-039): a .runar.go parameter or local whose camelCase name
// equals the method receiver's is refused at the binding. Selector
// resolution compares against one method-wide receiver name, so
// `c := a + 1; runar.Assert(c.K == 2)` inside a branch used to compile as a
// read of the contract property K.
//
// Proves: every binding form (`:=`, var, for initializer, parameter, the
// case-folded spelling) is refused with the shared sentence, and a renamed
// binding is not. Does NOT prove the other tiers (see
// conformance/negatives/f0272-go-receiver-shadow-parity.test.ts).
func TestF0272ReceiverShadowRefused(t *testing.T) {
	src := func(sig, body string) string {
		return "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" +
			"type Shadow struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n" +
			"func (c *Shadow) Unlock(" + sig + ") {\n" + body + "\n\trunar.Assert(c.K == a)\n}\n"
	}
	msg := func(n string) string { return goReceiverShadowMessage(n, "c") }
	cases := []struct{ name, sig, body, bound string }{
		{"branch :=", "a runar.Bigint", "\tif a > 0 {\n\t\tc := a + 1\n\t\trunar.Assert(c.K == 2)\n\t}", "c"},
		{"case-folded :=", "a runar.Bigint", "\tif a > 0 {\n\t\tC := a + 1\n\t\trunar.Assert(C == 2)\n\t}", "C"},
		{"var", "a runar.Bigint", "\tif a > 0 {\n\t\tvar c runar.Bigint = a\n\t\trunar.Assert(c == 2)\n\t}", "c"},
		{"for init", "a runar.Bigint", "\tfor c := 0; c < 2; c++ {\n\t\trunar.Assert(a == a)\n\t}", "c"},
		{"param C", "a runar.Bigint, C runar.Bigint", "\trunar.Assert(C == 2)", "C"},
	}
	for _, tc := range cases {
		res := ParseSource([]byte(src(tc.sig, tc.body)), "Shadow.runar.go")
		if !strings.Contains(strings.Join(res.ErrorStrings(), "\n"), msg(tc.bound)) {
			t.Errorf("%s: want %q, got %v", tc.name, msg(tc.bound), res.ErrorStrings())
		}
	}
	ok := ParseSource([]byte(src("a runar.Bigint", "\tif a > 0 {\n\t\tx := a + 1\n\t\trunar.Assert(x == 2)\n\t}")), "Shadow.runar.go")
	if len(ok.Errors) != 0 {
		t.Errorf("control: unexpected errors %v", ok.ErrorStrings())
	}
}

// F-0272 round 2: a named result is a binding like a parameter. Before this,
// `func (c *P) pick(x runar.Bigint) (C runar.Bigint) { return C.K }` compiled
// in the Python and Java tiers as a read of the contract property, and the Go
// tier accepted `(a, C runar.Bigint)` without the shadow diagnostic.
func TestF0272NamedResultShadowRefused(t *testing.T) {
	src := func(results, body string) string {
		return "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" +
			"type P struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n" +
			"func (c *P) Unlock(a runar.Bigint) {\n\trunar.Assert(c.pick(a) == a)\n}\n\n" +
			"func (c *P) pick(x runar.Bigint) " + results + " {\n\t" + body + "\n}\n"
	}
	for _, tc := range []struct{ results, body string }{
		{"(C runar.Bigint)", "return C.K"},
		{"(a, C runar.Bigint)", "return x"},
		{"(c runar.Bigint)", "return x"},
	} {
		res := ParseSource([]byte(src(tc.results, tc.body)), "P.runar.go")
		bound := "C"
		if tc.results == "(c runar.Bigint)" {
			bound = "c"
		}
		if !strings.Contains(strings.Join(res.ErrorStrings(), "\n"), goReceiverShadowMessage(bound, "c")) {
			t.Errorf("%s: want the shadow diagnostic, got %v", tc.results, res.ErrorStrings())
		}
	}
}
