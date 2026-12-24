package frontend

import (
	"strings"
	"testing"
)

// F-0038: the .runar.go parser kept only the FIRST name and the FIRST value
// of the FIRST value-carrying spec of a `var` / `const` statement and dropped
// the rest without a diagnostic. The DeclStmt case of convertStatement read
// Names[0] / Values[0] and returned from inside the loop over the specs.
//
// The adversarial inputs below are the shapes that compiled to a script
// before the fix (measured with the CLI at d669552c5):
//
//   - `var x runar.Int = a, runar.Assert(b == 9)`: the assert is the dropped
//     second value, so it never reached the script;
//   - `var x, b runar.Int = a, 7`: the dropped name shadows the parameter b,
//     so every later read of b meant the caller's value, not 7;
//   - `var ( x = a; b = 7 )`: the same, with the dropped name in a second spec;
//   - `var x, y = y, x` in a nested block: one half of a swap is kept.
//
// A second name that is new (`var x, y = a, b + 1` followed by a read of y)
// was already refused, but only later and by accident: the type checker
// reported "Undefined variable 'y'". Those shapes are listed too, because the
// parser must refuse them itself.
//
// The same function also kept only Results[0] of `return a, a + 1`. That is
// not part of AG-BUG-013's text; it is the same silent drop in the same
// function and is refused by the same change.
//
// What these tests prove: the Go tier's .runar.go parser reports a parse
// diagnostic naming the construct for every shape below, and the
// single-name, single-value forms still parse to the same statements.
//
// What they do not prove: that no script is emitted (the CLI-level gate is
// conformance/negatives/f0038-go-multi-declaration.test.ts), anything about
// the other six tiers' .runar.go parsers (same gate), or that every name is
// declared: the form is refused, not lowered.

const goMultiDeclHeader = `
package contracts

import "github.com/icellan/runar/packages/runar-go"

type GoMultiDecl struct {
	runar.SmartContract
	T runar.Int ` + "`" + `runar:"readonly"` + "`" + `
}
`

func goMultiDeclSource(body, helper string) []byte {
	return []byte(goMultiDeclHeader + "\nfunc (c *GoMultiDecl) Unlock(a runar.Int, b runar.Int) {\n" + body + "\n}\n" + helper)
}

func TestParseGoContract_F0038_MultiDeclarationRefused(t *testing.T) {
	const declMarker = "unsupported multiple declaration"
	const returnMarker = "unsupported multi-value return"

	cases := []struct {
		name   string
		body   string
		helper string
		marker string
		// line is the 1-based source line the diagnostic must name.
		line string
	}{
		// Compiled to a script before the fix.
		{name: "second value is an assert", marker: declMarker, line: ":12:",
			body: "\tvar x runar.Int = a, runar.Assert(b == 9)\n\trunar.Assert(x == c.T)"},
		{name: "second name shadows a parameter", marker: declMarker, line: ":12:",
			body: "\tvar x, b runar.Int = a, 7\n\trunar.Assert(x + b == c.T)"},
		{name: "second name never read", marker: declMarker, line: ":12:",
			body: "\tvar x, y runar.Int = a, b + 1\n\trunar.Assert(x == c.T)"},
		{name: "blank second name", marker: declMarker, line: ":12:",
			body: "\tvar x, _ = a, b\n\trunar.Assert(x == c.T)"},
		{name: "blank second name bound to an assert", marker: declMarker, line: ":12:",
			body: "\tvar x, _ = a, runar.Assert(b == 9)\n\trunar.Assert(x == c.T)"},
		{name: "two names, one value", marker: declMarker, line: ":12:",
			body: "\tvar x, y = a\n\trunar.Assert(x + b == c.T)"},
		{name: "second spec shadows a parameter", marker: declMarker, line: ":12:",
			body: "\tvar (\n\t\tx runar.Int = a\n\t\tb runar.Int = 7\n\t)\n\trunar.Assert(x + b == c.T)"},
		{name: "first spec has no value", marker: declMarker, line: ":12:",
			body: "\tvar (\n\t\tx runar.Int\n\t\ty runar.Int = b + 1\n\t)\n\trunar.Assert(y == c.T)"},
		{name: "const block, second spec shadows a parameter", marker: declMarker, line: ":12:",
			body: "\tconst (\n\t\tk = 3\n\t\tb = 4\n\t)\n\trunar.Assert(a + b + k == c.T)"},
		{name: "swap in a nested block", marker: declMarker, line: ":15:",
			body: "\tx := a\n\ty := b\n\tif a > 0 {\n\t\tvar x, y = y, x\n\t\trunar.Assert(x > y)\n\t}\n\trunar.Assert(x + y == c.T)"},
		{name: "two results returned from a helper", marker: returnMarker, line: ":17:",
			body:   "\tx := c.two(a)\n\trunar.Assert(x + b == c.T)",
			helper: "\nfunc (c *GoMultiDecl) two(a runar.Int) runar.Int {\n\treturn a, a + 1\n}\n"},

		// Refused before the fix, but only by the type checker.
		{name: "two typed names, both read", marker: declMarker, line: ":12:",
			body: "\tvar x, y runar.Int = a, b + 1\n\trunar.Assert(x + y == c.T)"},
		{name: "two untyped names, both read", marker: declMarker, line: ":12:",
			body: "\tvar x, y = a, b + 1\n\trunar.Assert(x + y == c.T)"},
		{name: "two specs, both read", marker: declMarker, line: ":12:",
			body: "\tvar (\n\t\tx runar.Int = a\n\t\ty runar.Int = b + 1\n\t)\n\trunar.Assert(x + y == c.T)"},
		{name: "two specs on one line", marker: declMarker, line: ":12:",
			body: "\tvar ( x = a; y = b + 1 )\n\trunar.Assert(x + y == c.T)"},
		{name: "two const names", marker: declMarker, line: ":12:",
			body: "\tconst k, m = 3, 4\n\trunar.Assert(a + b + k + m == c.T)"},
		{name: "const block with iota", marker: declMarker, line: ":12:",
			body: "\tconst (\n\t\tk = iota\n\t\tm\n\t)\n\trunar.Assert(a + b + k + m == c.T)"},
		{name: "two names from one call", marker: declMarker, line: ":12:",
			body:   "\tvar x, y = c.two(a)\n\trunar.Assert(x + y + b == c.T)",
			helper: "\nfunc (c *GoMultiDecl) two(a runar.Int) (runar.Int, runar.Int) {\n\treturn a, a + 1\n}\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := ParseSource(goMultiDeclSource(tc.body, tc.helper), "GoMultiDecl.runar.go")
			var hit string
			for _, e := range result.ErrorStrings() {
				if strings.Contains(e, tc.marker) {
					hit = e
					break
				}
			}
			if hit == "" {
				t.Fatalf("expected a parse diagnostic containing %q, got %d diagnostic(s): %s",
					tc.marker, len(result.Errors), strings.Join(result.ErrorStrings(), "; "))
			}
			if !strings.Contains(hit, "GoMultiDecl.runar.go"+tc.line) {
				t.Errorf("expected the diagnostic to name line %s, got: %s", tc.line, hit)
			}
		})
	}
}

// The refusal must not catch the one-name, one-value forms, and must leave
// their statements as they were.
func TestParseGoContract_F0038_SingleDeclarationStillParses(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		helper  string
		locals  []string
		mutable []bool
	}{
		{name: "typed var", body: "\tvar x runar.Int = a\n\tvar y runar.Int = b + 1\n\trunar.Assert(x + y == c.T)",
			locals: []string{"x", "y"}, mutable: []bool{true, true}},
		{name: "untyped var", body: "\tvar x = a\n\trunar.Assert(x + b == c.T)",
			locals: []string{"x"}, mutable: []bool{true}},
		{name: "one spec in parentheses", body: "\tvar (\n\t\tx runar.Int = a\n\t)\n\trunar.Assert(x + b == c.T)",
			locals: []string{"x"}, mutable: []bool{true}},
		{name: "single const", body: "\tconst k = 3\n\trunar.Assert(a + b + k == c.T)",
			locals: []string{"k"}, mutable: []bool{false}},
		{name: "single-value return", body: "\tx := c.two(a)\n\trunar.Assert(x + b == c.T)",
			helper: "\nfunc (c *GoMultiDecl) two(a runar.Int) runar.Int {\n\treturn a + 1\n}\n",
			locals: []string{"x"}, mutable: []bool{true}},
		{name: "bare return", body: "\tc.check(a)\n\trunar.Assert(a + b == c.T)",
			helper: "\nfunc (c *GoMultiDecl) check(a runar.Int) {\n\trunar.Assert(a > 0)\n\treturn\n}\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := ParseSource(goMultiDeclSource(tc.body, tc.helper), "GoMultiDecl.runar.go")
			if len(result.Errors) > 0 {
				t.Fatalf("must still parse, got: %s", strings.Join(result.ErrorStrings(), "; "))
			}
			var unlock *MethodNode
			for i := range result.Contract.Methods {
				if result.Contract.Methods[i].Name == "unlock" {
					unlock = &result.Contract.Methods[i]
				}
			}
			if unlock == nil {
				t.Fatalf("method unlock not found")
			}
			var names []string
			var mutable []bool
			for _, s := range unlock.Body {
				if vd, ok := s.(VariableDeclStmt); ok {
					names = append(names, vd.Name)
					mutable = append(mutable, vd.Mutable)
				}
			}
			if strings.Join(names, ",") != strings.Join(tc.locals, ",") {
				t.Errorf("declared locals: got %v, want %v", names, tc.locals)
			}
			for i := range mutable {
				if i < len(tc.mutable) && mutable[i] != tc.mutable[i] {
					t.Errorf("local %s: mutable=%v, want %v", names[i], mutable[i], tc.mutable[i])
				}
			}
		})
	}
}
