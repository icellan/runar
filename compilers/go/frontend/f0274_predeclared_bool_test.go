package frontend

import (
	"strings"
	"testing"
)

// F-0274 (CX-BUG-045): the Go tier recognised `true` / `false` after
// camelCase conversion, so a helper parameter `True` was read as the
// constant (`return True` returned true) and `False := b` produced a
// declaration with an empty name. Bindings spelled `true` / `false` (legal Go:
// they are predeclared constants, not keywords) are now refused in every
// tier with goPredeclaredShadowMessage.
//
// Proves: `return True` references the parameter; `False := b` declares a
// named local read back by name; each `true` / `false` binding form is
// refused. Does NOT prove the other tiers (see
// conformance/negatives/f0274-go-predeclared-bool-shadow-parity.test.ts).
const f0274Head = "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" +
	"type B struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n"

func f0274Src(helper, body string) string {
	return f0274Head + helper + "\nfunc (c *B) Unlock(a runar.Bigint, b runar.Bool) {\n" + body + "\n\trunar.Assert(a == c.K)\n}\n"
}

func TestF0274TrueParamIsAName(t *testing.T) {
	res := ParseSource([]byte(f0274Src("\nfunc pick(True runar.Bool) runar.Bool {\n\treturn True\n}\n", "\trunar.Assert(pick(b))")), "B.runar.go")
	if len(res.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", res.ErrorStrings())
	}
	for _, m := range res.Contract.Methods {
		if m.Name != "pick" {
			continue
		}
		ret, ok := m.Body[len(m.Body)-1].(ReturnStmt)
		if !ok {
			t.Fatalf("pick: last statement is %T", m.Body[len(m.Body)-1])
		}
		id, ok := ret.Value.(Identifier)
		if !ok || id.Name != m.Params[0].Name {
			t.Fatalf("pick returns %#v, want the parameter %q", ret.Value, m.Params[0].Name)
		}
		return
	}
	t.Fatal("helper pick not found")
}

func TestF0274FalseShortDeclHasItsName(t *testing.T) {
	res := ParseSource([]byte(f0274Src("", "\tFalse := b\n\trunar.Assert(False)")), "B.runar.go")
	if len(res.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", res.ErrorStrings())
	}
	for _, m := range res.Contract.Methods {
		if m.Name != "unlock" {
			continue
		}
		vd, ok := m.Body[0].(VariableDeclStmt)
		if !ok || vd.Name == "" {
			t.Fatalf("first statement %#v, want a named declaration", m.Body[0])
		}
		call := m.Body[1].(ExpressionStmt).Expr.(CallExpr)
		if id, ok := call.Args[0].(Identifier); !ok || id.Name != vd.Name {
			t.Fatalf("assert argument %#v, want the local %q", call.Args[0], vd.Name)
		}
		return
	}
	t.Fatal("unlock not found")
}

func TestF0274PredeclaredBindingRefused(t *testing.T) {
	cases := []struct{ name, helper, body, bound string }{
		{"param true", "\nfunc pick(true runar.Bool) runar.Bool {\n\treturn true\n}\n", "\trunar.Assert(pick(b))", "true"},
		{":= false", "", "\tfalse := b\n\trunar.Assert(false)", "false"},
		{"var true", "", "\tvar true runar.Bool = b\n\trunar.Assert(true)", "true"},
		{"for init true", "", "\tfor true := 0; true < 2; true++ {\n\t\trunar.Assert(b)\n\t}", "true"},
	}
	for _, tc := range cases {
		res := ParseSource([]byte(f0274Src(tc.helper, tc.body)), "B.runar.go")
		if !strings.Contains(strings.Join(res.ErrorStrings(), "\n"), goPredeclaredShadowMessage(tc.bound)) {
			t.Errorf("%s: want %q, got %v", tc.name, goPredeclaredShadowMessage(tc.bound), res.ErrorStrings())
		}
	}
}

// F-0274 round 2 (review): a package-scope const, var, type or func spelled
// `true` / `false` shadows the predeclared constant for the whole file. Every
// tier skipped package-scope const/var, so `const true = false` compiled with
// every later `true` read as the literal.
func TestF0274PackageScopePredeclaredRefused(t *testing.T) {
	pkg := func(decl, body string) string {
		return "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" + decl + "\n\n" +
			"type B struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n" +
			"func (c *B) Unlock(a runar.Bigint, b runar.Bool) {\n" + body + "\n\trunar.Assert(a == c.K)\n}\n"
	}
	for _, tc := range []struct{ decl, body, bound string }{
		{"const true = false", "\trunar.Assert(true == b)", "true"},
		{"var false = true", "\trunar.Assert(false == b)", "false"},
		{"const (\n\tx    = 1\n\ttrue = false\n)", "\trunar.Assert(true == b)", "true"},
		{"func true() runar.Bool {\n\treturn false\n}", "\trunar.Assert(b)", "true"},
		{"type true = runar.Bool", "\trunar.Assert(b)", "true"},
	} {
		res := ParseSource([]byte(pkg(tc.decl, tc.body)), "B.runar.go")
		if !strings.Contains(strings.Join(res.ErrorStrings(), "\n"), goPredeclaredShadowMessage(tc.bound)) {
			t.Errorf("%q: want the predeclared diagnostic, got %v", tc.decl, res.ErrorStrings())
		}
	}
}
