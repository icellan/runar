package frontend

import (
	"strings"
	"testing"
)

// F-0014: the .runar.go parser accepted Go's `if <init>; <cond> { ... }` form
// and DISCARDED the init statement. The IfStmt case converted s.Cond, s.Body
// and s.Else and never looked at s.Init, so no diagnostic fired and the
// statement vanished from the AST.
//
// The adversarial input below is the fund-losing shape: the contract's only
// signature check sits in the init slot. Before the fix it parsed cleanly into
// a method with no checkSig call at all, so the compiled script carried no
// OP_CHECKSIG and anyone could spend with sig = OP_0.
//
// What these tests prove: every if-with-init shape (expression init, `:=`
// init, and an init on an `else if`) is refused by the Go tier's .runar.go
// parser with a diagnostic naming the construct, and a plain `if` / `else if`
// still parses. The audit (F-0014) reports that the other tiers refuse the
// form; that is not asserted here.
//
// What they do not prove: nothing about the other tiers' parsers (asserted
// here by neither test), nothing about `for` init statements, and nothing
// about multi-name / multi-spec `var` declarations, which the same
// convertStatement function handles separately.

const goIfInitHeader = `
package contracts

import "github.com/icellan/runar/packages/runar-go"

type GoIfInit struct {
	runar.SmartContract
	Pk runar.PubKey ` + "`" + `runar:"readonly"` + "`" + `
}
`

func TestParseGoContract_F0014_IfInitRefused(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			// The reviewer's probe: the only signature check is the init.
			name: "assert checkSig in init",
			body: `
func (c *GoIfInit) Unlock(sig runar.Sig, a runar.Bigint) {
	if runar.Assert(runar.CheckSig(sig, c.Pk)); a > 0 {
		runar.Assert(a == 5)
	}
}
`,
		},
		{
			name: "short variable declaration in init",
			body: `
func (c *GoIfInit) Unlock(sig runar.Sig, a runar.Bigint) {
	if ok := runar.CheckSig(sig, c.Pk); a > 0 {
		runar.Assert(ok)
	}
}
`,
		},
		{
			name: "init on else if",
			body: `
func (c *GoIfInit) Unlock(sig runar.Sig, a runar.Bigint) {
	if a > 10 {
		runar.Assert(a == 11)
	} else if runar.Assert(runar.CheckSig(sig, c.Pk)); a > 0 {
		runar.Assert(a == 5)
	}
}
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := ParseSource([]byte(goIfInitHeader+tc.body), "GoIfInit.runar.go")
			errs := strings.Join(result.ErrorStrings(), "; ")
			if len(result.Errors) == 0 {
				t.Fatalf("expected the if-with-init form to be refused, but the parse succeeded with no diagnostics")
			}
			if !strings.Contains(errs, "init statement") {
				t.Errorf("expected a diagnostic naming the if init statement, got: %s", errs)
			}
		})
	}
}

// The refusal must not catch the ordinary forms.
func TestParseGoContract_F0014_PlainIfStillParses(t *testing.T) {
	source := goIfInitHeader + `
func (c *GoIfInit) Unlock(sig runar.Sig, a runar.Bigint) {
	runar.Assert(runar.CheckSig(sig, c.Pk))
	if a > 10 {
		runar.Assert(a == 11)
	} else if a > 0 {
		runar.Assert(a == 5)
	} else {
		runar.Assert(a == 0)
	}
}
`
	result := ParseSource([]byte(source), "GoIfInit.runar.go")
	if len(result.Errors) > 0 {
		t.Fatalf("plain if/else-if must still parse, got: %s", strings.Join(result.ErrorStrings(), "; "))
	}
}
