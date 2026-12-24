package frontend

import (
	"fmt"
	"math/big"
	"strings"
	"testing"
)

// F-0529: ANF lowering answered an AST it cannot lower with silence. A missing
// expression became the number 0, an assignment to anything but a local or a
// property became a read (the write was dropped), and a statement of an unknown
// kind disappeared. Each now panics, which the compiler reports as a lowering
// error.
//
// Source never gets here: the parsers build no such node and the type checker
// refuses a non-lvalue target (F-0034). A caller of the Go API that builds or
// rewrites the AST can.
//
// Proves: the three shapes are refused, by name, and the same AST without them
// lowers. Does not prove: anything about `x++` on a non-lvalue operand, which
// still drops the write here and is refused only by the type checker.
func TestF0529_LoweringRefusesWhatItCannotLower(t *testing.T) {
	seven := BigIntLiteral{Value: big.NewInt(7)}
	cases := []struct {
		name string
		stmt Statement
		want string // "" means it lowers
	}{
		{"control", VariableDeclStmt{Name: "a", Init: seven}, ""},
		{"missing expression", VariableDeclStmt{Name: "a"}, "cannot lower an expression"},
		{"assignment to a literal", AssignmentStmt{Target: seven, Value: seven}, "cannot assign to a target"},
		{"unknown statement", nil, "cannot lower a statement"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			parsed := ParseSource([]byte(`import { SmartContract, assert } from 'runar-lang';
class C extends SmartContract {
  constructor() { super(); }
  public unlock(x: bigint) { assert(x === 7n); }
}`), "C.runar.ts")
			if len(parsed.Errors) > 0 {
				t.Fatalf("parse: %v", parsed.Errors)
			}
			m := &parsed.Contract.Methods[0]
			m.Body = append([]Statement{c.stmt}, m.Body...)
			if errs := TypeCheck(parsed.Contract).Errors; c.want == "" && len(errs) > 0 {
				t.Fatalf("typecheck: %v", errs)
			}

			var got string
			func() {
				defer func() {
					if r := recover(); r != nil {
						got = fmt.Sprint(r)
					}
				}()
				LowerToANF(parsed.Contract)
			}()
			if c.want == "" && got != "" || !strings.Contains(got, c.want) || (c.want != "" && got == "") {
				t.Fatalf("lowering said %q, want %q", got, c.want)
			}
		})
	}
}
