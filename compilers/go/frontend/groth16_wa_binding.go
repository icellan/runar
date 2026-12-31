package frontend

import (
	"fmt"
	"math/big"
)

var bigFour = big.NewInt(4)

// R2-MSM-UNBOUND: a method calling assertGroth16WitnessAssistedWithMSM() must
// bind the statement the proof is about.
//
// The MSM preamble ties the prover-supplied prepared_inputs to the five
// witness scalars pub_0..pub_4, but the scalars themselves are the spender's
// choice. Three of them must be fixed, the ones SP1's own verifier fixes
// besides the output digest (F-0043):
//
//   - pub_0, the program verifying-key hash. The Groth16 key is shared by
//     every SP1 program, so otherwise a proof of ANY program counts.
//   - pub_2, the exit code. Otherwise a run of the program that failed counts.
//   - pub_3, the vk root. The circuit publishes it without checking it, so
//     otherwise a proof can be built with other recursion programs that claim
//     any program and any output.
//
// Each slot is looked at on its own. Two things fix a slot:
//
//  1. the vk.json the contract is compiled with pins it (pinnedPublicInputs;
//     TypeCheckOptions.Groth16WAPinnedSlots), or
//  2. a TOP-LEVEL statement of the same method (not inside an if or a loop,
//     not in a private helper) of the exact form
//
//     assert(groth16PublicInput(K) == F)   or   assert(F == groth16PublicInput(K))
//
//     with K an integer literal and F a fixed expression: integer,
//     boolean and byte-string literals, reads of READONLY contract
//     properties (this.x; a mutable property can be assigned from a
//     parameter first), unary / binary operators over fixed operands and
//     built-in function calls with at least one argument, all fixed. A method
//     parameter, a local, another groth16PublicInput, an intent intrinsic
//     (extractPrevOutputScript / requireOutputP2PKH, which read an
//     auto-injected unlocking parameter), `this.method()` and anything else
//     make F not fixed.
//
// The rule does not look at the values: it cannot tell a wrong vk root from the
// right one. It does not ask for pub_1, the digest of the committed values,
// which changes with every spend; tying it to the method's arguments is up to
// the author. SP1's verifier does not check pub_4, the proof nonce, either.
//
// Everything else is refused (fail closed): `!=`, `<`, a conjunct of `&&`,
// a comparison bound to a local first, a check on one branch. The rule is
// mirrored on the ANF in codegen (groth16WAStatementBoundInBody) for --ir
// input; that copy follows locals through their bindings, so it accepts a
// superset of what this one does and never refuses a program this accepts.
// The standalone CompileGroth16WA backend keeps its own check
// (validateGroth16PublicInputs).

// Groth16WAUnboundStatementMessage is the diagnostic for a method that calls
// assertGroth16WitnessAssistedWithMSM() and does not bind pub_0, pub_2 and pub_3. The stack
// lowering's --ir copy uses the same text.
func Groth16WAUnboundStatementMessage(method string) string {
	return fmt.Sprintf("method '%s' calls assertGroth16WitnessAssistedWithMSM() but does not bind the proved statement: "+
		"public inputs 0, 2 and 3 (the SP1 program verifying-key hash, exit code and vk root) must each be fixed, "+
		"or the verifier accepts a proof of another program, a failed run or a proof built with other recursion programs. "+
		"For each of the three, pin the slot with pinnedPublicInputs in the --groth16-wa-vk vk.json, or add a top-level "+
		"assert(groth16PublicInput(i) == <value>) to the method, where <value> is built from literals and readonly "+
		"contract properties only (no method parameter, local, mutable property or other groth16PublicInput)", method)
}

// checkGroth16WAStatementBound returns one diagnostic per method that calls
// the MSM marker without binding the statement. pinned holds the slots the
// vk.json pins (which binds them for every method at once).
func checkGroth16WAStatementBound(contract *ContractNode, pinned [5]bool) []Diagnostic {
	props := make(map[string]bool, len(contract.Properties))
	for _, p := range contract.Properties {
		// Only readonly properties are fixed: a mutable one can be assigned
		// from a parameter before the assert (fail closed: even an
		// unassigned state read does not count).
		if p.Readonly {
			props[p.Name] = true
		}
	}
	var out []Diagnostic
	for _, m := range contract.Methods {
		if !stmtsCallFunc(m.Body, "assertGroth16WitnessAssistedWithMSM") {
			continue
		}
		bound := pinned
		for _, st := range m.Body {
			if slot, ok := groth16WABindingAssert(st, props); ok {
				bound[slot] = true
			}
		}
		if !bound[0] || !bound[2] || !bound[3] {
			out = append(out, MakeDiagnostic(Groth16WAUnboundStatementMessage(m.Name), SeverityError, &m.SourceLocation))
		}
	}
	return out
}

// groth16WABindingAssert returns the slot K that st fixes, if st is
// assert(groth16PublicInput(K) == F) (either operand order) with F fixed.
func groth16WABindingAssert(st Statement, props map[string]bool) (int, bool) {
	es, ok := st.(ExpressionStmt)
	if !ok {
		return 0, false
	}
	call, ok := es.Expr.(CallExpr)
	if !ok || len(call.Args) == 0 {
		return 0, false
	}
	if id, ok := call.Callee.(Identifier); !ok || id.Name != "assert" {
		return 0, false
	}
	eq, ok := call.Args[0].(BinaryExpr)
	if !ok || (eq.Op != "===" && eq.Op != "==") {
		return 0, false
	}
	if slot, ok := groth16PublicInputSlot(eq.Left); ok && isFixedExpr(eq.Right, props) {
		return slot, true
	}
	if slot, ok := groth16PublicInputSlot(eq.Right); ok && isFixedExpr(eq.Left, props) {
		return slot, true
	}
	return 0, false
}

// groth16PublicInputSlot returns K if e is groth16PublicInput(K), K an integer
// literal in [0, 4].
func groth16PublicInputSlot(e Expression) (int, bool) {
	call, ok := e.(CallExpr)
	if !ok || len(call.Args) != 1 {
		return 0, false
	}
	if id, ok := call.Callee.(Identifier); !ok || id.Name != "groth16PublicInput" {
		return 0, false
	}
	lit, ok := call.Args[0].(BigIntLiteral)
	if !ok || lit.Value == nil || lit.Value.Sign() < 0 || lit.Value.Cmp(bigFour) > 0 {
		return 0, false
	}
	return int(lit.Value.Int64()), true
}

// isFixedExpr: e depends on nothing the spender chooses (see the rule above).
func isFixedExpr(e Expression, props map[string]bool) bool {
	switch v := e.(type) {
	case BigIntLiteral, BoolLiteral, ByteStringLiteral:
		return true
	case PropertyAccessExpr:
		return props[v.Property]
	case UnaryExpr:
		return isFixedExpr(v.Operand, props)
	case BinaryExpr:
		return isFixedExpr(v.Left, props) && isFixedExpr(v.Right, props)
	case CallExpr:
		id, ok := v.Callee.(Identifier)
		if !ok || len(v.Args) == 0 || id.Name == "groth16PublicInput" {
			return false
		}
		// Intent intrinsics lower to an auto-injected unlocking parameter
		// (extractPrevOutputScript reads _prevOutScript_<i>, the script of an
		// input the spender picks); the ANF copy sees that load_param and
		// refuses, so the frontend must too.
		if id.Name == "extractPrevOutputScript" || id.Name == "requireOutputP2PKH" {
			return false
		}
		if _, builtin := builtinFunctions[id.Name]; !builtin {
			return false
		}
		for _, a := range v.Args {
			if !isFixedExpr(a, props) {
				return false
			}
		}
		return true
	}
	return false
}

// stmtsCallFunc reports whether any statement, at any if / loop depth, calls
// the bare built-in name anywhere in its expressions.
func stmtsCallFunc(stmts []Statement, name string) bool {
	for _, st := range stmts {
		switch s := st.(type) {
		case ExpressionStmt:
			if exprCallsFunc(s.Expr, name) {
				return true
			}
		case VariableDeclStmt:
			if exprCallsFunc(s.Init, name) {
				return true
			}
		case AssignmentStmt:
			if exprCallsFunc(s.Value, name) {
				return true
			}
		case ReturnStmt:
			if s.Value != nil && exprCallsFunc(s.Value, name) {
				return true
			}
		case IfStmt:
			if exprCallsFunc(s.Condition, name) || stmtsCallFunc(s.Then, name) || stmtsCallFunc(s.Else, name) {
				return true
			}
		case ForStmt:
			if stmtsCallFunc(s.Body, name) {
				return true
			}
		}
	}
	return false
}

func exprCallsFunc(e Expression, name string) bool {
	switch v := e.(type) {
	case CallExpr:
		if id, ok := v.Callee.(Identifier); ok && id.Name == name {
			return true
		}
		if exprCallsFunc(v.Callee, name) {
			return true
		}
		for _, a := range v.Args {
			if exprCallsFunc(a, name) {
				return true
			}
		}
	case BinaryExpr:
		return exprCallsFunc(v.Left, name) || exprCallsFunc(v.Right, name)
	case UnaryExpr:
		return exprCallsFunc(v.Operand, name)
	case TernaryExpr:
		return exprCallsFunc(v.Condition, name) || exprCallsFunc(v.Consequent, name) || exprCallsFunc(v.Alternate, name)
	case MemberExpr:
		return exprCallsFunc(v.Object, name)
	case IndexAccessExpr:
		return exprCallsFunc(v.Object, name) || exprCallsFunc(v.Index, name)
	case ArrayLiteralExpr:
		for _, el := range v.Elements {
			if exprCallsFunc(el, name) {
				return true
			}
		}
	}
	return false
}
