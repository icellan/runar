package frontend

import "fmt"

// F-0028 — the loop variable is read-only inside the loop body.
//
// The unrolled loop takes its trip count from the loop header alone and binds
// the iterator to `start + k*step` at the top of every lap. A write to the
// iterator in the body (`i = e`, `i += e`, `i++`, `--i`) therefore changes
// nothing about which laps run: the source's skipped lap is still executed.
// With a signature or hash check in lap 0 and a permissive arm in lap 1, that
// phantom lap makes the predicate spendable by anyone (audit probe IterSkip).
//
// findLoopVariableWrites returns the location of every such write. It is
// scope-aware, because shadowing the iterator is legal and compiles (N-046):
// a declaration of the iterator's name in a block hides it for the rest of
// that block (its own initializer still sees the loop variable), and a nested
// `for` declaring the same name hides it for that loop's condition, update
// and body.
//
// Two callers: the validator (diagnostics) and lowerForStatement (backstop,
// since LowerToANF is exported and cannot rely on validation). The rule and
// the sentence are identical in all seven tiers.

// LoopVariableReadOnlyMessage is the shared diagnostic for a write to the
// loop variable `name` inside its loop body.
func LoopVariableReadOnlyMessage(name string) string {
	return fmt.Sprintf(
		"Cannot assign to '%s' inside the loop body: the loop variable is read-only. "+
			"The unrolled loop binds it to start + k*step on every lap and takes its trip count "+
			"from the loop header alone, so a write to it in the body would not change which laps run",
		name,
	)
}

func isIdentifierNamed(e Expression, name string) bool {
	id, ok := e.(Identifier)
	return ok && id.Name == name
}

func loopVarExprWrites(expr Expression, iter string, loc SourceLocation, out *[]SourceLocation) {
	switch e := expr.(type) {
	case IncrementExpr:
		if isIdentifierNamed(e.Operand, iter) {
			*out = append(*out, loc)
		}
		loopVarExprWrites(e.Operand, iter, loc, out)
	case DecrementExpr:
		if isIdentifierNamed(e.Operand, iter) {
			*out = append(*out, loc)
		}
		loopVarExprWrites(e.Operand, iter, loc, out)
	case BinaryExpr:
		loopVarExprWrites(e.Left, iter, loc, out)
		loopVarExprWrites(e.Right, iter, loc, out)
	case UnaryExpr:
		loopVarExprWrites(e.Operand, iter, loc, out)
	case CallExpr:
		loopVarExprWrites(e.Callee, iter, loc, out)
		for _, a := range e.Args {
			loopVarExprWrites(a, iter, loc, out)
		}
	case MemberExpr:
		loopVarExprWrites(e.Object, iter, loc, out)
	case TernaryExpr:
		loopVarExprWrites(e.Condition, iter, loc, out)
		loopVarExprWrites(e.Consequent, iter, loc, out)
		loopVarExprWrites(e.Alternate, iter, loc, out)
	case IndexAccessExpr:
		loopVarExprWrites(e.Object, iter, loc, out)
		loopVarExprWrites(e.Index, iter, loc, out)
	case ArrayLiteralExpr:
		for _, el := range e.Elements {
			loopVarExprWrites(el, iter, loc, out)
		}
	}
}

func loopVarStatementWrites(stmt Statement, iter string, out *[]SourceLocation) {
	switch s := stmt.(type) {
	case VariableDeclStmt:
		loopVarExprWrites(s.Init, iter, s.SourceLocation, out)
	case AssignmentStmt:
		if isIdentifierNamed(s.Target, iter) {
			*out = append(*out, s.SourceLocation)
		}
		loopVarExprWrites(s.Target, iter, s.SourceLocation, out)
		loopVarExprWrites(s.Value, iter, s.SourceLocation, out)
	case IfStmt:
		loopVarExprWrites(s.Condition, iter, s.SourceLocation, out)
		loopVarBlockWrites(s.Then, iter, out)
		loopVarBlockWrites(s.Else, iter, out)
	case ForStmt:
		loopVarExprWrites(s.Init.Init, iter, s.SourceLocation, out)
		// A nested loop declaring the same name owns it from here on.
		if s.Init.Name == iter {
			return
		}
		loopVarExprWrites(s.Condition, iter, s.SourceLocation, out)
		if s.Update != nil {
			loopVarStatementWrites(s.Update, iter, out)
		}
		loopVarBlockWrites(s.Body, iter, out)
	case ReturnStmt:
		if s.Value != nil {
			loopVarExprWrites(s.Value, iter, s.SourceLocation, out)
		}
	case ExpressionStmt:
		loopVarExprWrites(s.Expr, iter, s.SourceLocation, out)
	}
}

func loopVarBlockWrites(stmts []Statement, iter string, out *[]SourceLocation) {
	for _, stmt := range stmts {
		loopVarStatementWrites(stmt, iter, out)
		// A declaration of the same name shadows the loop variable for the
		// rest of this block.
		if d, ok := stmt.(VariableDeclStmt); ok && d.Name == iter {
			return
		}
	}
}

// findLoopVariableWrites returns the location of every write to the loop
// variable `iter` in a loop body.
func findLoopVariableWrites(body []Statement, iter string) []SourceLocation {
	var out []SourceLocation
	loopVarBlockWrites(body, iter, &out)
	return out
}
