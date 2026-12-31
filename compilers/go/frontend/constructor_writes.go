package frontend

import "fmt"

// Statements in a constructor body, or in a .runar.go / .runar.rs init(), that no
// compiled contract would carry.
//
// The constructor body is not compiled into the locking script. One statement in
// it sets a value: a top-level `this.p = x`, where x is a constructor parameter,
// which gives p its deploy-time slot. Every other write used to vanish without a
// word: `c: bigint = 0n` with `this.c = 5n` in the constructor deployed 0, and
// `if (c > 5n) { c = 5n; } this.c = c;` deployed the argument unclamped.
//
// findIgnoredConstructorWrites returns every such write, following calls to the
// contract's own methods. A bare name counts as a write when it is a parameter
// or a property (.runar.sol writes `c++` for `this.c++`) and no local of that
// name is in scope. A property that has no initializer and is never assigned a
// parameter is left out for its top-level writes: the "has no deploy-time value"
// check already refuses it.
//
// An output intrinsic (`this.addOutput(...)`) reached from the constructor is
// reported too: the constructor adds no output.
//
// An `assert` reached from the constructor is reported too: it does not check the
// deployment arguments.
//
// A call to any other built-in is reported too, whether or not its value is used:
// `safediv(1n, k)` looks like a zero check and checks nothing.
//
// The rule and the sentences are identical in all seven tiers.

// InitStatementMessage refuses a statement in init() other than `property = value`.
const InitStatementMessage = "init() may contain only 'property = value' assignments to declared properties; any other statement in it would be ignored"

// InitExportedMessage refuses an exported `Init()` without parameters in
// .runar.go: it lowers to the name of the init() hook and would be consumed as
// one, not kept as a public method (F-0093).
const InitExportedMessage = "exported Init() is not the property-initializer hook: name it init() (unexported) to set property defaults, or give it parameters to make it a public method"

func ignoredConstructorWriteMessage(name string) string {
	return fmt.Sprintf(
		"The constructor's write to '%s' would be ignored: the constructor body is not compiled into the locking script, "+
			"and only a top-level assignment of a constructor parameter to a property sets a value. "+
			"Give the property a literal initializer, or pass the value as a constructor argument.",
		name,
	)
}

const ignoredConstructorAssertMessage = "The constructor's assert would be ignored: the constructor body is not compiled into the locking script, so it d" +
	"oes not check the deployment arguments. Check them before deploying, or assert the condition in a public method."

func ignoredConstructorOutputMessage(name string) string {
	return fmt.Sprintf(
		"The constructor's call to '%s' would be ignored: the constructor body is not compiled into the locking script, "+
			"so it cannot add an output. Add the output in a public method.",
		name,
	)
}

func ignoredConstructorCallMessage(name string) string {
	return fmt.Sprintf(
		"The constructor's call to '%s' would be ignored: the constructor body is not compiled into the locking script, "+
			"so the call has no effect. Compute or check the value before deploying, or make the call in a public method.",
		name,
	)
}

type ignoredConstructorStatement struct {
	message string
	loc     SourceLocation
}

type ctorMethodCall struct {
	name string
	loc  SourceLocation
}

type ctorWriteFinder struct {
	params      map[string]bool
	initialized map[string]bool
	paramFed    map[string]bool // properties a top-level statement assigns a parameter to
	methods     map[string][]Statement
	out         []ignoredConstructorStatement
	calls       []ctorMethodCall //  called own methods, with the constructor statement that reaches them
	callLoc     *SourceLocation  // set while a called method is walked
}

func findIgnoredConstructorWrites(contract *ContractNode) []ignoredConstructorStatement {
	f := &ctorWriteFinder{
		params:      map[string]bool{},
		initialized: map[string]bool{},
		paramFed:    map[string]bool{},
		methods:     map[string][]Statement{},
	}
	names := map[string]bool{}
	for _, p := range contract.Constructor.Params {
		f.params[p.Name] = true
		names[p.Name] = true
	}
	for _, p := range contract.Properties {
		f.initialized[p.Name] = p.Initializer != nil
		names[p.Name] = true
	}
	for _, m := range contract.Methods {
		f.methods[m.Name] = m.Body
	}
	for _, s := range contract.Constructor.Body {
		if a, ok := s.(AssignmentStmt); ok {
			if t, ok := a.Target.(PropertyAccessExpr); ok && f.isParam(a.Value, f.params) {
				f.paramFed[t.Property] = true
			}
		}
	}

	f.block(contract.Constructor.Body, names, true)
	visited := map[string]bool{}
	for i := 0; i < len(f.calls); i++ {
		call := f.calls[i]
		if visited[call.name] {
			continue
		}
		visited[call.name] = true
		f.callLoc = &call.loc
		f.block(f.methods[call.name], map[string]bool{}, false)
	}
	return f.out
}

// isParam: e is a bare constructor parameter that no local shadows.
func (f *ctorWriteFinder) isParam(e Expression, inScope map[string]bool) bool {
	id, ok := e.(Identifier)
	return ok && f.params[id.Name] && inScope[id.Name]
}

func (f *ctorWriteFinder) at(loc SourceLocation) SourceLocation {
	if f.callLoc != nil {
		return *f.callLoc
	}
	return loc
}

func (f *ctorWriteFinder) write(target Expression, names map[string]bool, loc SourceLocation) {
	for {
		ia, ok := target.(IndexAccessExpr)
		if !ok {
			break
		}
		target = ia.Object
	}
	switch t := target.(type) {
	case PropertyAccessExpr:
		f.out = append(f.out, ignoredConstructorStatement{ignoredConstructorWriteMessage(t.Property), f.at(loc)})
	case Identifier:
		if names[t.Name] {
			f.out = append(f.out, ignoredConstructorStatement{ignoredConstructorWriteMessage(t.Name), f.at(loc)})
		}
	}
}

func (f *ctorWriteFinder) expr(expr Expression, names map[string]bool, loc SourceLocation) {
	switch e := expr.(type) {
	case IncrementExpr:
		f.write(e.Operand, names, loc)
		f.expr(e.Operand, names, loc)
	case DecrementExpr:
		f.write(e.Operand, names, loc)
		f.expr(e.Operand, names, loc)
	case BinaryExpr:
		f.expr(e.Left, names, loc)
		f.expr(e.Right, names, loc)
	case UnaryExpr:
		f.expr(e.Operand, names, loc)
	case CallExpr:
		name := ""
		switch c := e.Callee.(type) {
		case Identifier:
			name = c.Name
		case PropertyAccessExpr:
			name = c.Property
		case MemberExpr:
			name = c.Property
		}
		_, bare := e.Callee.(Identifier)
		// A bare super(...) runs no method of the contract.
		if _, ok := f.methods[name]; ok && !(bare && name == "super") {
			f.calls = append(f.calls, ctorMethodCall{name, f.at(loc)})
		}
		_, own := f.methods[name]
		builtin := name == "getStateScript"
		if bare {
			builtin = name != "super" && name != "assert"
		}
		if builtin && !own {
			f.out = append(f.out, ignoredConstructorStatement{ignoredConstructorCallMessage(name), f.at(loc)})
		}
		if bare && name == "assert" {
			f.out = append(f.out, ignoredConstructorStatement{ignoredConstructorAssertMessage, f.at(loc)})
		}
		if !bare && (name == "addOutput" || name == "addRawOutput" || name == "addDataOutput") {
			f.out = append(f.out, ignoredConstructorStatement{ignoredConstructorOutputMessage(name), f.at(loc)})
		}
		f.expr(e.Callee, names, loc)
		for _, a := range e.Args {
			f.expr(a, names, loc)
		}
	case MemberExpr:
		f.expr(e.Object, names, loc)
	case TernaryExpr:
		f.expr(e.Condition, names, loc)
		f.expr(e.Consequent, names, loc)
		f.expr(e.Alternate, names, loc)
	case IndexAccessExpr:
		f.expr(e.Object, names, loc)
		f.expr(e.Index, names, loc)
	case ArrayLiteralExpr:
		for _, el := range e.Elements {
			f.expr(el, names, loc)
		}
	}
}

func (f *ctorWriteFinder) statement(stmt Statement, names map[string]bool, top bool) {
	switch s := stmt.(type) {
	case VariableDeclStmt:
		f.expr(s.Init, names, s.SourceLocation)
	case AssignmentStmt:
		handled := false
		if t, ok := s.Target.(PropertyAccessExpr); ok && top {
			handled = f.isParam(s.Value, names) || (!f.initialized[t.Property] && !f.paramFed[t.Property])
		}
		if !handled {
			f.write(s.Target, names, s.SourceLocation)
		}
		// A call as the target (`abs(a) = 5n`) is refused by the type checker.
		if _, call := s.Target.(CallExpr); !call {
			f.expr(s.Target, names, s.SourceLocation)
		}
		f.expr(s.Value, names, s.SourceLocation)
	case IfStmt:
		f.expr(s.Condition, names, s.SourceLocation)
		f.block(s.Then, names, false)
		f.block(s.Else, names, false)
	case ForStmt:
		f.expr(s.Init.Init, names, s.SourceLocation)
		inner := withoutName(names, s.Init.Name)
		f.expr(s.Condition, inner, s.SourceLocation)
		if s.Update != nil {
			f.statement(s.Update, inner, false)
		}
		f.block(s.Body, inner, false)
	case ReturnStmt:
		if s.Value != nil {
			f.expr(s.Value, names, s.SourceLocation)
		}
	case ExpressionStmt:
		f.expr(s.Expr, names, s.SourceLocation)
	}
}

func (f *ctorWriteFinder) block(stmts []Statement, names map[string]bool, top bool) {
	for _, stmt := range stmts {
		f.statement(stmt, names, top)
		if d, ok := stmt.(VariableDeclStmt); ok {
			names = withoutName(names, d.Name)
		}
	}
}

func withoutName(names map[string]bool, name string) map[string]bool {
	if !names[name] {
		return names
	}
	out := make(map[string]bool, len(names))
	for n := range names {
		if n != name {
			out[n] = true
		}
	}
	return out
}
