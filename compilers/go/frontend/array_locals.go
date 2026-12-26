package frontend

import (
	"fmt"
	"maps"
	"slices"

	"github.com/icellan/runar/compilers/go/ir"
)

// arrayLocalPlan says how pass 4 must lower the array locals of one method
// body. Mirrors packages/runar-compiler/src/passes/array-locals.ts.
//
// A local array (`const k = [a, b]`, only ever read by checkMultiSig) has no
// slot of its own: stack lowering keeps the NAMES of its elements and resolves
// them where the array is read. Two source shapes break that.
//
//   - The array is reassigned in one arm of an `if` and read after it. There is
//     no slot the arms could merge, so the read saw the array from before. Such
//     an array is scalar: pass 4 binds each element as an ordinary local and
//     rebuilds the array at every read.
//   - An element is a local that is reassigned before the array is read. The
//     read saw the new value. The element is copied when the array is built
//     (snapshots).
//
// Every other array keeps the lowering, and the bytes, it always had.
type arrayLocalPlan struct {
	scalar    map[string]bool            // source names of the arrays lowered element by element
	snapshots map[string]map[string]bool // array name -> the locals copied when that array is built
}

// arrayBlock is one enclosing block of an event: a loop ('l'), or the then
// ('t') or else ('e') arm of an if.
type arrayBlock struct {
	id   int
	kind byte
}

// arrayEvent is a read ('r'), declaration ('d') or assignment ('a') of a bare
// local.
type arrayEvent struct {
	kind  byte
	name  string
	index int
	path  []arrayBlock
	value Expression
}

func insideBlock(path []arrayBlock, block arrayBlock) bool {
	for _, b := range path {
		if b == block {
			return true
		}
	}
	return false
}

// mayFollow reports whether b can run after a: later in the text, or in a
// later lap of a shared loop.
func mayFollow(a, b *arrayEvent) bool {
	for i := 0; i < len(a.path) && i < len(b.path); i++ {
		if a.path[i] == b.path[i] {
			if a.path[i].kind == 'l' {
				return true
			}
			continue
		}
		if a.path[i].id == b.path[i].id {
			return false // the two arms of one if
		}
		break
	}
	return b.index > a.index
}

// collectArrayEvents records every read, declaration and assignment of a bare
// local, in source order.
func collectArrayEvents(body []Statement) []arrayEvent {
	var events []arrayEvent
	nextBlock := 0
	add := func(kind byte, name string, path []arrayBlock, value Expression) {
		events = append(events, arrayEvent{kind, name, len(events), path, value})
	}
	reads := func(expr Expression, path []arrayBlock) {
		names := make(map[string]bool)
		collectExpressionReads(expr, names)
		for name := range names {
			add('r', name, path, nil)
		}
	}
	enter := func(path []arrayBlock, id int, kind byte) []arrayBlock {
		return append(append([]arrayBlock(nil), path...), arrayBlock{id, kind})
	}
	var walk func(stmts []Statement, path []arrayBlock)
	walk = func(stmts []Statement, path []arrayBlock) {
		for i, stmt := range stmts {
			switch s := stmt.(type) {
			case VariableDeclStmt:
				reads(s.Init, path)
				add('d', s.Name, path, s.Init)
			case AssignmentStmt:
				reads(s.Value, path)
				if id, ok := s.Target.(Identifier); ok {
					add('a', id.Name, path, s.Value)
				} else {
					reads(s.Target, path)
				}
			case IfStmt:
				reads(s.Condition, path)
				id := nextBlock
				nextBlock++
				walk(s.Then, enter(path, id, 't'))
				// lowerStatementsWithReads moves the statements after an early
				// return into the else arm.
				if len(s.Else) == 0 && i+1 < len(stmts) && branchEndsWithReturn(s.Then) {
					walk(stmts[i+1:], enter(path, id, 'e'))
					return
				}
				walk(s.Else, enter(path, id, 'e'))
			case ForStmt:
				reads(s.Init.Init, path)
				inner := enter(path, nextBlock, 'l')
				nextBlock++
				reads(s.Condition, inner)
				walk(s.Body, inner)
			case ReturnStmt:
				if s.Value != nil {
					reads(s.Value, path)
				}
			case ExpressionStmt:
				reads(s.Expr, path)
			}
		}
	}
	walk(body, nil)
	return events
}

// arraySources lists the array values an expression can evaluate to, looking
// through `?:`.
func arraySources(expr Expression) []Expression {
	switch e := expr.(type) {
	case TernaryExpr:
		return append(arraySources(e.Consequent), arraySources(e.Alternate)...)
	case ArrayLiteralExpr, Identifier:
		return []Expression{expr}
	}
	return nil
}

// planArrayLocals plans one body. Names are matched by their source spelling,
// so a shadowing declaration can only add an array to the plan, which costs
// bytes and never correctness.
//
// boundParams are the parameters pass 4 binds as locals (those an inlined
// helper reassigns). Any other parameter is read through a fresh copy.
func planArrayLocals(body []Statement, boundParams []string) arrayLocalPlan {
	plan := arrayLocalPlan{scalar: map[string]bool{}, snapshots: map[string]map[string]bool{}}
	var decls, assigns, reads []*arrayEvent
	events := collectArrayEvents(body)
	for i := range events {
		switch e := &events[i]; e.kind {
		case 'd':
			decls = append(decls, e)
		case 'a':
			assigns = append(assigns, e)
		default:
			reads = append(reads, e)
		}
	}
	type site struct {
		e       *arrayEvent
		sources []Expression
	}
	var sites []site
	for _, list := range [][]*arrayEvent{decls, assigns} {
		for _, e := range list {
			sites = append(sites, site{e, arraySources(e.value)})
		}
	}
	grow := func(into map[string]bool, step func()) {
		for size := -1; size != len(into); {
			size = len(into)
			step()
		}
	}

	// The locals that hold an array.
	arrays := map[string]bool{}
	grow(arrays, func() {
		for _, s := range sites {
			for _, v := range s.sources {
				id, isIdent := v.(Identifier)
				if !isIdent || arrays[id.Name] {
					arrays[s.e.name] = true
				}
			}
		}
	})
	if len(arrays) == 0 {
		return plan
	}

	declaredOutside := func(name string, block arrayBlock) bool {
		for _, d := range decls {
			if d.name == name && !insideBlock(d.path, block) {
				return true
			}
		}
		return false
	}

	for _, w := range assigns {
		if !arrays[w.name] {
			continue
		}
		// `k = c ? [..] : [..]` is an assignment in both arms of an if.
		if _, ok := w.value.(TernaryExpr); ok {
			plan.scalar[w.name] = true
		}
		// Assigned in an arm, read outside that arm (or by its next lap).
		for i := len(w.path) - 1; i >= 0; i-- {
			arm := w.path[i]
			if arm.kind == 'l' {
				continue
			}
			if declaredOutside(w.name, arm) {
				for _, r := range reads {
					if r.name == w.name && mayFollow(w, r) && (!insideBlock(r.path, arm) || r.index < w.index) {
						plan.scalar[w.name] = true
					}
				}
			}
			break
		}
		// Built in one lap, read in the next before it is built again: the names
		// of its elements already mean the new lap's values.
		if _, ok := w.value.(ArrayLiteralExpr); ok {
			for _, b := range w.path {
				if b.kind != 'l' || !declaredOutside(w.name, b) {
					continue
				}
				for _, r := range reads {
					if r.name == w.name && r.index < w.index && insideBlock(r.path, b) {
						plan.scalar[w.name] = true
					}
				}
			}
		}
	}
	// The elements of an alias `k = j` are only known if j is scalar too.
	grow(plan.scalar, func() {
		for _, s := range sites {
			if !plan.scalar[s.e.name] {
				continue
			}
			for _, v := range s.sources {
				if id, ok := v.(Identifier); ok && arrays[id.Name] {
					plan.scalar[id.Name] = true
				}
			}
		}
	})

	isLocal := func(name string) bool {
		for _, p := range boundParams {
			if p == name {
				return true
			}
		}
		for _, d := range decls {
			if d.name == name {
				return true
			}
		}
		return false
	}
	for _, s := range sites {
		if !arrays[s.e.name] || plan.scalar[s.e.name] {
			continue
		}
		// Every array that may share this one's elements.
		sharing := map[string]bool{s.e.name: true}
		grow(sharing, func() {
			for _, t := range sites {
				for _, v := range t.sources {
					if id, ok := v.(Identifier); ok && sharing[id.Name] {
						sharing[t.e.name] = true
					}
				}
			}
		})
		readAfterChange := func(name string) bool {
			for _, w := range assigns {
				if w.name != name || !mayFollow(s.e, w) {
					continue
				}
				for _, r := range reads {
					if sharing[r.name] && mayFollow(w, r) {
						return true
					}
				}
			}
			return false
		}
		for _, v := range s.sources {
			var names []string
			switch e := v.(type) {
			case ArrayLiteralExpr:
				for _, x := range e.Elements {
					if id, ok := x.(Identifier); ok {
						names = append(names, id.Name)
					}
				}
			case Identifier:
				if plan.scalar[e.Name] {
					names = append(names, e.Name)
				}
			}
			for _, name := range names {
				if !isLocal(name) || !readAfterChange(name) {
					continue
				}
				if plan.snapshots[s.e.name] == nil {
					plan.snapshots[s.e.name] = map[string]bool{}
				}
				plan.snapshots[s.e.name][name] = true
			}
		}
	}
	return plan
}

// arrayElementName is the binding of element i of a scalar array local. No
// identifier can spell it.
func arrayElementName(array string, i int) string {
	return fmt.Sprintf("%s@e%d", array, i)
}

// arrayElementRefs returns the current refs of a scalar array local's elements.
func (ctx *lowerCtx) arrayElementRefs(array string) []string {
	refs := make([]string, ctx.scalarArrays[array])
	for i := range refs {
		refs[i] = arrayElementName(array, i)
		if alias := ctx.getLocalAlias(refs[i]); alias != "" {
			refs[i] = alias
		}
	}
	return refs
}

// localBinding returns the binding a bare identifier names, or "" if it names
// a parameter (or expr is no identifier).
func (ctx *lowerCtx) localBinding(expr Expression) string {
	id, ok := expr.(Identifier)
	if !ok {
		return ""
	}
	if renamed, ok := ctx.scopeRenames[id.Name]; ok {
		return renamed
	}
	if _, aliased := ctx.getParamAlias(id.Name); aliased || ctx.isParam(id.Name) {
		return ""
	}
	return ctx.localName(id.Name)
}

// scalarArrayOf returns the binding of expr if it names a scalar array local.
func (ctx *lowerCtx) scalarArrayOf(expr Expression) (string, bool) {
	binding := ctx.localBinding(expr)
	_, ok := ctx.scalarArrays[binding]
	return binding, ok
}

// isSlotlessArray reports whether expr is an array value that gets no stack
// slot.
func (ctx *lowerCtx) isSlotlessArray(expr Expression) bool {
	if _, ok := expr.(ArrayLiteralExpr); ok {
		return true
	}
	binding, scalar := ctx.scalarArrayOf(expr)
	return scalar || ctx.slotlessArrays[binding]
}

// lowerArrayElements returns the element refs of an array value, or false if
// they are not known here.
func (ctx *lowerCtx) lowerArrayElements(expr Expression) ([]string, bool) {
	if lit, ok := expr.(ArrayLiteralExpr); ok {
		ctx.refuseReadBeforeIncrement(lit.Elements)
		refs := make([]string, len(lit.Elements))
		for i, e := range lit.Elements {
			refs[i] = ctx.lowerExprToRef(e)
		}
		return refs, true
	}
	if array, ok := ctx.scalarArrayOf(expr); ok {
		return ctx.arrayElementRefs(array), true
	}
	return nil, false
}

// bindArrayElements binds each element of a scalar array local.
func (ctx *lowerCtx) bindArrayElements(array string, refs []string) {
	for i, ref := range refs {
		name := arrayElementName(array, i)
		ctx.addLocal(name)
		ctx.emitNamed(name, makeLoadConstString("@ref:"+ref))
	}
	if ctx.scalarArrays == nil {
		ctx.scalarArrays = make(map[string]int)
	}
	ctx.scalarArrays[array] = len(refs)
}

// lowerArrayValue lowers the value bound to the local name. An array that
// holds locals reassigned before it is read gets copies of them.
func (ctx *lowerCtx) lowerArrayValue(name string, value Expression) string {
	copied := ctx.arrayPlan.snapshots[name]
	if len(copied) > 0 {
		if refs, ok := ctx.lowerArrayElements(value); ok {
			lit, isLiteral := value.(ArrayLiteralExpr)
			for i, ref := range refs {
				source := value
				if isLiteral {
					source = lit.Elements[i]
				}
				if id, ok := source.(Identifier); ok && copied[id.Name] {
					refs[i] = ctx.emit(makeLoadConstString("@ref:" + ref))
				}
			}
			return ctx.emit(ir.ANFValue{Kind: "array_literal", Elements: refs})
		}
	}
	return ctx.lowerExprToRef(value)
}

// assignScalarArray lowers `target = value` for a scalar array local.
func (ctx *lowerCtx) assignScalarArray(target string, stmt AssignmentStmt) {
	if t, ok := stmt.Value.(TernaryExpr); ok {
		// `k = c ? a : b` is `if (c) { k = a; } else { k = b; }`.
		assign := func(value Expression) []Statement {
			return []Statement{AssignmentStmt{Target: stmt.Target, Value: value, SourceLocation: stmt.SourceLocation}}
		}
		ctx.lowerIfStatement(IfStmt{
			Condition:      t.Condition,
			Then:           assign(t.Consequent),
			Else:           assign(t.Alternate),
			SourceLocation: stmt.SourceLocation,
		}, nil)
		return
	}
	refs, ok := ctx.lowerArrayElements(stmt.Value)
	if !ok {
		panic(fmt.Sprintf(
			"Array local '%s' is assigned a value whose elements are not known at "+
				"compile time: assign an array literal or another array local",
			sourceLocalName(target)))
	}
	ctx.bindArrayElements(target, refs)
}

// requireSameArrayLengths: the element count of an array local is fixed at
// compile time, so a nested block may not change it for the code after the
// block.
func (ctx *lowerCtx) requireSameArrayLengths(block *lowerCtx) {
	for _, array := range slices.Sorted(maps.Keys(ctx.scalarArrays)) {
		count := ctx.scalarArrays[array]
		if inner, ok := block.scalarArrays[array]; ok && inner != count {
			panic(fmt.Sprintf(
				"Array local '%s' has %d element(s) before a conditional or loop that "+
					"assigns it %d: the number of elements must be the same on every path",
				sourceLocalName(array), count, inner))
		}
	}
}
