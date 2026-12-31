package frontend

// Side-effect summary pass.
//
// Mirrors packages/runar-compiler/src/passes/side-effect-summary.ts.
//
// Classifies each method on a ContractNode by the side effects it has on
// the contract's continuation requirements. Walks the private-method
// call graph so effects buried inside private helpers surface to their
// public callers.
//
// Also consumed by typecheck.go's requireOutputP2PKH output-layout guards
// (Crit-3, R-300, index-0 continuation collision) — F-075: those guards must
// see the same effects the continuation is injected from.
//
// Consumed by anf_lower.go for:
//   - Auto-injecting continuation parameters (_changePKH, _changeAmount,
//     _newAmount, txPreimage) on public stateful methods.
//   - Gating emission of the hashOutputs continuation assertion.
//   - Deciding whether a private-helper call should be inlined into the
//     caller's binding stream so its add_output / add_data_output ANF
//     nodes register on the caller's continuation hash.
//
// Recursion across private methods is forbidden by the language
// validator, so the call-graph walk terminates.

// MethodEffects captures effects a method has on the contract's
// continuation. Each flag is true if the effect occurs anywhere
// reachable from the method body, including transitively via
// private-method calls.
type MethodEffects struct {
	MutatesState bool // mutates a non-readonly property (assignment or ++/--)
	// WrittenProps: the mutable properties it writes, MutatesState by name.
	WrittenProps   map[string]bool
	HasStateOutput bool // calls this.addOutput(...) or this.addRawOutput(...)
	HasDataOutput  bool // calls this.addDataOutput(...)
	UsesPreimage   bool // calls checkPreimage(...) (manually, outside auto-injected one)
	// CallsRequireOutputP2PKH: calls requireOutputP2PKH(...) with any index.
	CallsRequireOutputP2PKH bool
	// RequiresOutputP2PKHZero: calls requireOutputP2PKH(0, ...) (literal index 0).
	RequiresOutputP2PKHZero bool
	// CallsExtractPrevOutputScript: calls extractPrevOutputScript(...) (N-315).
	CallsExtractPrevOutputScript bool
}

// SideEffectSummary maps method name -> that method's effects. Includes
// the constructor under the key "constructor".
type SideEffectSummary map[string]MethodEffects

var sideEffectStateOutputIntrinsics = map[string]bool{
	"addOutput":    true,
	"addRawOutput": true,
}

var sideEffectDataOutputIntrinsics = map[string]bool{
	"addDataOutput": true,
}

// ComputeSideEffectSummary classifies every method on the contract.
// On-demand DFS with memoization. The caller does not need a topological
// sort.
func ComputeSideEffectSummary(contract *ContractNode) SideEffectSummary {
	summary := make(SideEffectSummary)
	mutableProps := make(map[string]bool)
	for _, p := range contract.Properties {
		if !p.Readonly {
			mutableProps[p.Name] = true
		}
	}

	privateByName := make(map[string]MethodNode)
	for _, m := range contract.Methods {
		if m.Visibility == "private" {
			privateByName[m.Name] = m
		}
	}

	inProgress := make(map[string]bool)

	// recordWrite records a write whose target is a mutable property, or an
	// element of one (this.arr[i], this.grid[i][j]). The element form matters
	// before FixedArray expansion (validate / typecheck see the unexpanded
	// contract, D18); after it, element writes are already plain property writes.
	recordWrite := func(target Expression, into *MethodEffects) {
		t := target
		for {
			ia, ok := t.(IndexAccessExpr)
			if !ok {
				break
			}
			t = ia.Object
		}
		pa, ok := t.(PropertyAccessExpr)
		if !ok || !mutableProps[pa.Property] {
			return
		}
		into.MutatesState = true
		if into.WrittenProps == nil {
			into.WrittenProps = make(map[string]bool)
		}
		into.WrittenProps[pa.Property] = true
	}

	var effectsFor func(methodName string, body []Statement) MethodEffects
	var collectStmt func(stmt Statement, into *MethodEffects)
	var collectExpr func(expr Expression, into *MethodEffects)

	effectsFor = func(methodName string, body []Statement) MethodEffects {
		if cached, ok := summary[methodName]; ok {
			return cached
		}
		if inProgress[methodName] {
			// Defensive: validation should reject recursion before we get
			// here, but if a malformed contract slips through return empty
			// effects to avoid infinite recursion.
			return MethodEffects{}
		}
		inProgress[methodName] = true
		var effects MethodEffects
		for _, s := range body {
			collectStmt(s, &effects)
		}
		delete(inProgress, methodName)
		summary[methodName] = effects
		return effects
	}

	unionInto := func(target *MethodEffects, source MethodEffects) {
		if source.MutatesState {
			target.MutatesState = true
		}
		for name := range source.WrittenProps {
			if target.WrittenProps == nil {
				target.WrittenProps = make(map[string]bool)
			}
			target.WrittenProps[name] = true
		}
		if source.HasStateOutput {
			target.HasStateOutput = true
		}
		if source.HasDataOutput {
			target.HasDataOutput = true
		}
		if source.UsesPreimage {
			target.UsesPreimage = true
		}
		if source.CallsRequireOutputP2PKH {
			target.CallsRequireOutputP2PKH = true
		}
		if source.RequiresOutputP2PKHZero {
			target.RequiresOutputP2PKHZero = true
		}
		if source.CallsExtractPrevOutputScript {
			target.CallsExtractPrevOutputScript = true
		}
	}

	collectStmt = func(stmt Statement, into *MethodEffects) {
		switch s := stmt.(type) {
		case AssignmentStmt:
			recordWrite(s.Target, into)
			// #123 F3: both sides may contain calls — an output intrinsic could
			// hide in the target's index/object as well as the value.
			collectExpr(s.Target, into)
			collectExpr(s.Value, into)
		case ExpressionStmt:
			collectExpr(s.Expr, into)
		case IfStmt:
			collectExpr(s.Condition, into)
			for _, inner := range s.Then {
				collectStmt(inner, into)
			}
			for _, inner := range s.Else {
				collectStmt(inner, into)
			}
		case ForStmt:
			// #123 F3: walk the full loop header — an output intrinsic can hide
			// in init or condition, not only in update/body.
			collectStmt(s.Init, into)
			collectExpr(s.Condition, into)
			collectStmt(s.Update, into)
			for _, inner := range s.Body {
				collectStmt(inner, into)
			}
		case ReturnStmt:
			if s.Value != nil {
				collectExpr(s.Value, into)
			}
		case VariableDeclStmt:
			if s.Init != nil {
				collectExpr(s.Init, into)
			}
		}
	}

	collectExpr = func(expr Expression, into *MethodEffects) {
		switch e := expr.(type) {
		case IncrementExpr:
			recordWrite(e.Operand, into)
			// F-0177: the operand may still hold a call
			// (`this.arr[this.h()]++`), whose helper's effects must surface.
			collectExpr(e.Operand, into)
		case DecrementExpr:
			recordWrite(e.Operand, into)
			collectExpr(e.Operand, into)
		case CallExpr:
			// this.X(...) or member.X(...) — output intrinsics or
			// private method calls.
			var calleeName string
			if pa, ok := e.Callee.(PropertyAccessExpr); ok {
				calleeName = pa.Property
			} else if me, ok := e.Callee.(MemberExpr); ok {
				calleeName = me.Property
			}
			if calleeName != "" {
				if sideEffectStateOutputIntrinsics[calleeName] {
					into.HasStateOutput = true
				}
				if sideEffectDataOutputIntrinsics[calleeName] {
					into.HasDataOutput = true
				}
				if target, ok := privateByName[calleeName]; ok {
					unionInto(into, effectsFor(target.Name, target.Body))
				}
			}

			// Bareword calls: identifiers that resolve to private methods
			// (Go DSL routes private helpers as bare identifiers) or to
			// builtins like checkPreimage.
			if id, ok := e.Callee.(Identifier); ok {
				if id.Name == "checkPreimage" {
					into.UsesPreimage = true
				}
				if id.Name == "requireOutputP2PKH" {
					into.CallsRequireOutputP2PKH = true
					if len(e.Args) > 0 {
						if lit, ok := e.Args[0].(BigIntLiteral); ok && lit.Value != nil && lit.Value.Sign() == 0 {
							into.RequiresOutputP2PKHZero = true
						}
					}
				}
				if id.Name == "extractPrevOutputScript" {
					into.CallsExtractPrevOutputScript = true
				}
				if target, ok := privateByName[id.Name]; ok {
					unionInto(into, effectsFor(target.Name, target.Body))
				}
			}

			for _, arg := range e.Args {
				collectExpr(arg, into)
			}
			// Walk the callee subexpression too (for nested calls /
			// property accesses). Skip Identifier — already handled.
			if _, isId := e.Callee.(Identifier); !isId {
				collectExpr(e.Callee, into)
			}
		case BinaryExpr:
			collectExpr(e.Left, into)
			collectExpr(e.Right, into)
		case UnaryExpr:
			collectExpr(e.Operand, into)
		case TernaryExpr:
			collectExpr(e.Condition, into)
			collectExpr(e.Consequent, into)
			collectExpr(e.Alternate, into)
		case IndexAccessExpr:
			collectExpr(e.Object, into)
			collectExpr(e.Index, into)
		case MemberExpr:
			collectExpr(e.Object, into)
		case ArrayLiteralExpr:
			for _, el := range e.Elements {
				collectExpr(el, into)
			}
		}
	}

	// Classify constructor + every method up front so callers do not
	// need to know about lazy evaluation order.
	effectsFor("constructor", contract.Constructor.Body)
	for _, m := range contract.Methods {
		effectsFor(m.Name, m.Body)
	}

	return summary
}

// ContinuationShape classifies a method's continuation requirements.
//
// NeedsChange is true when the method produces a continuation.
// IncludesChange controls injection of _changePKH and _changeAmount and the
// change segment of the continuation hash: it equals NeedsChange except under
// a SIGHASH_SINGLE base, where BIP-143 commits hashOutputs to the same-index
// output ONLY, so the change output is not committed and the method takes no
// change params (N-038). NeedsNewAmount controls injection of _newAmount.
// These map directly to ANF auto-param insertion; both sites must agree for a
// deployed contract to be spendable.
type ContinuationShape struct {
	NeedsChange    bool
	IncludesChange bool
	NeedsNewAmount bool
	IsTerminal     bool
}

// ContinuationShapeFor derives ContinuationShape from MethodEffects under the
// default ALL|FORKID sighash mode.
func ContinuationShapeFor(eff MethodEffects) ContinuationShape {
	return ContinuationShapeForSighash(eff, SighashDefault)
}

// IncludesChangeOutput reports whether a method with a continuation under
// sighash type `sighashType` commits (and takes params for) the change output:
// false only under a SIGHASH_SINGLE base (N-038).
func IncludesChangeOutput(needsChange bool, sighashType int) bool {
	return needsChange && (sighashType&0x1f) != 0x03
}

// ContinuationShapeForSighash derives ContinuationShape from MethodEffects and
// the method's declared sighash type (N-038).
func ContinuationShapeForSighash(eff MethodEffects, sighashType int) ContinuationShape {
	needsChange := eff.MutatesState || eff.HasStateOutput || eff.HasDataOutput
	// addOutput / addRawOutput already specify per-output amounts, so
	// when those are present the single-output _newAmount is redundant.
	// Otherwise (mutating-only or data-only methods) the single-output
	// continuation path needs _newAmount to size the new state UTXO.
	needsNewAmount := (eff.MutatesState || eff.HasDataOutput) && !eff.HasStateOutput
	return ContinuationShape{
		NeedsChange:    needsChange,
		IncludesChange: IncludesChangeOutput(needsChange, sighashType),
		NeedsNewAmount: needsNewAmount,
		IsTerminal:     !needsChange,
	}
}
