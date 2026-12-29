package frontend

// Dead Code Elimination pass for ANF IR.
//
// Removes bindings whose results are never referenced by other bindings,
// preserving bindings with observable side effects (assert, update_prop,
// check_preimage, deserialize_state, add_output, add_raw_output,
// add_data_output, call, method_call, raw_script). Iterates to a fixed point
// so transitively dead bindings are also removed.
//
// "Results" is plural on purpose (N-140). A binding does not only define its
// own Name: an `if` that merges branch locals also defines every name in
// Results, and both an `if` and a `loop` define the names their nested
// bindings bind. Liveness used to test refs[b.Name] alone, so an `if` named
// `t9` carrying Results ["a","b"] — a name nothing ever references, because
// callers reference `a` and `b` — was deleted whenever its arms happened to be
// pure, and the merged locals kept their pre-branch values. See
// conformance/dce/live-if.test.ts.
//
// This module is the canonical DEFINITION of DCE for the Go compiler — one
// extracted implementation, mirroring the Zig reference in
// `compilers/zig/src/passes/dce.zig` — but it is NOT a standalone pipeline
// pass (F-303). Full DCE (EliminateDeadBindings) has one pipeline caller,
// anf_optimize.go's OptimizeEC, which runs it over every method once
// optimizeMethodEC has rewritten them, and only behind the `anyChanged` gate
// (N-097: the TS reference gate), so a program no method of which triggers an
// EC rewrite is never fully DCE'd through any public compile entrypoint.
// embed_always_dce.go also runs it on a shallow copy, as a non-mutating probe
// for the @embedAlways warning. The earlier inline implementation in
// `anf_optimize.go` has been surgically extracted here.
//
// The candidate-restricted EliminateDeadBindingsAmong has a second production
// caller (GK-DOC-007): constant_fold.go's FoldConstantsAndPrune (N-138), which
// removes only the operand bindings the fold itself orphaned. OptimizeEC uses
// it too, after full DCE, for orphans inside if arms and loop bodies.
//
// Behaviour: byte-for-byte identical, at the time of that extraction, to the
// previous inline DCE in anf_optimize.go. Verified by the conformance suite
// (cross-tier hex parity) and the unknown-kind exhaustiveness tests.
//
// N-140 is a deliberate behaviour change since: liveness considers the
// names a binding DEFINES, not only its own Name. F-108 is the other: a
// private method's last binding (its return value) is a liveness root. F-0253
// is the third: a method whose slots an asm() span reads by position is left
// alone (positionalMethods).

import (
	"strings"

	"github.com/icellan/runar/compilers/go/ir"
)

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

// EliminateDeadCode walks every method in the program and removes
// unreferenced pure bindings. Mutates the program in place and returns it.
func EliminateDeadCode(program *ir.ANFProgram) *ir.ANFProgram {
	positional := positionalMethods(program)
	for mi := range program.Methods {
		if positional[program.Methods[mi].Name] {
			continue // F-0253
		}
		EliminateDeadBindings(&program.Methods[mi])
	}
	return program
}

// positionalMethods is F-0253: the methods whose stack slots a raw_script reads
// by POSITION.
//
// An asm() span with in_arity above 0 pops the top slots of the stack, whatever
// bindings hold them, and names none of them. Deleting a binding, or moving its
// last use (folding `d * 3n` to `6n` drops the read of `d`), changes which value
// the span reads. So the constant folder, the EC optimizer and DCE leave these
// methods as written.
//
// Private methods are inlined, so this covers every method that reaches such a
// span through calls, and every method those call: a helper's leftover slots
// stay on its caller's stack, below the result.
func positionalMethods(program *ir.ANFProgram) map[string]bool {
	callees := make(map[string]map[string]bool, len(program.Methods))
	positional := make(map[string]bool)
	for i := range program.Methods {
		m := &program.Methods[i]
		calls := make(map[string]bool)
		var walk func(bindings []ir.ANFBinding)
		walk = func(bindings []ir.ANFBinding) {
			for j := range bindings {
				v := &bindings[j].Value
				switch v.Kind {
				case "raw_script":
					if v.InArity > 0 {
						positional[m.Name] = true
					}
				case "method_call":
					calls[v.Method] = true
				case "if":
					walk(v.Then)
					walk(v.Else)
				case "loop":
					walk(v.Body)
				}
			}
		}
		walk(m.Body)
		callees[m.Name] = calls
	}
	// Callers first, to a fixed point, then everything the set calls. A callee
	// added in the second step does not make its other callers positional.
	for grew := len(positional) > 0; grew; {
		grew = false
		for name, calls := range callees {
			if positional[name] {
				continue
			}
			for c := range calls {
				if positional[c] {
					positional[name] = true
					grew = true
					break
				}
			}
		}
	}
	work := make([]string, 0, len(positional))
	for name := range positional {
		work = append(work, name)
	}
	for len(work) > 0 {
		name := work[len(work)-1]
		work = work[:len(work)-1]
		for c := range callees[name] {
			if !positional[c] {
				positional[c] = true
				work = append(work, c)
			}
		}
	}
	return positional
}

// EliminateDeadBindings removes bindings that are not referenced by any other
// binding, iteratively until no more can be removed.
func EliminateDeadBindings(method *ir.ANFMethod) {
	eliminateDeadBindingsFiltered(method, nil)
}

// EliminateDeadBindingsAmong is EliminateDeadBindings restricted to bindings
// whose Name is in candidates: every other binding is kept as if live (N-138).
// The constant folder uses it to drop the operand bindings its own rewrites
// orphaned (the `1` under a folded `-1n`) without also deleting bindings that
// were already dead before folding, so fold-ON output does not move for a
// program the folder did not change.
func EliminateDeadBindingsAmong(method *ir.ANFMethod, candidates map[string]bool) {
	eliminateDeadBindingsFiltered(method, candidates)
	// N-446: the fold also orphans operands INSIDE `if` arms and loop bodies
	// (`-5n` in an else arm). Filtering only the top level left them there,
	// stack lowering pushed them, and the arms ended at different depths.
	// Prune the nested scopes too, then re-filter the top level, to a fixed
	// point (a nested removal can orphan a top-level operand).
	for pruneNestedOrphans(method, candidates) {
		eliminateDeadBindingsFiltered(method, candidates)
	}
}

// pruneNestedOrphans removes fold-orphaned pure bindings from every nested
// scope (`if` arms, `loop` bodies, recursively) and reports whether anything
// was removed (N-446).
//
// A nested binding is removed only if it is a candidate (referenced before
// folding), is referenced by NO binding anywhere in the method now (arm
// bindings can be read after the `if` by name, so an arm is never filtered
// against its own references alone), is not one of its `if`'s declared
// Results (stack lowering requires those slots in both arms), is side-effect
// free, and is not itself an `if` / `loop` (those are recursed into instead).
// Only the candidate-restricted fold prune calls this; the EC-gated DCE stays
// top-level, so fold-OFF output cannot move. Rebuilds every slice it changes
// rather than editing one in place.
func pruneNestedOrphans(method *ir.ANFMethod, candidates map[string]bool) bool {
	removedAny := false
	for {
		refs := make(map[string]bool)
		for i := range method.Body {
			collectValueRefs(&method.Body[i].Value, refs)
		}
		changed := false
		var filterScope func(scope []ir.ANFBinding, nested bool, protect map[string]bool) []ir.ANFBinding
		filterScope = func(scope []ir.ANFBinding, nested bool, protect map[string]bool) []ir.ANFBinding {
			out := make([]ir.ANFBinding, 0, len(scope))
			for _, b := range scope {
				switch b.Value.Kind {
				case "if":
					res := make(map[string]bool, len(b.Value.Results))
					for _, r := range b.Value.Results {
						res[r] = true
					}
					b.Value.Then = filterScope(b.Value.Then, true, res)
					b.Value.Else = filterScope(b.Value.Else, true, res)
					out = append(out, b)
				case "loop":
					b.Value.Body = filterScope(b.Value.Body, true, nil)
					out = append(out, b)
				default:
					if nested && candidates[b.Name] && !refs[b.Name] && !protect[b.Name] && !HasSideEffect(&b.Value) {
						changed = true
						continue
					}
					out = append(out, b)
				}
			}
			return out
		}
		next := filterScope(method.Body, false, nil)
		if !changed {
			return removedAny
		}
		method.Body = next
		removedAny = true
	}
}

func eliminateDeadBindingsFiltered(method *ir.ANFMethod, candidates map[string]bool) {
	keepLast := returnsLastBinding(method)
	for {
		ownRefs := make([]map[string]bool, len(method.Body))
		refCount := make(map[string]int)
		for i := range method.Body {
			own := make(map[string]bool)
			collectValueRefs(&method.Body[i].Value, own)
			ownRefs[i] = own
			for name := range own {
				refCount[name]++
			}
		}
		var kept []ir.ANFBinding
		removed := false
		for i, b := range method.Body {
			if (keepLast && i == len(method.Body)-1) ||
				(candidates != nil && !candidates[b.Name]) ||
				isReferencedExternally(&method.Body[i], ownRefs[i], refCount) || HasSideEffect(&b.Value) {
				kept = append(kept, b)
			} else {
				removed = true
			}
		}
		method.Body = kept
		if !removed {
			break
		}
	}
}

// returnsLastBinding reports whether method's LAST binding is its return value
// (F-108). Stack lowering inlines a private method at each method_call and
// takes that binding as the call's result, so it is a liveness root even though
// nothing inside the method references it; without the root a pure return
// expression (`return n + 1n`) was deleted and the helper emptied. The
// predicate is the one stack lowering uses to collect inlinable private
// methods. A public method's last binding is never a return value.
func returnsLastBinding(method *ir.ANFMethod) bool {
	return method.Name != "constructor" && !method.IsPublic
}

// ---------------------------------------------------------------------------
// Core algorithm
// ---------------------------------------------------------------------------

// collectDefinedNames collects every SSA name a binding brings into scope: its
// own Name, plus — for the two nesting kinds — an `if`'s declared Results (the
// merged branch locals / property slots both arms leave behind) and the names
// bound inside Then, Else and a loop Body, recursively.
//
// IterVar is deliberately absent: it is the loop's own induction variable,
// referenced only from inside the body, so counting it as defined would make
// every non-trivial loop unconditionally live.
func collectDefinedNames(b *ir.ANFBinding, out map[string]bool) {
	out[b.Name] = true
	collectDefinedNamesFromValue(&b.Value, out)
}

func collectDefinedNamesFromValue(v *ir.ANFValue, out map[string]bool) {
	switch v.Kind {
	case "if":
		for _, r := range v.Results {
			out[r] = true
		}
		for i := range v.Then {
			collectDefinedNames(&v.Then[i], out)
		}
		for i := range v.Else {
			collectDefinedNames(&v.Else[i], out)
		}
	case "loop":
		for i := range v.Body {
			collectDefinedNames(&v.Body[i], out)
		}
	}
}

// isReferencedExternally reports whether any name the binding defines is
// referenced by some OTHER binding.
//
// refCount maps a name to the number of DISTINCT bindings referencing it;
// ownRefs is this binding's own contribution. Subtracting it is what keeps the
// rule from degenerating into "never delete an `if` or a `loop`": an arm's
// bindings almost always reference each other, and counting those
// self-references would make every nesting node immortal.
//
// For a non-nesting binding this is exactly the old refs[b.Name]: ANF has no
// self-reference, so ownRefs never holds the binding's own name.
func isReferencedExternally(b *ir.ANFBinding, ownRefs map[string]bool, refCount map[string]int) bool {
	defined := make(map[string]bool)
	collectDefinedNames(b, defined)
	for name := range defined {
		own := 0
		if ownRefs[name] {
			own = 1
		}
		if refCount[name]-own > 0 {
			return true
		}
	}
	return false
}

// collectValueRefs collects all name references from an ANFValue.
func collectValueRefs(v *ir.ANFValue, refs map[string]bool) {
	switch v.Kind {
	case "load_param":
		// N-356: a reassigned parameter is bound under its own name and read
		// back as `load_param <name>`; count the read so DCE keeps the
		// rebinding. Matches TS collectRefsFromValue.
		refs[v.Name] = true
	case "load_prop":
		// references the property by name, not a binding
	case "load_const":
		// Track @ref: aliases as references to prevent DCE
		if v.ConstString != nil && strings.HasPrefix(*v.ConstString, "@ref:") {
			refs[strings.TrimPrefix(*v.ConstString, "@ref:")] = true
		}
	case "bin_op":
		refs[v.Left] = true
		refs[v.Right] = true
	case "unary_op":
		refs[v.Operand] = true
	case "call":
		for _, arg := range v.Args {
			refs[arg] = true
		}
	case "method_call":
		refs[v.Object] = true
		for _, arg := range v.Args {
			refs[arg] = true
		}
	case "if":
		refs[v.Cond] = true
		for _, tb := range v.Then {
			collectValueRefs(&tb.Value, refs)
		}
		for _, eb := range v.Else {
			collectValueRefs(&eb.Value, refs)
		}
	case "loop":
		for _, lb := range v.Body {
			collectValueRefs(&lb.Value, refs)
		}
	case "assert":
		if v.ValueRef != "" {
			refs[v.ValueRef] = true
		}
	case "update_prop":
		if v.ValueRef != "" {
			refs[v.ValueRef] = true
		}
	case "check_preimage":
		if v.Preimage != "" {
			refs[v.Preimage] = true
		}
	case "add_output":
		if v.Satoshis != "" {
			refs[v.Satoshis] = true
		}
		for _, sv := range v.StateValues {
			refs[sv] = true
		}
		// Preimage completes parity with the TS reference. Both frontends
		// emit add_output with preimage="" today, so this is latent — but
		// the --ir path deserializes the field, and codegen/stack.go
		// (collectRefs / lowerAddOutput) reads it, so a non-empty preimage
		// arriving that way would dangle exactly like deserialize_state's.
		if v.Preimage != "" {
			refs[v.Preimage] = true
		}
	case "add_raw_output", "add_data_output":
		// Both operands are read by codegen/stack.go lowerAddRawOutput, so
		// their producing bindings must be kept live — matches the TS
		// reference (optimizer/dce.ts collectRefsFromValue). Without this the
		// add_raw_output binding (now correctly retained by HasSideEffect)
		// would survive with its operand producers deleted, and stack
		// lowering would resolve a binding that no longer exists.
		if v.Satoshis != "" {
			refs[v.Satoshis] = true
		}
		if v.ScriptBytes != "" {
			refs[v.ScriptBytes] = true
		}
	case "deserialize_state":
		// The binding itself is kept by HasSideEffect, but codegen
		// (stack.go lowerDeserializeState) brings the preimage to TOS, so
		// its producer must stay live too — otherwise the consumer outlives
		// its producer and stack lowering panics with
		// `value "…" not found on stack`. Matches the TS reference
		// (optimizer/dce.ts collectRefsFromValue).
		if v.Preimage != "" {
			refs[v.Preimage] = true
		}
	case "array_literal":
		// array_literal is pure, but it survives whenever a consumer
		// (checkMultiSig) references it. lowerCheckMultiSig pulls each
		// element to TOS at the use site, so the element producers must
		// stay live — same dangling shape as above. Matches the TS
		// reference (optimizer/dce.ts collectRefsFromValue).
		for _, elem := range v.Elements {
			refs[elem] = true
		}
	case "get_state_script", "raw_script":
		// no SSA operand refs. A raw_script that pops slots makes its whole
		// method off limits to DCE instead (F-0253, positionalMethods).
	default:
		// Exhaustiveness guard. A silent fall-through here would cause
		// DCE to drop a live binding because its refs go uncollected.
		panic(&ir.UnknownANFKindError{Kind: v.Kind, Location: "anf-optimize.collectValueRefs"})
	}
}

// HasSideEffect returns true if the binding has side effects and should not
// be eliminated. Both polarities of the discriminant are enumerated
// explicitly so an unknown kind cannot silently default to "no side effect"
// — that would let DCE eliminate a newly-added side-effecting ANF kind and
// produce scripts that omit observable behavior.
// partialBinOps are the bin_op operators whose opcode can fail at runtime.
var partialBinOps = map[string]bool{
	"/": true, "%": true, "&": true, "|": true, "^": true, "<<": true, ">>": true,
}

func HasSideEffect(v *ir.ANFValue) bool {
	switch v.Kind {
	case "assert", "update_prop", "check_preimage", "add_output", "deserialize_state",
		"add_raw_output", "add_data_output", // author-written transaction outputs
		"call", "method_call", // a callee body may assert / write props
		"raw_script": // opaque byte span — DCE must never eliminate it
		return true
	case "load_prop":
		// Issue #109 (`@embedAlways`): a load_prop injected to force a readonly
		// field into the deployed locking script carries Preserve = true, so DCE
		// must keep it even though nothing references it. Ordinary load_props
		// (Preserve = false) remain freely eliminable. Mirrors
		// compilers/zig/src/passes/dce.zig.
		return v.Preserve
	case "bin_op":
		// A bin_op that can ABORT the script is not removable: purity is not
		// totality (spec/semantics.md §3.7). `& | ^` fail on operands of
		// unequal byte length, `<< >>` on a negative count, `/ %` on a zero
		// divisor; deleting the binding turns an abort into an accept
		// (execution-fuzzer seed 1351961626). Mirrors
		// packages/runar-compiler/src/optimizer/dce.ts.
		return partialBinOps[v.Op]
	case "load_param", "load_const", "unary_op",
		"get_state_script", "array_literal":
		// Pure ANF kinds — no observable effect, safe to DCE if unreferenced.
		return false
	case "if":
		// If any branch has side effects, keep it
		for _, tb := range v.Then {
			if HasSideEffect(&tb.Value) {
				return true
			}
		}
		for _, eb := range v.Else {
			if HasSideEffect(&eb.Value) {
				return true
			}
		}
		return false
	case "loop":
		for _, lb := range v.Body {
			if HasSideEffect(&lb.Value) {
				return true
			}
		}
		return false
	default:
		// Exhaustiveness guard. A silent default to false here would
		// let DCE eliminate a newly-added side-effecting ANF kind.
		panic(&ir.UnknownANFKindError{Kind: v.Kind, Location: "anf-optimize.hasSideEffect"})
	}
}
