package compiler

import (
	"fmt"

	"github.com/icellan/runar/compilers/go/frontend"
	"github.com/icellan/runar/compilers/go/ir"
)

// F-004 (CL-BUG-084 / CL-BUG-216 / CL-GAP-005) — frontend.Validate runs only on
// the CompileFromSource* paths. CompileFromIR / CompileFromIRBytes /
// CompileFromProgram go from ANF straight to stack lowering, and
// ir.ValidateIR is a structural check only. Two validator rules decide whether
// the emitted script is a covenant or anyone-can-spend, and both are fully
// observable in the ANF, so they are re-asserted here for every program that
// reaches CompileFromProgram:
//
//   - A public method must END with an assert (frontend/validator.go,
//     "public method '%s' must end with an assert() call"). Stack lowering
//     leaves the value of the method's last top-level binding as the script's
//     result and marks the last `assert` it finds as terminal (no OP_VERIFY),
//     so a body with no assert, or with bindings after its last assert,
//     yields a spender-influenced truthy value: `0093` for `x + 0`.
//     Accepted terminals mirror the source rule: `assert`; an `if` whose then
//     AND else arms both end in an accepted terminal; and a `raw_script` with
//     out_arity 1 (the UnsafeSmartContract terminal asm()).
//
//   - A readonly property may only be written in the constructor
//     ("cannot assign to readonly property"). An update_prop on a readonly
//     property in a spending method pushes the new value under the property's
//     name, so every later load_prop reads it instead of the value baked into
//     the locking script. An update_prop naming no declared property is
//     refused for the same reason.
//
// Every checked-in golden expected-ir.json satisfies both rules, so this
// changes no golden bytes; the source path already enforces them on the AST.
func checkIRFrontendRules(program *ir.ANFProgram) error {
	if program == nil {
		return nil
	}
	readonly := make(map[string]bool, len(program.Properties))
	for _, p := range program.Properties {
		readonly[p.Name] = p.Readonly
	}

	if err := checkIRNoRecursion(program); err != nil {
		return err
	}
	parentClass, err := checkIRParentClassRules(program)
	if err != nil {
		return err
	}
	// F-0631: an inferred StatefulSmartContract is proven by its own nodes, so
	// keep it. Without it a contract with no mutable property got an artifact
	// with no parentClass, anf or isTerminal, and the SDK signed the wrong
	// scriptCode. The other two inferred classes are guesses and stay absent.
	if program.ParentClass == "" && parentClass == "StatefulSmartContract" {
		program.ParentClass = parentClass
	}

	for i := range program.Methods {
		m := &program.Methods[i]
		if m.Name == "constructor" {
			continue
		}
		if err := checkIRTerminalAssert(m); err != nil {
			return err
		}
		if err := checkNoReadonlyWrites(m.Body, m.Name, readonly); err != nil {
			return err
		}
	}
	// F-0171: a binding NAMED like a compiler-injected parameter is how a
	// write to that parameter lowers (`txPreimage = fake` binds txPreimage),
	// and every later load_param of it then reads the binding, the
	// auto-injected continuation check included. No lowering mints one.
	for i := range program.Methods {
		m := &program.Methods[i]
		if err := checkNoInjectedParamBindings(m.Body, m.Name, parentClass == "StatefulSmartContract"); err != nil {
			return err
		}
	}
	// N-101: a StatefulSmartContract (declared or inferred) must carry exactly
	// the scaffolding the frontend injects. See ir_stateful_scaffold.go.
	if parentClass == "StatefulSmartContract" {
		if err := checkIRStatefulScaffolding(program); err != nil {
			return err
		}
		// D18: IR input skips typecheck's dropped-continuation rule
		// (see ir_continuation_rules.go).
		if err := checkIRNoDroppedContinuation(program); err != nil {
			return err
		}
	}
	// D15: D9 / GK-GAP-010 / D14 re-derived on the ANF (shared rule and
	// diagnostics, 7 tiers; see ir/preimage_rules.go). After the scaffolding
	// check, as in the TS reference, so a malformed stateful prologue keeps
	// its own N-101 diagnostic.
	if err := ir.AssertPreimageRules(program); err != nil {
		return err
	}
	// D26: IR input skips the validator's locktime-domain rule (stateless and
	// stateful programs alike); see frontend/locktime_domain.go.
	if err := frontend.AssertIRLocktimeDomain(program); err != nil {
		return err
	}
	// F-0128: IR input skips the validator's @sighash field-usage rules
	// (#123); see ir_sighash_usage.go.
	if err := checkIRSighashUsage(program, parentClass); err != nil {
		return err
	}
	// D25: a StatefulSmartContract's continuations must be bound to their input
	// (SINGLE, or the hidden spent-outpoint field); checked last among the IR
	// frontend rules so every earlier, more specific diagnostic keeps precedence.
	if parentClass == "StatefulSmartContract" {
		if err := checkIRContinuationBinding(program); err != nil {
			return err
		}
	}
	// F-0164: unique property names, and every operand names an earlier
	// binding on its path (ir/ref_scope.go). Last, so every earlier IR rule
	// keeps its own diagnostic.
	return ir.AssertIRRefScope(program)
}

// N-087: the source validator's parentClass rules, which --ir never ran. A
// SmartContract property declared readonly:false got no constructor slot, so
// `update_prop owner = x; assert(owner == x)` compiled to 76767b8777, which
// any key spends. Checked in this order, with the diagnostics all seven tiers
// share (conformance/negatives/ir-parent-class-cases.json):
//  1. SmartContract / UnsafeSmartContract properties must be readonly;
//  2. stateful-only nodes require StatefulSmartContract;
//  3. raw_script (asm) requires UnsafeSmartContract.
//
// An absent parentClass (IR older than F-038) is inferred fail-closed:
// StatefulSmartContract only from a stateful-only node, else
// UnsafeSmartContract from a raw_script, else SmartContract. Returns the
// (declared or inferred) parentClass.
var irStatefulOnlyKinds = map[string]bool{
	"add_output": true, "add_raw_output": true, "add_data_output": true,
	"get_state_script": true, "deserialize_state": true,
}

func checkIRParentClassRules(program *ir.ANFProgram) (string, error) {
	hasStateful, hasRaw := false, false
	for i := range program.Methods {
		walkIRBindings(program.Methods[i].Body, func(v *ir.ANFValue) error {
			hasStateful = hasStateful || irStatefulOnlyKinds[v.Kind]
			hasRaw = hasRaw || v.Kind == "raw_script"
			return nil
		})
	}
	pc := program.ParentClass
	if pc == "" {
		switch {
		case hasStateful:
			pc = "StatefulSmartContract"
		case hasRaw:
			pc = "UnsafeSmartContract"
		default:
			pc = "SmartContract"
		}
	}
	if pc != "StatefulSmartContract" {
		for _, p := range program.Properties {
			if !p.Readonly {
				return "", fmt.Errorf("IR validation: Property '%s' in %s must be readonly. Use StatefulSmartContract for mutable state.", p.Name, pc)
			}
		}
	}
	for i := range program.Methods {
		name := program.Methods[i].Name
		if err := walkIRBindings(program.Methods[i].Body, func(v *ir.ANFValue) error {
			if pc != "StatefulSmartContract" && irStatefulOnlyKinds[v.Kind] {
				return fmt.Errorf("IR validation: '%s' in method '%s' is only available in StatefulSmartContract; got %s", v.Kind, name, pc)
			}
			return nil
		}); err != nil {
			return "", err
		}
	}
	for i := range program.Methods {
		name := program.Methods[i].Name
		if err := walkIRBindings(program.Methods[i].Body, func(v *ir.ANFValue) error {
			if pc != "UnsafeSmartContract" && v.Kind == "raw_script" {
				return fmt.Errorf("IR validation: 'raw_script' in method '%s' is only available in contracts extending UnsafeSmartContract; got %s", name, pc)
			}
			return nil
		}); err != nil {
			return "", err
		}
	}
	return pc, nil
}

func walkIRBindings(bindings []ir.ANFBinding, fn func(v *ir.ANFValue) error) error {
	for i := range bindings {
		v := &bindings[i].Value
		if err := fn(v); err != nil {
			return err
		}
		for _, nested := range [][]ir.ANFBinding{v.Then, v.Else, v.Body} {
			if err := walkIRBindings(nested, fn); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkIRTerminalAssert is the F-004 / N-071 terminal-assert rule for one
// method. CompileSourceToIRCollectingWarnings (--emit-ir) also runs it on each
// freshly lowered method: the source validator exempts StatefulSmartContract,
// whose injected continuation assert ends a state-writing method, but a
// TERMINAL stateful method gets no continuation, so a body ending in a loop,
// an else-less if or a binding would otherwise lower to IR that --hex refuses.
func checkIRTerminalAssert(m *ir.ANFMethod) error {
	if m.IsPublic && m.Name != "constructor" && !endsWithTerminalAssert(m.Body) {
		return fmt.Errorf(
			"IR validation: public method '%s' must end with an assert() call (or an if/else whose arms both do, or a terminal raw_script with out_arity 1); otherwise the value its last binding leaves on the stack decides the spend",
			m.Name)
	}
	return nil
}

func endsWithTerminalAssert(bindings []ir.ANFBinding) bool {
	if len(bindings) == 0 {
		return false
	}
	last := bindings[len(bindings)-1].Value
	switch last.Kind {
	case "assert":
		return true
	case "if":
		return endsWithTerminalAssert(last.Then) && endsWithTerminalAssert(last.Else)
	case "raw_script":
		return last.OutArity == 1
	}
	return false
}

func checkNoInjectedParamBindings(bindings []ir.ANFBinding, methodName string, stateful bool) error {
	for _, b := range bindings {
		if frontend.IsInjectedParamName(b.Name, stateful) {
			return fmt.Errorf(
				"IR validation: method '%s': cannot assign to compiler-injected parameter '%s'; it is read-only",
				methodName, b.Name)
		}
		v := &b.Value
		for _, nested := range [][]ir.ANFBinding{v.Then, v.Else, v.Body} {
			if err := checkNoInjectedParamBindings(nested, methodName, stateful); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkNoReadonlyWrites(bindings []ir.ANFBinding, methodName string, readonly map[string]bool) error {
	for _, b := range bindings {
		v := &b.Value
		if v.Kind == "update_prop" {
			ro, declared := readonly[v.Name]
			if !declared {
				return fmt.Errorf(
					"IR validation: method '%s' assigns to undeclared property '%s'",
					methodName, v.Name)
			}
			if ro {
				return fmt.Errorf(
					"IR validation: cannot assign to readonly property '%s' in method '%s'. readonly properties may only be assigned in the constructor; a later load_prop would read the assigned value instead of the one baked into the locking script",
					v.Name, methodName)
			}
		}
		for _, nested := range [][]ir.ANFBinding{v.Then, v.Else, v.Body} {
			if err := checkNoReadonlyWrites(nested, methodName, readonly); err != nil {
				return err
			}
		}
	}
	return nil
}

// F-071 (CL-BUG-009): frontend.checkNoRecursion is source-only. Stack
// lowering inlines every method_call to a private method by lowering its body
// in place (codegen/stack.go inlineMethodCall) with no cycle or depth guard,
// so a self- or mutually-recursive method in externally supplied IR recursed
// until the goroutine stack limit — `fatal error: stack overflow`, which no
// recover() catches, and an ACYCLIC chain past N-180's MAX_CALL_DEPTH
// recursed it just as deep with no bound at all (N-265: the gap N-180 closed
// on the source path never reached --ir). Two checks, in order, both
// iterative (explicit stack, no host recursion — N-265 also converts this
// function itself, which used to recurse via a closure):
//
//  1. assertIRNoCycle: refuse any cycle in the method_call graph, with the
//     frontend's wording. The method named is one that lies ON the cycle —
//     the exact "hit" the former host-recursive `visit` reported the moment
//     it found a back edge.
//  2. assertIRCallDepthBound: once known acyclic, the first method
//     (declaration order) whose inlining depth exceeds MaxCallDepth, with
//     the same CallDepthMessage the source-path validator uses (N-180).
func checkIRNoRecursion(program *ir.ANFProgram) error {
	callees := make(map[string][]string, len(program.Methods))
	for i := range program.Methods {
		m := &program.Methods[i]
		if m.Name == "constructor" {
			continue
		}
		callees[m.Name] = collectIRMethodCalls(m.Body, nil)
	}

	if err := assertIRNoCycle(program.Methods, callees); err != nil {
		return err
	}
	return assertIRCallDepthBound(program.Methods, callees)
}

// assertIRNoCycle is an iterative (explicit-stack), three-state DFS over the
// method_call graph — a drop-in replacement for the former host-recursive
// `visit` closure, with byte-identical reporting: declaration order only
// decides which root the search starts from, and the method named is
// whichever back edge is found first.
func assertIRNoCycle(methods []ir.ANFMethod, callees map[string][]string) error {
	const (
		unvisited = iota
		onStack
		done
	)
	state := make(map[string]int, len(callees))

	type frame struct {
		name string
		next int
	}
	for i := range methods {
		root := methods[i].Name
		if root == "constructor" || state[root] != unvisited {
			continue
		}
		var stack []frame
		state[root] = onStack
		stack = append(stack, frame{name: root})
		for len(stack) > 0 {
			top := &stack[len(stack)-1]
			calls := callees[top.name]
			if top.next >= len(calls) {
				state[top.name] = done
				stack = stack[:len(stack)-1]
				continue
			}
			callee := calls[top.next]
			top.next++
			if _, declared := callees[callee]; !declared {
				continue
			}
			switch state[callee] {
			case onStack:
				return fmt.Errorf(
					"IR validation: recursion detected: method '%s' calls itself directly or indirectly. Private methods are inlined at every call site, so a cyclic call graph has no finite lowering",
					callee)
			case unvisited:
				state[callee] = onStack
				stack = append(stack, frame{name: callee})
			}
		}
	}
	return nil
}

// assertIRCallDepthBound is an iterative longest-path walk over the (by this
// point known-acyclic) method_call graph, no host recursion: a method's call
// depth is 0 if it calls no contract method, else 1 + the largest call depth
// among the methods it calls. Private methods are inlined at every call
// site, so this is the inlining depth. Refuses the first method (declaration
// order) past frontend.MaxCallDepth.
func assertIRCallDepthBound(methods []ir.ANFMethod, callees map[string][]string) error {
	depth := make(map[string]int, len(callees))
	done := make(map[string]bool, len(callees))

	type frame struct {
		name  string
		next  int
		depth int
	}
	for i := range methods {
		root := methods[i].Name
		if root == "constructor" || done[root] {
			continue
		}
		var stack []frame
		stack = append(stack, frame{name: root})
		for len(stack) > 0 {
			top := &stack[len(stack)-1]
			calls := callees[top.name]
			if top.next < len(calls) {
				callee := calls[top.next]
				top.next++
				if _, declared := callees[callee]; !declared {
					continue
				}
				if done[callee] {
					if d := 1 + depth[callee]; d > top.depth {
						top.depth = d
					}
				} else {
					stack = append(stack, frame{name: callee})
				}
				continue
			}
			stack = stack[:len(stack)-1]
			done[top.name] = true
			depth[top.name] = top.depth
			if len(stack) > 0 {
				parent := &stack[len(stack)-1]
				if d := 1 + top.depth; d > parent.depth {
					parent.depth = d
				}
			}
		}
	}

	for i := range methods {
		name := methods[i].Name
		if name == "constructor" {
			continue
		}
		if depth[name] > frontend.MaxCallDepth {
			return fmt.Errorf("IR validation: %s", frontend.CallDepthMessage(name))
		}
	}
	return nil
}

func collectIRMethodCalls(bindings []ir.ANFBinding, out []string) []string {
	for i := range bindings {
		v := &bindings[i].Value
		if v.Kind == "method_call" {
			out = append(out, v.Method)
		}
		out = collectIRMethodCalls(v.Then, out)
		out = collectIRMethodCalls(v.Else, out)
		out = collectIRMethodCalls(v.Body, out)
	}
	return out
}
