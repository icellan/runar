package ir

import (
	"fmt"
	"strings"
)

// F-0164 (part A): --ir operands must name an earlier binding on their path,
// and property names must be unique. Shared rule and diagnostics, 7 tiers;
// the TS reference is packages/runar-compiler/src/ir/ir-ref-scope.ts.
//
// The name-keyed --ir rules (F-286 Rabin key provenance, D26 locktime taint)
// resolve an operand by NAME over the whole method, while stack lowering
// resolves it by POSITION. An operand naming a spender parameter directly,
// followed by a dead `n = load_const 7`, looked like a trusted constant to
// the Rabin rule while the script rolled the spender's `n` in as the modulus.
//
// S1: no two properties share a name.
// S2: every operand ref names a binding made EARLIER in the same block or an
// enclosing one, an enclosing loop's iterVar, or a parameter (always in
// scope; F-0164 R2 stays OPEN, see ir-ref-scope.ts). Arm and loop-body
// bindings do not escape. Refs are stack lowering's collectRefs minus
// load_param.name and the method_call object; an empty add_output preimage
// is exempt.
//
// Strictly additive (no frontend output in any tier trips it) and run after
// every other IR rule so their diagnostics keep precedence. It does not model
// same-path rebinding, a helper's bindings left on the stack, or load_param
// reading a same-named binding (F-0164 R1/R3/R4 stay open).

// DuplicatePropertyMessage is S1's shared diagnostic.
func DuplicatePropertyMessage(prop string) string {
	return fmt.Sprintf("IR validation: property '%s' is declared more than once; "+
		"properties are resolved by name, so one declaration would stand in for the other", prop)
}

// UndefinedRefMessage is S2's shared diagnostic.
func UndefinedRefMessage(method, binding, ref string) string {
	return fmt.Sprintf("IR validation: method '%s': binding '%s' reads '%s', which no earlier binding on its path defines; "+
		"an operand must name a binding made before it in the same or an enclosing block (a parameter is read through load_param)",
		method, binding, ref)
}

func refScopeOperands(v *ANFValue) []string {
	switch v.Kind {
	case "load_const":
		if v.ConstString != nil && strings.HasPrefix(*v.ConstString, "@ref:") {
			return []string{(*v.ConstString)[5:]}
		}
		return nil
	case "add_output":
		refs := append([]string{v.Satoshis}, v.StateValues...)
		if v.Preimage != "" {
			refs = append(refs, v.Preimage)
		}
		return refs
	case "add_raw_output", "add_data_output":
		return []string{v.Satoshis, v.ScriptBytes}
	case "bin_op":
		return []string{v.Left, v.Right}
	case "unary_op":
		return []string{v.Operand}
	case "call":
		return v.Args
	case "method_call":
		// The object is not a value operand: stack lowering drops it only when
		// a slot of that name is on the stack and ignores it otherwise
		// (codegen/stack.go lowerMethodCall), and F-0159/F-0160 pin an
		// unbound object compiling. Only the args are checked.
		return v.Args
	case "if":
		return []string{v.Cond}
	case "assert", "update_prop":
		return []string{v.ValueRef}
	case "check_preimage", "deserialize_state":
		return []string{v.Preimage}
	case "array_literal":
		return v.Elements
	}
	return nil
}

func refScopeCheckBlock(bindings []ANFBinding, outer map[string]bool, method string) error {
	scope := make(map[string]bool, len(outer)+len(bindings))
	for k := range outer {
		scope[k] = true
	}
	for i := range bindings {
		b := &bindings[i]
		for _, ref := range refScopeOperands(&b.Value) {
			if !scope[ref] {
				return fmt.Errorf("%s", UndefinedRefMessage(method, b.Name, ref))
			}
		}
		switch b.Value.Kind {
		case "if":
			if err := refScopeCheckBlock(b.Value.Then, scope, method); err != nil {
				return err
			}
			if err := refScopeCheckBlock(b.Value.Else, scope, method); err != nil {
				return err
			}
		case "loop":
			inner := map[string]bool{b.Value.IterVar: true}
			for k := range scope {
				inner[k] = true
			}
			if err := refScopeCheckBlock(b.Value.Body, inner, method); err != nil {
				return err
			}
		}
		scope[b.Name] = true
	}
	return nil
}

// HelperParamPropertyMessage is S3's diagnostic, shared verbatim by all
// seven tiers.
func HelperParamPropertyMessage(method, param string) string {
	return "IR validation: method '" + method + "': parameter '" + param + "' has the name of a property; " +
		"stack lowering resolves this." + param + " by name and would read the argument, so the frontends bind it as '" + param + "@local'"
}

// LocalPropertyMessage is the diagnostic of S3 for bindings, shared verbatim by
// all seven tiers.
func LocalPropertyMessage(method, what, name string) string {
	return "IR validation: method '" + method + "': " + what + " '" + name + "' has the name of a property; " +
		"stack lowering resolves this." + name + " by name and would read the " + what + ", so the frontends bind it as '" + name + "@local'"
}

// S3 for bindings (F-0987): no binding or loop variable of a method may have a
// property's name. Its slot would answer `load_prop`, and the state continuation,
// in place of the property. Every frontend spells such a local `<p>@local`.
func refScopeLocalNames(bindings []ANFBinding, props map[string]bool, method string) error {
	for i := range bindings {
		b := &bindings[i]
		if props[b.Name] {
			return fmt.Errorf("%s", LocalPropertyMessage(method, "binding", b.Name))
		}
		if b.Value.Kind == "loop" && props[b.Value.IterVar] {
			return fmt.Errorf("%s", LocalPropertyMessage(method, "loop variable", b.Value.IterVar))
		}
		for _, n := range [][]ANFBinding{b.Value.Then, b.Value.Else, b.Value.Body} {
			if err := refScopeLocalNames(n, props, method); err != nil {
				return err
			}
		}
	}
	return nil
}

// AssertIRRefScope runs S1, S3 then S2, methods in program order; the first
// refusal wins.
//
// S3 (F-0409): a private method's parameter may not share a property's name.
// Inlining pushes the argument under the parameter's name and load_prop /
// load_param resolve by name, so this.<p> inside the helper read the argument.
// Every frontend binds such a parameter as <p>@local (N-016); this is that rule
// on the --ir boundary. The constructor is exempt.
func AssertIRRefScope(program *ANFProgram) error {
	seen := make(map[string]bool, len(program.Properties))
	for _, p := range program.Properties {
		if seen[p.Name] {
			return fmt.Errorf("%s", DuplicatePropertyMessage(p.Name))
		}
		seen[p.Name] = true
	}
	for i := range program.Methods {
		m := &program.Methods[i]
		if m.IsPublic || m.Name == "constructor" {
			continue
		}
		for _, p := range m.Params {
			if seen[p.Name] {
				return fmt.Errorf("%s", HelperParamPropertyMessage(m.Name, p.Name))
			}
		}
	}
	for i := range program.Methods {
		m := &program.Methods[i]
		if m.Name == "constructor" {
			continue
		}
		if err := refScopeLocalNames(m.Body, seen, m.Name); err != nil {
			return err
		}
	}
	for i := range program.Methods {
		m := &program.Methods[i]
		seed := map[string]bool{}
		for _, p := range m.Params {
			seed[p.Name] = true
		}
		if err := refScopeCheckBlock(m.Body, seed, m.Name); err != nil {
			return err
		}
	}
	return nil
}
