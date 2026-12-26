package ir

import (
	"fmt"
	"slices"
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
		// Args only: the object is not a value operand, and an unbound one
		// compiles (F-0159). S4 refuses an object that names a value.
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

// AssertIRLocalNames is S3 for bindings (F-0987): no binding or loop variable of a method may have a
// property's name. Its slot would answer `load_prop`, and the state continuation,
// in place of the property. Every frontend spells such a local `<p>@local`.
// Runs after stack lowering, so a refusal lowering raises keeps its own message.
func AssertIRLocalNames(program *ANFProgram) error {
	props := make(map[string]bool, len(program.Properties))
	for _, p := range program.Properties {
		props[p.Name] = true
	}
	for i := range program.Methods {
		m := &program.Methods[i]
		if m.Name == "constructor" {
			continue
		}
		if err := refScopeLocalNames(m.Body, props, m.Name); err != nil {
			return err
		}
	}
	return nil
}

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

// IfResultsMessage is the S5 diagnostic, shared verbatim by all seven tiers.
func IfResultsMessage(method, binding, prop string) string {
	return "IR validation: method '" + method + "': if '" + binding + "' has an arm that writes this." + prop + ", but its results do not list '" + prop + "'; " +
		"stack lowering keeps only the listed values, so the write would be lost"
}

// refScopeCalledWrites gives, for S5, the properties a call to each method
// writes, itself or through the methods it calls. The value says whether every
// such write sits in an `if` with results or without an else arm: lowering then
// replaces the property's slot at the end of that `if`, so the write is not a
// slot the calling arm leaves behind.
func refScopeCalledWrites(program *ANFProgram) map[string]map[string]bool {
	writes := make(map[string]map[string]bool, len(program.Methods))
	for i := range program.Methods {
		writes[program.Methods[i].Name] = map[string]bool{}
	}
	// scan adds what bindings write to into and reports whether that changed it.
	var scan func(bindings []ANFBinding, inPlace bool, into map[string]bool) bool
	scan = func(bindings []ANFBinding, inPlace bool, into map[string]bool) bool {
		changed := false
		add := func(prop string, kept bool) {
			if was, ok := into[prop]; ok && (kept || !was) {
				return
			}
			into[prop] = kept
			changed = true
		}
		for i := range bindings {
			v := &bindings[i].Value
			switch v.Kind {
			case "update_prop":
				add(v.Name, inPlace)
			case "method_call":
				for prop, kept := range writes[v.Method] {
					add(prop, inPlace || kept)
				}
			case "loop":
				changed = scan(v.Body, inPlace, into) || changed
			case "if":
				kept := inPlace || len(v.Else) == 0 || len(v.Results) > 0
				changed = scan(v.Then, kept, into) || changed
				changed = scan(v.Else, kept, into) || changed
			}
		}
		return changed
	}
	for changed := true; changed; {
		changed = false
		for i := range program.Methods {
			m := &program.Methods[i]
			changed = scan(m.Body, false, writes[m.Name]) || changed
		}
	}
	return writes
}

// AssertIRIfResults is S5: the `results` of an `if` must list every property its arms write, nested `if`
// arms, loop bodies and the private methods the arms call included. Stack lowering
// trims each arm to the listed results, so an unlisted write was dropped and the state
// continuation committed to the old value. Without a list, both arms of an `if` with an
// else arm must write the property themselves, not in a nested block or a called method;
// a called method may also write it where lowering replaces the slot (see
// refScopeCalledWrites), which is how the frontends emit a ternary that calls one. Without
// an else arm lowering keeps the old values by name. The frontends build the list from the
// same walk. The constructor is exempt.
// Runs after stack lowering, so a refusal lowering raises keeps its own message.
func AssertIRIfResults(program *ANFProgram) error {
	c := ifResultsCheck{props: program.Properties, called: refScopeCalledWrites(program)}
	for i := range program.Methods {
		m := &program.Methods[i]
		if m.Name == "constructor" {
			continue
		}
		if _, err := c.walk(m.Body, m.Name); err != nil {
			return err
		}
	}
	return nil
}

type ifResultsCheck struct {
	props  []ANFProperty
	called map[string]map[string]bool
}

// refScopeWrite is a write of prop. byCall: a called method makes it; inPlace is
// then its refScopeCalledWrites value.
type refScopeWrite struct {
	prop            string
	byCall, inPlace bool
}

// refScopeWrites reports whether one of the bindings itself, not one nested in
// it, writes prop.
func refScopeWrites(bindings []ANFBinding, prop string) bool {
	return slices.ContainsFunc(bindings, func(b ANFBinding) bool {
		return b.Value.Kind == "update_prop" && b.Value.Name == prop
	})
}

// walk returns every write the bindings make, in program order, and checks each
// if in them.
func (c ifResultsCheck) walk(bindings []ANFBinding, method string) (written []refScopeWrite, err error) {
	for i := range bindings {
		b := &bindings[i]
		switch b.Value.Kind {
		case "update_prop":
			written = append(written, refScopeWrite{prop: b.Value.Name})
		case "method_call":
			callee := c.called[b.Value.Method]
			for _, p := range c.props {
				if inPlace, ok := callee[p.Name]; ok {
					written = append(written, refScopeWrite{prop: p.Name, byCall: true, inPlace: inPlace})
				}
			}
		case "loop":
			inBody, err := c.walk(b.Value.Body, method)
			if err != nil {
				return nil, err
			}
			written = append(written, inBody...)
		case "if":
			inThen, err := c.walk(b.Value.Then, method)
			if err != nil {
				return nil, err
			}
			inElse, err := c.walk(b.Value.Else, method)
			if err != nil {
				return nil, err
			}
			inArms := slices.Concat(inThen, inElse)
			for _, w := range inArms {
				kept := len(b.Value.Else) == 0 || w.inPlace ||
					(!w.byCall && refScopeWrites(b.Value.Then, w.prop) && refScopeWrites(b.Value.Else, w.prop))
				if len(b.Value.Results) > 0 {
					kept = slices.Contains(b.Value.Results, w.prop)
				}
				if !kept {
					return nil, fmt.Errorf("%s", IfResultsMessage(method, b.Name, w.prop))
				}
			}
			written = append(written, inArms...)
		}
	}
	return written, nil
}

// MethodCallObjectMessage is the S4 diagnostic, shared verbatim by all seven tiers.
func MethodCallObjectMessage(method, binding, object string) string {
	return "IR validation: method '" + method + "': method_call '" + binding + "' has object '" + object + "', which is not bound to @this only; " +
		"stack lowering drops the value of that name before the call"
}

// AssertIRMethodCallObjects is S4 (F-0987): a method_call's object must be bound to `@this`, and to nothing
// else, in its method. The object has no runtime value, so lowering drops the slot
// of that name before it inlines the call. A value of that name was dropped, and a
// later read then found an older one. A private method that does not bind the name
// dropped its caller's value. An object that names nothing in the whole program
// matches no slot and still compiles (F-0159, F-0164), unless it is empty or starts
// with `_`, as unnamed and implicit slots do. The constructor is exempt.
// One value of the name is allowed: a binding in the other arm of an `if` around the
// call, when the call is the first one after an `@this` load in its own block. The
// frontends number both arms from the same temporary, and the drop then takes that load.
// Run again on the optimized program, which has bindings the EC optimizer named.
func AssertIRMethodCallObjects(program *ANFProgram) error {
	seen := make(map[string]bool, len(program.Properties))
	for _, p := range program.Properties {
		seen[p.Name] = true
	}
	offenders := make([][]*ANFBinding, len(program.Methods))
	for i := range program.Methods {
		m := &program.Methods[i]
		if m.Name != "constructor" {
			offenders[i] = refScopeMethodCallObjects(m, seen)
		}
	}
	for i, bs := range offenders {
		for _, b := range bs {
			if o := b.Value.Object; seen[o] || o == "" || o[0] == '_' {
				return fmt.Errorf("%s", MethodCallObjectMessage(program.Methods[i].Name, b.Name, o))
			}
		}
	}
	return nil
}

// refScopeMethodCallObjects adds the method's names to taken and returns its
// calls whose object is not `@this` only.
func refScopeMethodCallObjects(m *ANFMethod, taken map[string]bool) (offenders []*ANFBinding) {
	// Where each value is bound: n / -n for the then / else arm of the n-th `if`.
	values, thisRefs := map[string][][]int{}, map[string]bool{}
	ifs := 0
	for _, p := range m.Params {
		values[p.Name] = append(values[p.Name], nil)
	}
	type call struct {
		b       *ANFBinding
		arms    []int
		ownLoad bool
	}
	var calls []call
	var walk func([]ANFBinding, []int)
	walk = func(bindings []ANFBinding, arms []int) {
		loads := map[string]bool{} // `@this` loads of this block that no call used yet
		for i := range bindings {
			b := &bindings[i]
			v := &b.Value
			switch v.Kind {
			case "method_call":
				calls = append(calls, call{b, arms, loads[v.Object]})
				delete(loads, v.Object)
			case "if":
				ifs++
				arm := ifs
				for _, r := range v.Results {
					values[r] = append(values[r], arms)
				}
				walk(v.Then, append(slices.Clone(arms), arm))
				walk(v.Else, append(slices.Clone(arms), -arm))
			case "loop":
				values[v.IterVar] = append(values[v.IterVar], arms)
				walk(v.Body, arms)
			}
			if v.Kind == "load_const" && v.ConstString != nil && *v.ConstString == "@this" {
				thisRefs[b.Name] = true
				loads[b.Name] = true
			} else {
				values[b.Name] = append(values[b.Name], arms)
				delete(loads, b.Name)
			}
		}
	}
	walk(m.Body, nil)
	for n := range values {
		taken[n] = true
	}
	for n := range thisRefs {
		taken[n] = true
	}
	for _, c := range calls {
		o := c.b.Value.Object
		onPath := func(at []int) bool {
			return !c.ownLoad || !slices.ContainsFunc(at, func(a int) bool { return slices.Contains(c.arms, -a) })
		}
		if !thisRefs[o] || slices.ContainsFunc(values[o], onPath) {
			offenders = append(offenders, c.b)
		}
	}
	return offenders
}

// AssertIRRefScope runs S1, S3, S2 then S4, methods in program order; the first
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
		seed := map[string]bool{}
		for _, p := range m.Params {
			seed[p.Name] = true
		}
		if err := refScopeCheckBlock(m.Body, seed, m.Name); err != nil {
			return err
		}
	}
	return AssertIRMethodCallObjects(program)
}
