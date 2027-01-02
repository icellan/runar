package compiler

import (
	"strings"

	"github.com/icellan/runar/compilers/go/ir"
)

// changingStateProps (#244) returns the state properties a public method may
// change, computed from the final ANF exactly as the TS reference
// (packages/runar-compiler/src/artifact/invariant-state.ts, which documents the
// rules) does. A property not in the result keeps its value in every
// continuation the contract builds.
func changingStateProps(program *ir.ANFProgram) map[string]bool {
	var state []string
	for _, p := range program.Properties {
		if !p.Readonly {
			state = append(state, p.Name)
		}
	}
	changing := map[string]bool{}
	allChange := func() {
		for _, n := range state {
			changing[n] = true
		}
	}
	methods := map[string]*ir.ANFMethod{}
	for i := range program.Methods {
		methods[program.Methods[i].Name] = &program.Methods[i]
	}
	seen := map[string]bool{}

	var visit func(m *ir.ANFMethod)
	visit = func(m *ir.ANFMethod) {
		if seen[m.Name] {
			return
		}
		seen[m.Name] = true

		// nil: bound more than once, or not by a binding.
		defs := map[string]*ir.ANFValue{}
		var values []*ir.ANFValue
		define := func(name string, v *ir.ANFValue) {
			if _, bound := defs[name]; bound {
				v = nil
			}
			defs[name] = v
		}
		var collect func(body []ir.ANFBinding)
		collect = func(body []ir.ANFBinding) {
			for i := range body {
				v := &body[i].Value
				define(body[i].Name, v)
				values = append(values, v)
				switch v.Kind {
				case "if":
					collect(v.Then)
					collect(v.Else)
				case "loop":
					define(v.IterVar, nil)
					collect(v.Body)
				}
			}
		}
		for _, p := range m.Params {
			define(p.Name, nil)
		}
		collect(m.Body)

		// The property whose value ref holds; false if that is not certain.
		propOf := func(ref string) (string, bool) {
			for hops := 0; hops <= len(defs); hops++ {
				def := defs[ref]
				if def == nil {
					return "", false
				}
				if def.Kind == "load_prop" {
					return def.Name, true
				}
				if def.Kind != "load_const" || def.ConstString == nil || !strings.HasPrefix(*def.ConstString, "@ref:") {
					return "", false
				}
				ref = strings.TrimPrefix(*def.ConstString, "@ref:")
			}
			return "", false
		}

		for _, v := range values {
			switch v.Kind {
			case "update_prop":
				changing[v.Name] = true
			case "add_output":
				if len(v.StateValues) != len(state) {
					allChange()
					continue
				}
				for i, n := range state {
					if p, ok := propOf(v.StateValues[i]); !ok || p != n {
						changing[n] = true
					}
				}
			case "method_call":
				if callee := methods[v.Method]; callee != nil {
					visit(callee)
				} else {
					allChange()
				}
			case "raw_script":
				allChange()
			}
		}
	}

	for i := range program.Methods {
		if m := &program.Methods[i]; m.IsPublic && m.Name != "constructor" {
			visit(m)
		}
	}
	return changing
}
