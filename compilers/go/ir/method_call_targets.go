package ir

import "fmt"

// F-0173 (CL-BUG-078): stack lowering used to resolve a method_call that names
// no private method as the BUILTIN of that name, as if the node were a call.
// Every IR rule that guards a builtin (F-286 Rabin key provenance, D14
// extractors, D26 locktime pin, arity, super only in the constructor) is keyed
// on kind "call", so the method_call spelling compiled past all of them to the
// same bytes (a spender-supplied Rabin modulus forged any signature). The
// lowerer now refuses that fall-through itself (the source path reaches it
// through `this.<publicName>(...)`); AssertMethodCallTargets refuses it
// earlier, at any depth, in every method, naming the method. No name is
// exempt: `this.getStateScript()` lowers to the get_state_script kind, never
// to a method_call. Shared diagnostic, 7 tiers.
// Run from compiler.checkProgramRules (IR file, program object and source
// ANF), after F-0159 / F-0160 so those keep their more specific diagnostic.

// MethodCallTargetMessage is the shared F-0173 sentence (the lowerer's text;
// the IR gate prefixes it with the method).
func MethodCallTargetMessage(target string) string {
	return "method_call '" + target + "' does not name a private method of this contract; " +
		"a builtin is a 'call', where the IR rules that guard it apply"
}

// MethodCallTargetError is the shared F-0173 IR-gate diagnostic.
func MethodCallTargetError(method, target string) error {
	return fmt.Errorf("IR validation: method '%s': %s", method, MethodCallTargetMessage(target))
}

// AssertMethodCallTargets returns the first method_call (declaration order,
// pre-order) whose method is not a private method.
func AssertMethodCallTargets(program *ANFProgram) error {
	privates := map[string]bool{}
	for _, m := range program.Methods {
		if !m.IsPublic && m.Name != "constructor" {
			privates[m.Name] = true
		}
	}
	for _, m := range program.Methods {
		var flat []*ANFBinding
		flattenRabin(m.Body, &flat)
		for _, b := range flat {
			if b.Value.Kind == "method_call" && !privates[b.Value.Method] {
				return MethodCallTargetError(m.Name, b.Value.Method)
			}
		}
	}
	return nil
}
