//! F-0173 (CL-BUG-078): stack lowering used to resolve a `method_call` that
//! names no private method as the BUILTIN of that name, as if the node were a
//! `call`. Every IR rule that guards a builtin (F-286 Rabin key provenance, D14
//! extractors, D26 locktime pin, arity, `super` only in the constructor) is
//! keyed on kind `call`, so the `method_call` spelling compiled past all of
//! them to the same bytes (a spender-supplied Rabin modulus forged any
//! signature). The lowerer now refuses that fall-through itself (the source
//! path reaches it through `this.<publicName>(...)`); this gate refuses it
//! earlier on IR input, at any depth, in every method, naming the method. No
//! name is exempt: `this.getStateScript()` lowers to the `get_state_script`
//! kind, never to a `method_call`. Shared diagnostic, 7 tiers.

use std::collections::HashSet;

use super::{ANFBinding, ANFProgram, ANFValue};

/// The shared F-0173 sentence (the lowerer's text).
pub fn method_call_target_message(target: &str) -> String {
    format!(
        "method_call '{}' does not name a private method of this contract; \
         a builtin is a 'call', where the IR rules that guard it apply",
        target
    )
}

/// The shared F-0173 IR-gate diagnostic.
pub fn method_call_target_error(method: &str, target: &str) -> String {
    format!("IR validation: method '{}': {}", method, method_call_target_message(target))
}

fn first_bad<'a>(bindings: &'a [ANFBinding], privates: &HashSet<&str>) -> Option<&'a str> {
    for b in bindings {
        match &b.value {
            ANFValue::MethodCall { method, .. } => {
                if !privates.contains(method.as_str()) {
                    return Some(method);
                }
            }
            ANFValue::If { then, else_branch, .. } => {
                if let Some(t) = first_bad(then, privates).or_else(|| first_bad(else_branch, privates)) {
                    return Some(t);
                }
            }
            ANFValue::Loop { body, .. } => {
                if let Some(t) = first_bad(body, privates) {
                    return Some(t);
                }
            }
            _ => {}
        }
    }
    None
}

/// Refuses the first `method_call` (declaration order, pre-order) whose method
/// is not a private method of the program.
pub fn assert_method_call_targets(program: &ANFProgram) -> Result<(), String> {
    let privates: HashSet<&str> = program
        .methods
        .iter()
        .filter(|m| !m.is_public && m.name != "constructor")
        .map(|m| m.name.as_str())
        .collect();
    for m in &program.methods {
        if let Some(target) = first_bad(&m.body, &privates) {
            return Err(method_call_target_error(&m.name, target));
        }
    }
    Ok(())
}
