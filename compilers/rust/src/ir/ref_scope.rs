//! F-0164 (part A): `--ir` operands must name an earlier binding on their
//! path, and property names must be unique. Shared rule and diagnostics,
//! 7 tiers; the TS reference is
//! `packages/runar-compiler/src/ir/ir-ref-scope.ts`.
//!
//! The name-keyed `--ir` rules (F-286 Rabin key provenance, D26 locktime
//! taint) resolve an operand by NAME over the whole method, while stack
//! lowering resolves it by POSITION. An operand naming a spender parameter
//! directly, followed by a dead `n = load_const 7`, looked like a trusted
//! constant to the Rabin rule while the script rolled the spender's `n` in as
//! the modulus.
//!
//! S1: no two properties share a name.
//! S2: every operand ref names a binding made EARLIER in the same block or an
//! enclosing one, an enclosing loop's iterVar, or a parameter (always in
//! scope; F-0164 R2 stays OPEN, see ir-ref-scope.ts). Arm and loop-body
//! bindings do not escape. Refs are stack lowering's `collect_refs` minus
//! `load_param.name` and the `method_call` object (S4 covers it); an empty `add_output` preimage is
//! exempt.
//!
//! Strictly additive. S2 runs after every other IR rule and before stack
//! lowering; S1 runs after stack lowering, so every existing diagnostic
//! (including lowering's unknown-builtin refusal) keeps precedence. It does not model same-path rebinding, a helper's bindings
//! left on the stack, or `load_param` reading a same-named binding (F-0164
//! R1/R3/R4 stay open).

use std::collections::{HashMap, HashSet};

use super::{ANFBinding, ANFMethod, ANFProgram, ANFProperty, ANFValue};

pub fn duplicate_property_message(prop: &str) -> String {
    format!(
        "IR validation: property '{}' is declared more than once; \
         properties are resolved by name, so one declaration would stand in for the other",
        prop
    )
}

pub fn undefined_ref_message(method: &str, binding: &str, r: &str) -> String {
    format!(
        "IR validation: method '{}': binding '{}' reads '{}', which no earlier binding on its path defines; \
         an operand must name a binding made before it in the same or an enclosing block (a parameter is read through load_param)",
        method, binding, r
    )
}

fn operands(v: &ANFValue) -> Vec<&str> {
    match v {
        ANFValue::LoadConst { value } => match value.as_str() {
            Some(s) if s.starts_with("@ref:") => vec![&s[5..]],
            _ => vec![],
        },
        ANFValue::AddOutput { satoshis, state_values, preimage, .. } => {
            let mut r = vec![satoshis.as_str()];
            r.extend(state_values.iter().map(String::as_str));
            if !preimage.is_empty() {
                r.push(preimage.as_str());
            }
            r
        }
        ANFValue::AddRawOutput { satoshis, script_bytes, .. }
        | ANFValue::AddDataOutput { satoshis, script_bytes, .. } => vec![satoshis.as_str(), script_bytes.as_str()],
        ANFValue::BinOp { left, right, .. } => vec![left.as_str(), right.as_str()],
        ANFValue::UnaryOp { operand, .. } => vec![operand.as_str()],
        ANFValue::Call { args, .. } => args.iter().map(String::as_str).collect(),
        ANFValue::MethodCall { args, .. } => args.iter().map(String::as_str).collect(),
        ANFValue::If { cond, .. } => vec![cond.as_str()],
        ANFValue::Assert { value, .. } => vec![value.as_str()],
        ANFValue::UpdateProp { value, .. } => vec![value.as_str()],
        ANFValue::CheckPreimage { preimage, .. } => vec![preimage.as_str()],
        ANFValue::DeserializeState { preimage } => vec![preimage.as_str()],
        ANFValue::ArrayLiteral { elements } => elements.iter().map(String::as_str).collect(),
        _ => vec![],
    }
}

fn check_block<'a>(bindings: &'a [ANFBinding], outer: &HashSet<&'a str>, method: &str) -> Result<(), String> {
    let mut scope = outer.clone();
    for b in bindings {
        for r in operands(&b.value) {
            if !scope.contains(r) {
                return Err(undefined_ref_message(method, &b.name, r));
            }
        }
        match &b.value {
            ANFValue::If { then, else_branch, .. } => {
                check_block(then, &scope, method)?;
                check_block(else_branch, &scope, method)?;
            }
            ANFValue::Loop { body, iter_var, .. } => {
                let mut inner = scope.clone();
                inner.insert(iter_var.as_str());
                check_block(body, &inner, method)?;
            }
            _ => {}
        }
        scope.insert(b.name.as_str());
    }
    Ok(())
}

/// S1: property names are unique. Run after stack lowering, so a refusal
/// lowering raises (an unknown builtin such as bn254MultiPairing3) keeps its
/// own message.
pub fn assert_ir_unique_property_names(program: &ANFProgram) -> Result<(), String> {
    let mut seen = HashSet::new();
    for p in &program.properties {
        if !seen.insert(p.name.as_str()) {
            return Err(duplicate_property_message(&p.name));
        }
    }
    Ok(())
}

pub fn helper_param_property_message(method: &str, param: &str) -> String {
    format!(
        "IR validation: method '{}': parameter '{}' has the name of a property; \
         stack lowering resolves this.{} by name and would read the argument, \
         so the frontends bind it as '{}@local'",
        method, param, param, param
    )
}

/// S3 (F-0409): a private method's parameter may not share a property's name.
/// Inlining pushes the argument under the parameter's name and load_prop /
/// load_param resolve by name, so `this.<p>` inside the helper read the
/// argument. Every frontend binds such a parameter as `<p>@local` (N-016);
/// this is that rule on the `--ir` boundary. The constructor is exempt.
fn assert_ir_helper_param_names(program: &ANFProgram) -> Result<(), String> {
    let props: HashSet<&str> = program.properties.iter().map(|p| p.name.as_str()).collect();
    for m in &program.methods {
        if m.is_public || m.name == "constructor" {
            continue;
        }
        for p in &m.params {
            if props.contains(p.name.as_str()) {
                return Err(helper_param_property_message(&m.name, &p.name));
            }
        }
    }
    Ok(())
}

pub fn local_property_message(method: &str, what: &str, name: &str) -> String {
    format!(
        "IR validation: method '{}': {} '{}' has the name of a property; \
         stack lowering resolves this.{} by name and would read the {}, \
         so the frontends bind it as '{}@local'",
        method, what, name, name, what, name
    )
}

/// S3 for bindings (F-0987): no binding or loop variable of a method may have a
/// property's name. Its slot would answer `load_prop`, and the state continuation,
/// in place of the property. Every frontend spells such a local `<p>@local`.
/// Runs after stack lowering, so a refusal lowering raises keeps its own message.
pub fn assert_ir_local_names(program: &ANFProgram) -> Result<(), String> {
    let props: HashSet<&str> = program.properties.iter().map(|p| p.name.as_str()).collect();
    for m in program.methods.iter().filter(|m| m.name != "constructor") {
        check_local_names(&m.body, &props, &m.name)?;
    }
    Ok(())
}

fn check_local_names(bindings: &[ANFBinding], props: &HashSet<&str>, method: &str) -> Result<(), String> {
    for b in bindings {
        if props.contains(b.name.as_str()) {
            return Err(local_property_message(method, "binding", &b.name));
        }
        match &b.value {
            ANFValue::If { then, else_branch, .. } => {
                check_local_names(then, props, method)?;
                check_local_names(else_branch, props, method)?;
            }
            ANFValue::Loop { body, iter_var, .. } => {
                if props.contains(iter_var.as_str()) {
                    return Err(local_property_message(method, "loop variable", iter_var));
                }
                check_local_names(body, props, method)?;
            }
            _ => {}
        }
    }
    Ok(())
}

pub fn if_results_message(method: &str, binding: &str, prop: &str) -> String {
    format!(
        "IR validation: method '{}': if '{}' has an arm that writes this.{}, but its results do not list '{}'; \
         stack lowering keeps only the listed values, so the write would be lost",
        method, binding, prop, prop
    )
}

/// For S5: the properties a call to each method writes, itself or through the methods
/// it calls. The value says whether every such write sits in an `if` with results or
/// without an else arm: lowering then replaces the property's slot at the end of that
/// `if`, so the write is not a slot the calling arm leaves behind.
type CalledWrites<'a> = HashMap<&'a str, HashMap<&'a str, bool>>;

fn called_writes(program: &ANFProgram) -> CalledWrites<'_> {
    let mut writes: CalledWrites = program.methods.iter().map(|m| (m.name.as_str(), HashMap::new())).collect();
    loop {
        let mut changed = false;
        for m in &program.methods {
            let mut found = Vec::new();
            scan_writes(&m.body, false, &writes, &mut found);
            let into = writes.get_mut(m.name.as_str()).unwrap();
            for (prop, in_place) in found {
                if into.get(prop).map_or(true, |&was| was && !in_place) {
                    into.insert(prop, in_place);
                    changed = true;
                }
            }
        }
        if !changed {
            return writes;
        }
    }
}

/// Appends every write the bindings make, with its `CalledWrites` value.
fn scan_writes<'a>(
    bindings: &'a [ANFBinding],
    in_place: bool,
    called: &CalledWrites<'a>,
    out: &mut Vec<(&'a str, bool)>,
) {
    for b in bindings {
        match &b.value {
            ANFValue::UpdateProp { name, .. } => out.push((name, in_place)),
            ANFValue::MethodCall { method, .. } => {
                for (prop, kept) in called.get(method.as_str()).into_iter().flatten() {
                    out.push((prop, in_place || *kept));
                }
            }
            ANFValue::Loop { body, .. } => scan_writes(body, in_place, called, out),
            ANFValue::If { then, else_branch, results, .. } => {
                let kept = in_place || else_branch.is_empty() || !results.is_empty();
                scan_writes(then, kept, called, out);
                scan_writes(else_branch, kept, called, out);
            }
            _ => {}
        }
    }
}

/// S5: the `results` of an `if` must list every property its arms write, nested `if`
/// arms, loop bodies and the private methods the arms call included. Stack lowering
/// trims each arm to the listed results, so an unlisted write was dropped and the state
/// continuation committed to the old value. Without a list, both arms of an `if` with an
/// else arm must write the property themselves, not in a nested block or a called method;
/// a called method may also write it where lowering replaces the slot (see
/// `CalledWrites`), which is how the frontends emit a ternary that calls one. Without an
/// else arm lowering keeps the old values by name. The frontends build the list from the
/// same walk. The constructor is exempt.
/// Runs after stack lowering, so a refusal lowering raises keeps its own message.
pub fn assert_ir_if_results(program: &ANFProgram) -> Result<(), String> {
    let called = called_writes(program);
    for m in program.methods.iter().filter(|m| m.name != "constructor") {
        check_if_results(&m.body, &m.name, &program.properties, &called)?;
    }
    Ok(())
}

/// Whether one of the bindings itself, not one nested in it, writes `prop`.
fn writes(bindings: &[ANFBinding], prop: &str) -> bool {
    bindings.iter().any(|b| matches!(&b.value, ANFValue::UpdateProp { name, .. } if name == prop))
}

/// Returns every write the bindings make, in program order (the property, and its
/// `CalledWrites` value when a called method makes it), and checks each `if` in them.
fn check_if_results<'a>(
    bindings: &'a [ANFBinding],
    method: &str,
    props: &'a [ANFProperty],
    called: &CalledWrites<'a>,
) -> Result<Vec<(&'a str, Option<bool>)>, String> {
    let mut written: Vec<(&str, Option<bool>)> = Vec::new();
    for b in bindings {
        match &b.value {
            ANFValue::UpdateProp { name, .. } => written.push((name, None)),
            ANFValue::MethodCall { method: callee, .. } => {
                if let Some(callee) = called.get(callee.as_str()) {
                    written.extend(props.iter().filter_map(|p| callee.get(p.name.as_str()).map(|k| (p.name.as_str(), Some(*k)))));
                }
            }
            ANFValue::Loop { body, .. } => written.extend(check_if_results(body, method, props, called)?),
            ANFValue::If { then, else_branch, results, .. } => {
                let mut in_arms = check_if_results(then, method, props, called)?;
                in_arms.extend(check_if_results(else_branch, method, props, called)?);
                let kept = |(p, in_place): &&(&str, Option<bool>)| match results.is_empty() {
                    false => results.iter().any(|r| r == p),
                    true => else_branch.is_empty() || in_place.unwrap_or_else(|| writes(then, p) && writes(else_branch, p)),
                };
                if let Some((lost, _)) = in_arms.iter().find(|w| !kept(w)) {
                    return Err(if_results_message(method, &b.name, lost));
                }
                written.extend(in_arms);
            }
            _ => {}
        }
    }
    Ok(written)
}

pub fn method_call_object_message(method: &str, binding: &str, object: &str) -> String {
    format!(
        "IR validation: method '{}': method_call '{}' has object '{}', which is not bound to @this only; \
         stack lowering drops the value of that name before the call",
        method, binding, object
    )
}

/// S4 (F-0987): a method_call's object must be bound to `@this`, and to nothing
/// else, in its method. The object has no runtime value, so lowering drops the slot
/// of that name before it inlines the call. A value of that name was dropped, and a
/// later read then found an older one. A private method that does not bind the name
/// dropped its caller's value. An object that names nothing in the whole program
/// matches no slot and still compiles (F-0159, F-0164), unless it is empty or starts
/// with `_`, as unnamed and implicit slots do. The constructor is exempt.
/// One value of the name is allowed: a binding in the other arm of an `if` around the
/// call, when the call is the first one after an `@this` load in its own block. The
/// frontends number both arms from the same temporary, and the drop then takes that load.
/// Run again on the optimized program, which has bindings the EC optimizer named.
pub fn assert_ir_method_call_objects(program: &ANFProgram) -> Result<(), String> {
    let mut taken: HashSet<&str> = program.properties.iter().map(|p| p.name.as_str()).collect();
    let mut offenders = Vec::new();
    for m in program.methods.iter().filter(|m| m.name != "constructor") {
        offenders.extend(method_call_offenders(m, &mut taken));
    }
    for (method, name, object) in offenders {
        if taken.contains(object) || object.is_empty() || object.starts_with('_') {
            return Err(method_call_object_message(method, name, object));
        }
    }
    Ok(())
}

/// Adds the method's names to `taken`; returns its calls whose object is not `@this` only.
fn method_call_offenders<'a>(m: &'a ANFMethod, taken: &mut HashSet<&'a str>) -> Vec<(&'a str, &'a str, &'a str)> {
    struct Call<'a> {
        name: &'a str,
        object: &'a str,
        arms: Vec<i64>,
        own_load: bool,
    }
    #[derive(Default)]
    struct Names<'a> {
        /// Where each value is bound: n / -n for the then / else arm of the n-th `if`.
        values: HashMap<&'a str, Vec<Vec<i64>>>,
        this_refs: HashSet<&'a str>,
        calls: Vec<Call<'a>>,
        ifs: i64,
    }
    fn walk<'a>(bindings: &'a [ANFBinding], arms: &[i64], out: &mut Names<'a>) {
        let mut loads: HashSet<&str> = HashSet::new(); // `@this` loads of this block that no call used yet
        for b in bindings {
            match &b.value {
                ANFValue::LoadConst { value } if value.as_str() == Some("@this") => {
                    out.this_refs.insert(&b.name);
                    loads.insert(&b.name);
                    continue;
                }
                ANFValue::MethodCall { object, .. } => {
                    let own_load = loads.remove(object.as_str());
                    out.calls.push(Call { name: &b.name, object, arms: arms.to_vec(), own_load });
                }
                ANFValue::If { then, else_branch, results, .. } => {
                    out.ifs += 1;
                    let arm = out.ifs;
                    for r in results {
                        out.values.entry(r).or_default().push(arms.to_vec());
                    }
                    walk(then, &[arms, &[arm]].concat(), out);
                    walk(else_branch, &[arms, &[-arm]].concat(), out);
                }
                ANFValue::Loop { body, iter_var, .. } => {
                    out.values.entry(iter_var).or_default().push(arms.to_vec());
                    walk(body, arms, out);
                }
                _ => {}
            }
            out.values.entry(&b.name).or_default().push(arms.to_vec());
            loads.remove(b.name.as_str());
        }
    }
    let mut names = Names::default();
    for p in &m.params {
        names.values.entry(&p.name).or_default().push(Vec::new());
    }
    walk(&m.body, &[], &mut names);
    taken.extend(names.values.keys().chain(names.this_refs.iter()));
    let ok = |c: &Call| {
        let elsewhere = |at: &Vec<i64>| c.own_load && at.iter().any(|a| c.arms.contains(&-a));
        names.this_refs.contains(c.object) && names.values.get(c.object).map_or(true, |v| v.iter().all(elsewhere))
    };
    names.calls.iter().filter(|c| !ok(c)).map(|c| (m.name.as_str(), c.name, c.object)).collect()
}

/// S3, S2 (per-path def-before-use), then S4, methods in program order; the first
/// refusal wins. Run after every other IR rule, before stack lowering.
pub fn assert_ir_ref_scope(program: &ANFProgram) -> Result<(), String> {
    assert_ir_helper_param_names(program)?;
    for m in &program.methods {
        let seed: HashSet<&str> = m.params.iter().map(|p| p.name.as_str()).collect();
        check_block(&m.body, &seed, &m.name)?;
    }
    assert_ir_method_call_objects(program)
}
