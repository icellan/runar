//! N-101: `--ir` input skips the frontend, so a program labelled (or, per
//! N-087, inferred) StatefulSmartContract could omit or fake the scaffolding
//! ANF lowering injects into every public method and compile to an
//! anyone-can-spend script: F-107's attack body compiled to `76767b8777`. For
//! each public method this re-derives what the frontend would inject (the
//! TypeScript reference is packages/runar-compiler/src/passes/stateful-scaffold.ts):
//!
//! - prologue: `assert(checkPreimage(txPreimage))`, the sighash-type assert
//!   and, when the contract has mutable properties, `deserialize_state`;
//! - user code: free;
//! - continuation, when the method mutates state or declares outputs: the
//!   `_newAmount` floor (single-output form), the change output and the
//!   hashOutputs comparison over every output in order;
//!
//! and refuses the program, with the diagnostics all seven tiers share
//! (conformance/negatives/ir-stateful-scaffold-cases.json), when (1) the
//! auto-injected parameters, (2) the prologue or (3) the continuation differ,
//! or (4) a scaffolding binding, or an output the continuation commits to, is
//! bound more than once or shares a property or parameter name, or (5) a name
//! the method or a private method it reaches uses can take or drop one of those
//! values.

use std::collections::{HashMap, HashSet};

use crate::frontend::continuation_binding::TWIN_BINDING_FIELD;
use crate::ir::{parse_const_value, ANFBinding, ANFMethod, ANFProgram, ANFValue, ConstValue};

const SIGHASH_DEFAULT: i64 = 0x41;

struct Emitter<'a> {
    taken: &'a HashSet<String>,
    next: &'a std::cell::Cell<usize>,
    out: Vec<ANFBinding>,
}

impl<'a> Emitter<'a> {
    fn new(taken: &'a HashSet<String>, next: &'a std::cell::Cell<usize>) -> Self {
        Emitter { taken, next, out: Vec::new() }
    }
    fn emit(&mut self, value: ANFValue) -> String {
        let name = loop {
            let n = format!("$scaffold{}", self.next.get());
            self.next.set(self.next.get() + 1);
            if !self.taken.contains(&n) {
                break n;
            }
        };
        self.out.push(ANFBinding { name: name.clone(), value, source_loc: None });
        name
    }
    fn sub(&self) -> Emitter<'a> {
        Emitter::new(self.taken, self.next)
    }
}

fn load_param(name: &str) -> ANFValue {
    ANFValue::LoadParam { name: name.to_string() }
}
fn call(func: &str, args: &[&str]) -> ANFValue {
    ANFValue::Call { func: func.to_string(), args: args.iter().map(|a| a.to_string()).collect() }
}
fn bin_op(op: &str, left: &str, right: &str, result_type: Option<&str>) -> ANFValue {
    ANFValue::BinOp {
        op: op.to_string(),
        left: left.to_string(),
        right: right.to_string(),
        result_type: result_type.map(|s| s.to_string()),
    }
}
fn assert(value: &str, auto: bool) -> ANFValue {
    ANFValue::Assert { value: value.to_string(), is_auto_injected_state_check: auto }
}

fn prologue(e: &mut Emitter, sighash_mode: i64, has_mutable_state: bool) {
    let pre = e.emit(load_param("txPreimage"));
    let flag = if sighash_mode == SIGHASH_DEFAULT { None } else { Some(sighash_mode) };
    let check = e.emit(ANFValue::CheckPreimage { preimage: pre, sighash_flag: flag, binding_variant: None });
    e.emit(assert(&check, false));
    let p2 = e.emit(load_param("txPreimage"));
    let typ = e.emit(call("extractSigHashType", &[&p2]));
    let want = e.emit(ANFValue::LoadConst { value: serde_json::Value::from(sighash_mode) });
    let ok = e.emit(bin_op("===", &typ, &want, None));
    e.emit(assert(&ok, false));
    if has_mutable_state {
        let p3 = e.emit(load_param("txPreimage"));
        e.emit(ANFValue::DeserializeState { preimage: p3 });
    }
}

/// D25: `sha256(extractOutpoint(txPreimage))` (stateful-scaffold.ts `emitOutpointBinding`).
fn outpoint_binding(e: &mut Emitter) -> String {
    let p = e.emit(load_param("txPreimage"));
    let o = e.emit(call("extractOutpoint", &[&p]));
    e.emit(call("sha256", &[&o]))
}

fn continuation(
    e: &mut Emitter,
    needs_change: bool,
    includes_change: bool,
    state_refs: &[String],
    data_refs: &[String],
    binds_outpoint: bool,
) {
    if !needs_change {
        return;
    }
    if state_refs.is_empty() {
        let p = e.emit(load_param("txPreimage"));
        let input = e.emit(call("extractAmount", &[&p]));
        let na = e.emit(load_param("_newAmount"));
        let ok = e.emit(bin_op(">=", &na, &input, None));
        e.emit(assert(&ok, false));
    }
    // N-038: no change segment under a SIGHASH_SINGLE base.
    let change = if includes_change {
        let pkh = e.emit(load_param("_changePKH"));
        let amt = e.emit(load_param("_changeAmount"));
        let zero = e.emit(ANFValue::LoadConst { value: serde_json::Value::from(0) });
        let non_zero = e.emit(bin_op("!==", &amt, &zero, None));
        let mut then_e = e.sub();
        then_e.emit(call("buildChangeOutput", &[&pkh, &amt]));
        let mut else_e = e.sub();
        else_e.emit(ANFValue::LoadConst { value: serde_json::Value::from("") });
        let (then, else_branch) = (then_e.out, else_e.out);
        Some(e.emit(ANFValue::If { cond: non_zero, then, else_branch, results: Vec::new() }))
    } else {
        None
    };

    let mut acc = if let Some((first, more)) = state_refs.split_first() {
        let mut acc = first.clone();
        for r in more {
            acc = e.emit(call("cat", &[&acc, r]));
        }
        acc
    } else {
        // D25: a 'bind' contract records the spent outpoint first.
        if binds_outpoint {
            let b = outpoint_binding(e);
            e.emit(ANFValue::UpdateProp { name: TWIN_BINDING_FIELD.to_string(), value: b });
        }
        let script = e.emit(ANFValue::GetStateScript {});
        let p = e.emit(load_param("txPreimage"));
        let na = e.emit(load_param("_newAmount"));
        e.emit(call("computeStateOutput", &[&p, &script, &na]))
    };
    for r in data_refs {
        acc = e.emit(call("cat", &[&acc, r]));
    }
    if let Some(change) = change {
        acc = e.emit(call("cat", &[&acc, &change]));
    }
    let hash = e.emit(call("hash256", &[&acc]));
    let p = e.emit(load_param("txPreimage"));
    let out_hash = e.emit(call("extractOutputHash", &[&p]));
    let eq = e.emit(bin_op("===", &hash, &out_hash, Some("bytes")));
    e.emit(assert(&eq, true));
}

fn nested(v: &ANFValue) -> Vec<&Vec<ANFBinding>> {
    match v {
        ANFValue::If { then, else_branch, .. } => vec![then, else_branch],
        ANFValue::Loop { body, .. } => vec![body],
        _ => Vec::new(),
    }
}

fn is_state_output(v: &ANFValue) -> bool {
    matches!(v, ANFValue::AddOutput { .. } | ANFValue::AddRawOutput { .. })
}
fn is_data_output(v: &ANFValue) -> bool {
    matches!(v, ANFValue::AddDataOutput { .. })
}

fn contains(bindings: &[ANFBinding], pred: fn(&ANFValue) -> bool) -> bool {
    bindings.iter().any(|b| pred(&b.value) || nested(&b.value).into_iter().any(|n| contains(n, pred)))
}

/// F-0987: the kind of the first output intrinsic inside a loop body, at any
/// depth. The continuation commits to top-level and if-arm outputs only, so
/// this is the source validator's R-127 rule, re-derived for `--ir`. (An output
/// reached through a `method_call` is refused by stack lowering.)
fn loop_body_output(bindings: &[ANFBinding], in_loop: bool) -> Option<&'static str> {
    for b in bindings {
        if in_loop {
            match &b.value {
                ANFValue::AddOutput { .. } => return Some("add_output"),
                ANFValue::AddRawOutput { .. } => return Some("add_raw_output"),
                ANFValue::AddDataOutput { .. } => return Some("add_data_output"),
                _ => {}
            }
        }
        let inside = in_loop || matches!(b.value, ANFValue::Loop { .. });
        for n in nested(&b.value) {
            if let Some(kind) = loop_body_output(n, inside) {
                return Some(kind);
            }
        }
    }
    None
}

/// F-0987 sibling: the first `if` arm, at any depth, whose value does not commit to its
/// outputs. The continuation commits to an output-carrying `if` through the value
/// of the arm that ran, so ANF lowering ends each arm with the left-to-right cat of
/// its outputs (state, then data; a nested output-carrying `if` counts once), or
/// with empty bytes when it has none. Any other last binding leaves an output
/// uncommitted. A name in that chain must be bound once in the arm and must not be
/// a property, a parameter or any name made before the arm: a reader of that name
/// would otherwise take the output in its place. Names made inside an earlier `if`
/// or loop count, because lowering can leave their slots (`results`, loop bodies).
/// Returns (arm, `if` name).
fn uncommitted_arm<'a>(bindings: &'a [ANFBinding], in_scope: &HashSet<&'a str>) -> Option<(&'static str, &'a str)> {
    let mut taken = in_scope.clone();
    for b in bindings {
        if let ANFValue::If { then, else_branch, .. } = &b.value {
            if holds(b, is_state_output) || holds(b, is_data_output) {
                if !arm_commits_its_outputs(then, &taken) {
                    return Some(("then", &b.name));
                }
                if !arm_commits_its_outputs(else_branch, &taken) {
                    return Some(("else", &b.name));
                }
            }
        }
        for n in nested(&b.value) {
            if let Some(hit) = uncommitted_arm(n, &taken) {
                return Some(hit);
            }
        }
        insert_names(b, &mut taken);
    }
    None
}

fn holds(b: &ANFBinding, pred: fn(&ANFValue) -> bool) -> bool {
    contains(std::slice::from_ref(b), pred)
}

fn arm_commits_its_outputs(arm: &[ANFBinding], taken: &HashSet<&str>) -> bool {
    let mut outputs: Vec<&ANFBinding> = arm.iter().filter(|b| holds(b, is_state_output)).collect();
    outputs.extend(arm.iter().filter(|b| holds(b, is_data_output) && !holds(b, is_state_output)));
    let last = match arm.last() {
        Some(b) => b,
        None => return false,
    };
    if outputs.is_empty() {
        return matches!(&last.value, ANFValue::LoadConst { value } if value.as_str() == Some(""));
    }
    let chain = &arm[arm.len() - (outputs.len() - 1)..];
    let mut acc = &outputs[0].name;
    for (c, o) in chain.iter().zip(&outputs[1..]) {
        match &c.value {
            ANFValue::Call { func, args } if func == "cat" && args.len() == 2 && args[0] == *acc && args[1] == o.name => {}
            _ => return false,
        }
        acc = &c.name;
    }
    if last.name != *acc {
        return false;
    }
    let mut counts: HashMap<String, usize> = HashMap::new();
    collect_names(arm, &mut counts);
    outputs.into_iter().chain(chain).all(|b| {
        let mut inner: HashMap<String, usize> = HashMap::new();
        for n in nested(&b.value) {
            collect_names(n, &mut inner);
        }
        counts.get(&b.name).copied().unwrap_or(0) - inner.get(&b.name).copied().unwrap_or(0) == 1
            && !taken.contains(b.name.as_str())
    })
}

/// The frontend's side-effect summary, read off the IR (update_prop is a state
/// mutation, add_output / add_raw_output a state output, add_data_output a
/// data output) at any depth and through method_calls to private methods.
/// (needs_change, includes_change, needs_new_amount) — `includes_change` reads
/// the method's own `sigHashType` (N-038).
pub(crate) fn shape(program: &ANFProgram, method: &ANFMethod) -> (bool, bool, bool) {
    let privates: HashMap<&str, &ANFMethod> = program
        .methods
        .iter()
        .filter(|m| !m.is_public && m.name != "constructor")
        .map(|m| (m.name.as_str(), m))
        .collect();
    let (mut mutates, mut state_out, mut data_out) = (false, false, false);
    let mut visited: HashSet<String> = HashSet::new();
    let mut stack: Vec<&Vec<ANFBinding>> = vec![&method.body];
    while let Some(bindings) = stack.pop() {
        for b in bindings {
            match &b.value {
                ANFValue::UpdateProp { .. } => mutates = true,
                v if is_state_output(v) => state_out = true,
                v if is_data_output(v) => data_out = true,
                ANFValue::MethodCall { method: name, .. } => {
                    if let Some(t) = privates.get(name.as_str()) {
                        if visited.insert(t.name.clone()) {
                            stack.push(&t.body);
                        }
                    }
                }
                _ => {}
            }
            stack.extend(nested(&b.value));
        }
    }
    let needs_change = mutates || state_out || data_out;
    let includes_change = crate::frontend::side_effect_summary::includes_change_output(
        needs_change,
        method.sighash_type.unwrap_or(crate::frontend::sighash_directive::SIGHASH_DEFAULT),
    );
    (needs_change, includes_change, (mutates || data_out) && !state_out)
}

fn describe(v: &ANFValue) -> String {
    match v {
        ANFValue::LoadParam { name } => format!("load_param {}", name),
        ANFValue::LoadConst { value } => match parse_const_value(value) {
            Some(ConstValue::Str(s)) => format!("load_const {}", serde_json::Value::String(s)),
            Some(ConstValue::Int(i)) => format!("load_const {}", i),
            _ => "load_const".to_string(),
        },
        ANFValue::Call { func, .. } => format!("call {}", func),
        ANFValue::BinOp { op, .. } => format!("bin_op {}", op),
        ANFValue::CheckPreimage { .. } => "check_preimage".to_string(),
        ANFValue::Assert { .. } => "assert".to_string(),
        ANFValue::DeserializeState { .. } => "deserialize_state".to_string(),
        ANFValue::GetStateScript {} => "get_state_script".to_string(),
        ANFValue::UpdateProp { .. } => "update_prop".to_string(),
        ANFValue::If { .. } => "if".to_string(),
        _ => "binding".to_string(),
    }
}

#[derive(Default)]
struct Matcher {
    map: HashMap<String, String>,
    mapped: HashSet<String>,
}

fn same_const(e: &serde_json::Value, a: &serde_json::Value) -> bool {
    match (parse_const_value(e), parse_const_value(a)) {
        (Some(ConstValue::Int(x)), Some(ConstValue::Int(y))) => x == y,
        (Some(ConstValue::Str(x)), Some(ConstValue::Str(y))) => x == y,
        _ => false,
    }
}

impl Matcher {
    fn r(&self, e: &str, a: &str) -> bool {
        match self.map.get(e) {
            Some(m) => m == a,
            None => e == a,
        }
    }

    fn binding(&mut self, exp: &ANFBinding, act: &ANFBinding) -> bool {
        let ok = match (&exp.value, &act.value) {
            (ANFValue::LoadParam { name: e }, ANFValue::LoadParam { name: a }) => e == a,
            (ANFValue::LoadConst { value: e }, ANFValue::LoadConst { value: a }) => same_const(e, a),
            (
                // bindingVariant is not compared (ports #170): a per-method author
                // choice the loader validates, not scaffolding.
                ANFValue::CheckPreimage { preimage: ep, sighash_flag: ef, .. },
                ANFValue::CheckPreimage { preimage: ap, sighash_flag: af, .. },
            ) => self.r(ep, ap) && ef.unwrap_or(SIGHASH_DEFAULT) == af.unwrap_or(SIGHASH_DEFAULT),
            (ANFValue::Assert { value: e, .. }, ANFValue::Assert { value: a, .. }) => self.r(e, a),
            (ANFValue::Call { func: ef, args: ea }, ANFValue::Call { func: af, args: aa }) => {
                ef == af && ea.len() == aa.len() && ea.iter().zip(aa).all(|(e, a)| self.r(e, a))
            }
            (
                ANFValue::BinOp { op: eo, left: el, right: er, result_type: et },
                ANFValue::BinOp { op: ao, left: al, right: ar, result_type: at },
            ) => {
                // An empty result_type reads as absent, as in the other tiers.
                let norm = |t: &Option<String>| t.as_deref().filter(|s| !s.is_empty()).map(str::to_string);
                eo == ao && self.r(el, al) && self.r(er, ar) && norm(et) == norm(at)
            }
            (ANFValue::DeserializeState { preimage: e }, ANFValue::DeserializeState { preimage: a }) => self.r(e, a),
            (ANFValue::UpdateProp { name: en, value: ev }, ANFValue::UpdateProp { name: an, value: av }) => {
                en == an && self.r(ev, av)
            }
            (ANFValue::GetStateScript {}, ANFValue::GetStateScript {}) => true,
            (
                ANFValue::If { cond: ec, then: et, else_branch: ee, .. },
                ANFValue::If { cond: ac, then: at, else_branch: ae, results },
            ) => {
                self.r(ec, ac) && results.is_empty() && self.sequence(et, at).is_none() && self.sequence(ee, ae).is_none()
            }
            _ => false,
        };
        if !ok || self.mapped.contains(&act.name) {
            return false;
        }
        self.map.insert(exp.name.clone(), act.name.clone());
        self.mapped.insert(act.name.clone());
        true
    }

    /// Index of the first binding that differs (a missing one included).
    fn sequence(&mut self, exp: &[ANFBinding], act: &[ANFBinding]) -> Option<usize> {
        for (i, e) in exp.iter().enumerate() {
            match act.get(i) {
                Some(a) if self.binding(e, a) => {}
                _ => return Some(i),
            }
        }
        if act.len() == exp.len() {
            None
        } else {
            Some(exp.len())
        }
    }
}

fn collect_names(bindings: &[ANFBinding], counts: &mut HashMap<String, usize>) {
    for b in bindings {
        *counts.entry(b.name.clone()).or_default() += 1;
        match &b.value {
            ANFValue::If { results, .. } => {
                for r in results {
                    *counts.entry(r.clone()).or_default() += 1;
                }
            }
            ANFValue::Loop { iter_var, .. } if !iter_var.is_empty() => {
                *counts.entry(iter_var.clone()).or_default() += 1;
            }
            _ => {}
        }
        for n in nested(&b.value) {
            collect_names(n, counts);
        }
    }
}

/// Every name `b` makes: itself, its `if` results, its loop variable and what
/// its nested bodies make.
fn insert_names<'a>(b: &'a ANFBinding, names: &mut HashSet<&'a str>) {
    names.insert(&b.name);
    match &b.value {
        ANFValue::If { results, .. } => names.extend(results.iter().map(String::as_str)),
        ANFValue::Loop { iter_var, .. } => {
            names.insert(iter_var);
        }
        _ => {}
    }
    for inner in nested(&b.value).into_iter().flatten() {
        insert_names(inner, names);
    }
}

/// The private methods `method` reaches through method_calls, each once, in call order.
fn reached_methods<'a>(program: &'a ANFProgram, method: &'a ANFMethod) -> Vec<&'a ANFMethod> {
    fn walk<'a>(program: &'a ANFProgram, bindings: &'a [ANFBinding], reached: &mut Vec<&'a ANFMethod>) {
        for b in bindings {
            if let ANFValue::MethodCall { method: name, .. } = &b.value {
                let target = program.methods.iter().find(|m| !m.is_public && m.name != "constructor" && m.name == *name);
                if let Some(t) = target {
                    if !reached.iter().any(|r| r.name == t.name) {
                        reached.push(t);
                        walk(program, &t.body, reached);
                    }
                }
            }
            for n in nested(&b.value) {
                walk(program, n, reached);
            }
        }
    }
    let mut reached = Vec::new();
    walk(program, &method.body, &mut reached);
    reached
}

/// Every output, and every binding that concatenates the outputs of an if arm.
fn collect_output_names<'a>(bindings: &'a [ANFBinding], in_arm: bool, names: &mut Vec<&'a str>) {
    let outputs: Vec<&ANFBinding> =
        bindings.iter().filter(|b| holds(b, is_state_output) || holds(b, is_data_output)).collect();
    names.extend(outputs.iter().map(|b| b.name.as_str()));
    if in_arm && outputs.len() > 1 {
        names.extend(bindings[bindings.len() - (outputs.len() - 1)..].iter().map(|b| b.name.as_str()));
    }
    for b in bindings {
        for n in nested(&b.value) {
            collect_output_names(n, matches!(b.value, ANFValue::If { .. }), names);
        }
    }
}

/// F-0987: the first place, in the method or a private method it reaches, that
/// could make stack lowering take another value for a committed one, or drop it.
/// Lowering finds every value by name on one stack, and inlines private methods
/// onto it. So a committed name must be plain (a hidden caller slot is called
/// `<name>#...`, an implicit one starts with `_`), and no parameter, loop
/// variable, `if` result or load_param / load_prop may use it. A method_call
/// drops the slot its object names, so that object must be an `@this` binding.
/// A private method's own bindings may share a committed name, as the frontends'
/// `t<N>` do: lowering hides the caller's slot during the call (X-0004).
fn slot_capture_problem(method: &ANFMethod, reached: &[&ANFMethod], committed: &[&str]) -> Option<String> {
    for n in committed {
        let plain = n.starts_with(|c: char| c.is_ascii_alphabetic())
            && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !plain {
            return Some(format!(
                "commits to '{}', a name that is not a letter followed by letters, digits or underscores",
                n
            ));
        }
    }
    let uses = |m: &ANFMethod, what: &str, name: &str| -> Option<String> {
        let base = name.split('#').next().unwrap_or("");
        committed.contains(&base).then(|| {
            format!(
                "uses '{}' as {} in '{}', but an output or an injected binding has that name: values are found by name, so one could stand in for the other",
                name, what, m.name
            )
        })
    };
    fn classify<'a>(bindings: &'a [ANFBinding], values: &mut HashSet<&'a str>, this_refs: &mut HashSet<&'a str>) {
        for b in bindings {
            match &b.value {
                ANFValue::LoadConst { value } if value.as_str() == Some("@this") => {
                    this_refs.insert(&b.name);
                    continue;
                }
                ANFValue::If { results, .. } => values.extend(results.iter().map(String::as_str)),
                ANFValue::Loop { iter_var, .. } => {
                    values.insert(iter_var);
                }
                _ => {}
            }
            values.insert(&b.name);
            for n in nested(&b.value) {
                classify(n, values, this_refs);
            }
        }
    }
    fn walk(
        m: &ANFMethod,
        bindings: &[ANFBinding],
        uses: &dyn Fn(&ANFMethod, &str, &str) -> Option<String>,
        is_this: &dyn Fn(&str) -> bool,
    ) -> Option<String> {
        for b in bindings {
            let hit = match &b.value {
                ANFValue::Loop { iter_var, .. } => uses(m, "a loop variable", iter_var),
                ANFValue::If { results, .. } => results.iter().find_map(|r| uses(m, "an if result", r)),
                ANFValue::LoadParam { name, .. } => uses(m, "a load_param name", name),
                ANFValue::LoadProp { name, .. } => uses(m, "a load_prop name", name),
                ANFValue::MethodCall { object, .. } if !is_this(object) => Some(format!(
                    "has a method_call in '{}' on object '{}', which is not bound to @this only: the call drops the value of that name",
                    m.name, object
                )),
                _ => None,
            };
            if hit.is_some() {
                return hit;
            }
            for n in nested(&b.value) {
                let hit = walk(m, n, uses, is_this);
                if hit.is_some() {
                    return hit;
                }
            }
        }
        None
    }
    for m in std::iter::once(method).chain(reached.iter().copied()) {
        if let Some(hit) = m.params.iter().find_map(|p| uses(m, "a parameter", &p.name)) {
            return Some(hit);
        }
        let mut values: HashSet<&str> = m.params.iter().map(|p| p.name.as_str()).collect();
        let mut this_refs: HashSet<&str> = HashSet::new();
        classify(&m.body, &mut values, &mut this_refs);
        let hit = walk(m, &m.body, &uses, &|o| this_refs.contains(o) && !values.contains(o));
        if hit.is_some() {
            return hit;
        }
    }
    None
}

fn scaffold_error(method: &str, detail: String) -> String {
    format!(
        "IR validation: stateful method '{}' does not carry the scaffolding StatefulSmartContract lowering injects: {}",
        method, detail
    )
}

pub(crate) fn check_ir_stateful_scaffolding(program: &ANFProgram) -> Result<(), String> {
    let has_mutable = program.properties.iter().any(|p| !p.readonly);
    let props: HashSet<&str> = program.properties.iter().map(|p| p.name.as_str()).collect();
    let binds_outpoint = props.contains(TWIN_BINDING_FIELD);

    for m in &program.methods {
        if !m.is_public || m.name == "constructor" {
            continue;
        }
        // (0) F-0987: no output the continuation cannot commit to.
        if let Some(kind) = loop_body_output(&m.body, false) {
            return Err(format!(
                "IR validation: stateful method '{}' declares {} inside a loop body: a loop body lowers into its own scope, so the state continuation never commits to that output",
                m.name, kind
            ));
        }
        let mut in_scope = props.clone();
        in_scope.extend(m.params.iter().map(|p| p.name.as_str()));
        if let Some((arm, name)) = uncommitted_arm(&m.body, &in_scope) {
            return Err(format!(
                "IR validation: stateful method '{}' declares outputs in an if arm whose value does not commit to them: the {} arm of '{}' must end with the concatenation of its outputs (state outputs, then data outputs), or with empty bytes when it declares none; each name in that chain must be bound once, and be used by no property, parameter or earlier binding",
                m.name, arm, name
            ));
        }
        let (needs_change, includes_change, needs_new_amount) = shape(program, m);

        // (1) the parameters, contiguous and once each.
        let mut required: Vec<(&str, &str)> = Vec::new();
        if includes_change {
            required.push(("_changePKH", "Ripemd160"));
            required.push(("_changeAmount", "bigint"));
        }
        if needs_new_amount {
            required.push(("_newAmount", "bigint"));
        }
        required.push(("txPreimage", "SigHashPreimage"));
        let start = m.params.iter().position(|p| p.name == required[0].0);
        let params_ok = match start {
            None => false,
            Some(s) => required.iter().enumerate().all(|(i, (n, t))| {
                m.params.get(s + i).map_or(false, |p| p.name == *n && p.param_type == *t)
                    && m.params.iter().filter(|p| p.name == *n).count() == 1
            }),
        };
        if !params_ok {
            let list: Vec<String> = required.iter().map(|(n, t)| format!("{}: {}", n, t)).collect();
            return Err(format!(
                "IR validation: stateful method '{}' must declare the auto-injected parameters ({}) contiguously and once each, as StatefulSmartContract lowering does",
                m.name,
                list.join(", ")
            ));
        }

        let mut counts: HashMap<String, usize> = HashMap::new();
        collect_names(&m.body, &mut counts);
        let taken: HashSet<String> = counts.keys().cloned().collect();
        let next = std::cell::Cell::new(0usize);
        let mut matcher = Matcher::default();

        // (2) the prologue.
        let mut pro = Emitter::new(&taken, &next);
        prologue(&mut pro, m.sighash_type.unwrap_or(SIGHASH_DEFAULT), has_mutable);
        let head = &m.body[..pro.out.len().min(m.body.len())];
        if let Some(i) = matcher.sequence(&pro.out, head) {
            return Err(scaffold_error(&m.name, format!("prologue binding {} must be {}", i, describe(&pro.out[i].value))));
        }

        // (3) the continuation, over the outputs the method's own top-level
        // bindings declare (an `if` counts once, as a state output when either
        // arm holds one, else as a data output), in order.
        let rest = &m.body[pro.out.len()..];
        let mut state_out: Vec<&ANFBinding> = Vec::new();
        let mut data_out: Vec<&ANFBinding> = Vec::new();
        for b in rest {
            if is_state_output(&b.value) {
                state_out.push(b);
            } else if is_data_output(&b.value) {
                data_out.push(b);
            } else if let ANFValue::If { .. } = &b.value {
                if nested(&b.value).into_iter().any(|n| contains(n, is_state_output)) {
                    state_out.push(b);
                } else if nested(&b.value).into_iter().any(|n| contains(n, is_data_output)) {
                    data_out.push(b);
                }
            }
        }
        let state_refs: Vec<String> = state_out.iter().map(|b| b.name.clone()).collect();
        let data_refs: Vec<String> = data_out.iter().map(|b| b.name.clone()).collect();
        let mut tail = Emitter::new(&taken, &next);
        continuation(&mut tail, needs_change, includes_change, &state_refs, &data_refs, binds_outpoint);
        let offset = rest.len() as isize - tail.out.len() as isize;
        for (i, e) in tail.out.iter().enumerate() {
            let idx = offset + i as isize;
            let ok = idx >= 0 && matcher.binding(e, &rest[idx as usize]);
            if !ok {
                return Err(scaffold_error(&m.name, format!("continuation binding {} must be {}", i, describe(&e.value))));
            }
        }

        // (4) unique, unshadowed names for what the scaffolding binds or
        // commits to. A binding's own arms may reuse its name (an
        // output-carrying `if` is named after its arm's last binding).
        let params: HashSet<&str> = m.params.iter().map(|p| p.name.as_str()).collect();
        let mut checked: Vec<&ANFBinding> = Vec::new();
        fn preorder<'b>(bs: &'b [ANFBinding], out: &mut Vec<&'b ANFBinding>) {
            for b in bs {
                out.push(b);
                for n in nested(&b.value) {
                    preorder(n, out);
                }
            }
        }
        preorder(head, &mut checked);
        if offset >= 0 {
            preorder(&rest[offset as usize..], &mut checked);
        }
        checked.extend(state_out.iter().copied());
        checked.extend(data_out.iter().copied());
        for b in &checked {
            let mut inner: HashMap<String, usize> = HashMap::new();
            for n in nested(&b.value) {
                collect_names(n, &mut inner);
            }
            let outside = counts.get(&b.name).copied().unwrap_or(0) - inner.get(&b.name).copied().unwrap_or(0);
            if outside != 1 || props.contains(b.name.as_str()) || params.contains(b.name.as_str()) {
                return Err(format!(
                    "IR validation: stateful method '{}' must bind '{}' exactly once, under a name no property or parameter uses: the injected scaffolding binds it or the continuation commits to it",
                    m.name, b.name
                ));
            }
        }

        // (5) nothing else the method lowers can take or drop those values.
        let mut committed: Vec<&str> = checked.iter().map(|b| b.name.as_str()).collect();
        collect_output_names(&m.body, false, &mut committed);
        if let Some(problem) = slot_capture_problem(m, &reached_methods(program, m), &committed) {
            return Err(format!("IR validation: stateful method '{}' {}", m.name, problem));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// D25: the --ir check of the contract-level continuation binding
// ---------------------------------------------------------------------------

/// D25: the shared --ir diagnostic for a continuation that is not bound to its input.
pub(crate) fn ir_unbound_continuation_message(detail: &str) -> String {
    format!(
        "IR validation: StatefulSmartContract continuation is not bound to its input (twin-input theft): {}",
        detail
    )
}

/// D25: an `--ir` program must carry the binding the frontend would give it
/// (frontend/continuation_binding.rs). Without the hidden `_spentOutpointHash`
/// field, a program with an auto-continuation method must commit every
/// continuation under a SINGLE base, from auto-continuation methods only. With
/// the field, it must be the LAST property, mutable, `Sha256`, zero at deploy,
/// and every `add_output` must carry `sha256(extractOutpoint(txPreimage))` as
/// its last state value (the auto-continuation's write is checked by N-101).
/// Mirrors stateful-scaffold.ts `assertIrContinuationBinding`.
pub(crate) fn check_ir_continuation_binding(program: &ANFProgram) -> Result<(), String> {
    let binds_outpoint = program.properties.iter().any(|p| p.name == TWIN_BINDING_FIELD);
    if binds_outpoint {
        let zero = "00".repeat(32);
        let field = program.properties.last().expect("non-empty: holds the binding field");
        let init_ok = field.initial_value.as_ref().and_then(|v| v.as_str()) == Some(zero.as_str());
        if field.name != TWIN_BINDING_FIELD || field.readonly || field.prop_type != "Sha256" || !init_ok {
            return Err(ir_unbound_continuation_message(&format!(
                "'{}' must be the last property, mutable, of type Sha256, with initial value 32 zero bytes",
                TWIN_BINDING_FIELD
            )));
        }
        for m in &program.methods {
            let mut by_name: HashMap<&str, &ANFValue> = HashMap::new();
            fn index<'b>(bs: &'b [ANFBinding], by_name: &mut HashMap<&'b str, &'b ANFValue>) {
                for b in bs {
                    by_name.insert(b.name.as_str(), &b.value);
                    for n in nested(&b.value) {
                        index(n, by_name);
                    }
                }
            }
            index(&m.body, &mut by_name);
            let unary_call = |r: Option<&str>, func: &str| -> Option<String> {
                match r.and_then(|r| by_name.get(r)) {
                    Some(ANFValue::Call { func: f, args }) if f == func && args.len() == 1 => Some(args[0].clone()),
                    _ => None,
                }
            };
            let mut stack: Vec<&Vec<ANFBinding>> = vec![&m.body];
            while let Some(bs) = stack.pop() {
                for b in bs {
                    if let ANFValue::AddOutput { state_values, .. } = &b.value {
                        let sha = unary_call(state_values.last().map(|s| s.as_str()), "sha256");
                        let pre = unary_call(sha.as_deref(), "extractOutpoint");
                        let ok = matches!(
                            pre.as_deref().and_then(|p| by_name.get(p)),
                            Some(ANFValue::LoadParam { name }) if name == "txPreimage"
                        );
                        if !ok {
                            return Err(ir_unbound_continuation_message(&format!(
                                "method '{}': every add_output must carry sha256(extractOutpoint(txPreimage)) as its last state value",
                                m.name
                            )));
                        }
                    }
                    stack.extend(nested(&b.value));
                }
            }
        }
        return Ok(());
    }
    let shapes: Vec<(&ANFMethod, (bool, bool, bool))> = program
        .methods
        .iter()
        .filter(|m| m.is_public && m.name != "constructor")
        .map(|m| (m, shape(program, m)))
        .filter(|(_, s)| s.0)
        .collect();
    if !shapes.iter().any(|(_, s)| s.2) {
        return Ok(());
    }
    for (m, (_, _, needs_new_amount)) in shapes {
        let single = (m.sighash_type.unwrap_or(SIGHASH_DEFAULT) & 0x1f) == 0x03;
        if !needs_new_amount || !single {
            return Err(ir_unbound_continuation_message(&format!(
                "method '{}': a program with an auto-continuation method and no '{}' field must commit every continuation under a SIGHASH_SINGLE base, from auto-continuation methods only",
                m.name, TWIN_BINDING_FIELD
            )));
        }
    }
    Ok(())
}
