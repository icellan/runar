//! #244: which state properties a public method may change, computed from the
//! final ANF exactly as the TS reference
//! (packages/runar-compiler/src/artifact/invariant-state.ts, which documents
//! the rules) does.

use std::collections::{HashMap, HashSet};

use crate::ir::{ANFBinding, ANFMethod, ANFProgram, ANFValue};

/// `None`: bound more than once, or not by a binding.
type Defs<'a> = HashMap<&'a str, Option<&'a ANFValue>>;

fn define<'a>(defs: &mut Defs<'a>, name: &'a str, value: Option<&'a ANFValue>) {
    defs.entry(name).and_modify(|d| *d = None).or_insert(value);
}

fn collect<'a>(body: &'a [ANFBinding], defs: &mut Defs<'a>, values: &mut Vec<&'a ANFValue>) {
    for b in body {
        define(defs, &b.name, Some(&b.value));
        values.push(&b.value);
        match &b.value {
            ANFValue::If {
                then, else_branch, ..
            } => {
                collect(then, defs, values);
                collect(else_branch, defs, values);
            }
            ANFValue::Loop { body, iter_var, .. } => {
                define(defs, iter_var, None);
                collect(body, defs, values);
            }
            _ => {}
        }
    }
}

/// The property whose value `name` holds, if that is certain.
fn prop_of<'a>(defs: &Defs<'a>, name: &'a str) -> Option<&'a str> {
    let mut name = name;
    for _ in 0..=defs.len() {
        match defs.get(name).copied().flatten()? {
            ANFValue::LoadProp { name: prop, .. } => return Some(prop),
            ANFValue::LoadConst { value } => name = value.as_str()?.strip_prefix("@ref:")?,
            _ => return None,
        }
    }
    None
}

struct Walk<'a> {
    state: Vec<&'a str>,
    methods: HashMap<&'a str, &'a ANFMethod>,
    seen: HashSet<&'a str>,
    changing: HashSet<&'a str>,
}

impl<'a> Walk<'a> {
    fn all_change(&mut self) {
        self.changing.extend(self.state.iter().copied());
    }

    fn visit(&mut self, method: &'a ANFMethod) {
        if !self.seen.insert(&method.name) {
            return;
        }
        let mut defs = Defs::new();
        let mut values = Vec::new();
        for p in &method.params {
            define(&mut defs, &p.name, None);
        }
        collect(&method.body, &mut defs, &mut values);

        for value in values {
            match value {
                ANFValue::UpdateProp { name, .. } => {
                    self.changing.insert(name);
                }
                ANFValue::AddOutput { state_values, .. } => {
                    if state_values.len() != self.state.len() {
                        self.all_change();
                        continue;
                    }
                    for (n, v) in self.state.iter().copied().zip(state_values) {
                        if prop_of(&defs, v) != Some(n) {
                            self.changing.insert(n);
                        }
                    }
                }
                ANFValue::MethodCall { method, .. } => {
                    match self.methods.get(method.as_str()).copied() {
                        Some(callee) => self.visit(callee),
                        None => self.all_change(),
                    }
                }
                ANFValue::RawScript { .. } => self.all_change(),
                _ => {}
            }
        }
    }
}

/// The state properties a public method may change. A property not in the
/// result keeps its value in every continuation the contract builds.
pub fn changing_state_props(program: &ANFProgram) -> HashSet<&str> {
    let mut walk = Walk {
        state: program
            .properties
            .iter()
            .filter(|p| !p.readonly)
            .map(|p| p.name.as_str())
            .collect(),
        methods: program
            .methods
            .iter()
            .map(|m| (m.name.as_str(), m))
            .collect(),
        seen: HashSet::new(),
        changing: HashSet::new(),
    };
    for m in program
        .methods
        .iter()
        .filter(|m| m.is_public && m.name != "constructor")
    {
        walk.visit(m);
    }
    walk.changing
}
