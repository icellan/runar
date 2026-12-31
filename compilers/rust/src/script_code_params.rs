//! F-0204 / F-0250: the artifact's `scriptCodeParams` and `scriptCodePaths`,
//! computed from the final ANF exactly as the TS reference
//! (packages/runar-ir-schema/src/script-code-params.ts, which documents the
//! rules) does.

use std::collections::{BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::ir::{ANFBinding, ANFMethod, ANFProgram, ANFValue};

/// One entry of the artifact's `scriptCodeParams`: which part of the locking
/// script the Sig or SigHashPreimage param `param` of public method `method` is
/// checked against. `separator` is the position in `codeSeparatorIndices` of
/// the last OP_CODESEPARATOR executed before the check, `WHOLE` or `UNDECIDED`.
/// Field order is part of the cross-tier wire format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptCodeParam {
    pub method: String,
    pub param: String,
    pub separator: i64,
}

/// One entry of the artifact's `scriptCodePaths`: Sig params of public method
/// `method` that one path through it checks together. Empty `params`: nothing
/// is known. Field order is part of the cross-tier wire format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptCodePath {
    pub method: String,
    pub params: Vec<String>,
}

/// More paths than this: record one empty path.
const MAX_PATHS: usize = 64;

/// No OP_CODESEPARATOR ran before the check.
const WHOLE: i64 = -1;
/// Checked against more than one part of the script, whatever path a spend takes.
const UNDECIDED: i64 = -2;
/// In a `Taint`: on another path the value holds none of these params.
const MAYBE: &str = "?";

type Taint = BTreeSet<String>;
type Env = HashMap<String, Taint>;
/// Sig params checked together, as positions among the method's Sig params.
type Paths = BTreeSet<BTreeSet<usize>>;

fn of(env: &Env, name: &str) -> Taint {
    env.get(name).cloned().unwrap_or_default()
}

/// What a value holds after two paths meet.
fn join(a: &Taint, b: &Taint) -> Taint {
    let mut out: Taint = a.union(b).cloned().collect();
    if a.is_empty() != b.is_empty() {
        out.insert(MAYBE.to_string());
    }
    out
}

fn merge(env: &mut Env, other: &Env) {
    for k in other.keys() {
        env.entry(k.clone()).or_default();
    }
    for (k, t) in env.iter_mut() {
        *t = join(t, &of(other, k));
    }
}

fn last_of(body: &[ANFBinding], env: &Env) -> Taint {
    body.last().map(|b| of(env, &b.name)).unwrap_or_default()
}

/// A check that every path so far has made: of a param of this type, or of this
/// param, at this separator.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Check {
    Type(String, i64),
    Param(String, i64),
}

struct Walk<'a> {
    helpers: HashMap<&'a str, &'a ANFMethod>,
    scan_memo: HashMap<&'a str, bool>,
    raw_separator: bool,
    /// Separators written so far, in script order.
    emitted: i64,
    /// One separator at the start of the script serves every method.
    prologue: bool,
    sites: HashMap<String, BTreeSet<i64>>,
    preimages: Vec<Taint>,
    type_of: HashMap<String, String>,
    must: BTreeSet<Check>,
    /// The method's Sig params.
    sigs: Vec<String>,
    paths: Paths,
    /// There were more than `MAX_PATHS`.
    paths_unknown: bool,
}

impl<'a> Walk<'a> {
    /// Whether a body (helpers included) contains a check_preimage; also notes
    /// a raw_script that holds the byte 0xab.
    fn has_check(&mut self, body: &'a [ANFBinding]) -> bool {
        let mut found = false;
        for b in body {
            match &b.value {
                ANFValue::CheckPreimage { .. } => found = true,
                ANFValue::RawScript { bytes, .. } => {
                    if bytes.as_bytes().chunks(2).any(|c| c.eq_ignore_ascii_case(b"ab")) {
                        self.raw_separator = true;
                    }
                }
                ANFValue::If { then, else_branch, .. } => {
                    found |= self.has_check(then);
                    found |= self.has_check(else_branch);
                }
                ANFValue::Loop { body, .. } => found |= self.has_check(body),
                ANFValue::MethodCall { method, .. } => {
                    if let Some(h) = self.helpers.get(method.as_str()).copied() {
                        if !self.scan_memo.contains_key(h.name.as_str()) {
                            // Recursion is rejected by the validator.
                            self.scan_memo.insert(&h.name, false);
                            let inner = self.has_check(&h.body);
                            self.scan_memo.insert(&h.name, inner);
                        }
                        found |= self.scan_memo[h.name.as_str()];
                    }
                }
                _ => {}
            }
        }
        found
    }

    fn check(&mut self, params: &Taint, state: i64) {
        for p in params {
            self.sites.entry(p.clone()).or_default().insert(state);
        }
        if params.contains(MAYBE) || state == UNDECIDED {
            return;
        }
        for p in params {
            self.must.insert(Check::Type(self.type_of[p].clone(), state));
            if params.len() == 1 {
                self.must.insert(Check::Param(p.clone(), state));
            }
        }
    }

    /// Keeps the paths that do not hold all params of another one.
    fn set_paths(&mut self, next: Paths) {
        self.paths = next.iter().filter(|p| !next.iter().any(|q| q != *p && q.is_subset(p))).cloned().collect();
        self.paths_unknown |= self.paths.len() > MAX_PATHS;
        if self.paths_unknown {
            self.paths = Paths::from([BTreeSet::new()]);
        }
    }

    /// A signature check that reads one of `params`.
    fn extend_paths(&mut self, params: &Taint) {
        if params.is_empty() || self.paths_unknown {
            return;
        }
        let mut next = Paths::new();
        for path in &self.paths {
            for p in params {
                let mut longer = path.clone();
                longer.extend(self.sigs.iter().position(|s| s == p));
                next.insert(longer);
            }
        }
        self.set_paths(next);
    }

    /// Whether every path checks this type at two parts.
    fn type_conflicts(&self, name: &str) -> bool {
        self.must.iter().filter(|c| matches!(c, Check::Type(n, _) if n == name)).count() > 1
    }

    /// Whether every path checks this param at two parts.
    fn param_conflicts(&self, name: &str) -> bool {
        self.must.iter().filter(|c| matches!(c, Check::Param(n, _) if n == name)).count() > 1
    }

    /// Walks one body; returns the separator in force after it.
    fn walk(&mut self, body: &'a [ANFBinding], env: &mut Env, mut state: i64) -> i64 {
        // Array literals of this body, element by element: checkMultiSig checks them all.
        let mut elements_of: HashMap<&str, Vec<Taint>> = HashMap::new();
        for b in body {
            let mut out = Taint::new();
            match &b.value {
                ANFValue::LoadConst { value } => {
                    if let Some(target) = value.as_str().and_then(|s| s.strip_prefix("@ref:")) {
                        out = of(env, target);
                    }
                }
                ANFValue::LoadParam { name } => out = of(env, &format!("param {name}")),
                ANFValue::ArrayLiteral { elements } => {
                    for e in elements {
                        out.extend(of(env, e));
                    }
                    elements_of.insert(&b.name, elements.iter().map(|e| of(env, e)).collect());
                }
                ANFValue::BinOp { left, right, .. } => {
                    out = of(env, left);
                    out.extend(of(env, right));
                }
                ANFValue::UnaryOp { operand, .. } => out = of(env, operand),
                ANFValue::Call { func, args } => {
                    if func == "checkSig" || func == "checkMultiSig" {
                        if let Some(a) = args.first() {
                            let t = of(env, a);
                            self.check(&t, state);
                            match elements_of.get(a.as_str()) {
                                Some(parts) => parts.iter().for_each(|t| self.extend_paths(t)),
                                None => self.extend_paths(&t),
                            }
                        }
                    } else {
                        for a in args {
                            out.extend(of(env, a));
                        }
                    }
                }
                ANFValue::CheckPreimage { preimage, .. } => {
                    if !self.prologue {
                        state = self.emitted;
                        self.emitted += 1;
                    }
                    let t = of(env, preimage);
                    self.check(&t, state);
                    self.preimages.push(t);
                }
                ANFValue::MethodCall { method, args, .. } => {
                    if let Some(h) = self.helpers.get(method.as_str()).copied() {
                        let mut inner = Env::new();
                        for (p, a) in h.params.iter().zip(args) {
                            inner.insert(format!("param {}", p.name), of(env, a));
                        }
                        state = self.walk(&h.body, &mut inner, state);
                        out = last_of(&h.body, &inner);
                    }
                }
                ANFValue::If { then, else_branch, .. } => {
                    let mut else_env = env.clone();
                    let before_must = self.must.clone();
                    let before_paths = self.paths.clone();
                    let then_state = self.walk(then, env, state);
                    let after_then = std::mem::replace(&mut self.must, before_must);
                    let mut both = std::mem::replace(&mut self.paths, before_paths);
                    let else_state = self.walk(else_branch, &mut else_env, state);
                    self.must.retain(|c| after_then.contains(c));
                    both.append(&mut self.paths);
                    self.set_paths(both);
                    out = join(&last_of(then, env), &last_of(else_branch, &else_env));
                    merge(env, &else_env);
                    state = if then_state == else_state { then_state } else { UNDECIDED };
                }
                ANFValue::Loop { count, body, .. } => {
                    if self.has_check(body) {
                        for _ in 0..*count {
                            state = self.walk(body, env, state);
                        }
                    } else if *count > 0 {
                        // No separator inside: repeat only until the aliases settle.
                        let mut size = None;
                        loop {
                            let before = env.clone();
                            self.walk(body, env, state);
                            merge(env, &before);
                            let total: usize = env.values().map(BTreeSet::len).sum();
                            if size == Some(total) {
                                break;
                            }
                            size = Some(total);
                        }
                    }
                }
                _ => {}
            }
            env.insert(b.name.clone(), out);
        }
        state
    }

    fn run(&mut self, program: &'a ANFProgram) -> (Vec<ScriptCodeParam>, Vec<ScriptCodePath>) {
        self.emitted = 0;
        let mut entries = Vec::new();
        let mut together = Vec::new();
        for m in &program.methods {
            if !m.is_public || m.name == "constructor" {
                continue;
            }
            self.sites.clear();
            self.preimages.clear();
            self.must.clear();
            self.sigs = m.params.iter().filter(|p| p.param_type == "Sig").map(|p| p.name.clone()).collect();
            self.paths = Paths::from([BTreeSet::new()]);
            self.paths_unknown = false;
            self.type_of = m.params.iter().map(|p| (p.name.clone(), p.param_type.clone())).collect();
            let mut env: Env = m
                .params
                .iter()
                .map(|p| (format!("param {}", p.name), Taint::from([p.name.clone()])))
                .collect();
            self.walk(&m.body, &mut env, if self.prologue { 0 } else { WHOLE });
            let is_preimage = |n: &String| m.params.iter().any(|p| &p.name == n && p.param_type == "SigHashPreimage");
            if self.preimages.iter().any(|t| t.len() != 1 || !t.iter().all(is_preimage)) {
                continue;
            }
            let mut parts_of = [("Sig", BTreeSet::new()), ("SigHashPreimage", BTreeSet::new())];
            let mut own = Vec::new();
            let mut branch_dependent = false;
            for p in &m.params {
                let Some((_, parts)) = parts_of.iter_mut().find(|(t, _)| *t == p.param_type) else { continue };
                let Some(seen) = self.sites.get(&p.name) else { continue };
                let separator = match seen.first() {
                    Some(only) if seen.len() == 1 => *only,
                    _ => UNDECIDED,
                };
                if seen.contains(&UNDECIDED) || (seen.len() > 1 && !self.param_conflicts(&p.name)) {
                    branch_dependent = true;
                }
                parts.insert(separator);
                own.push(ScriptCodeParam { method: m.name.clone(), param: p.name.clone(), separator });
            }
            if parts_of.iter().any(|(t, parts)| parts.len() > 1 && !self.type_conflicts(t)) {
                branch_dependent = true;
            }
            if branch_dependent {
                continue;
            }
            entries.append(&mut own);
            if parts_of[0].1.len() > 1 {
                for path in &self.paths {
                    let params = path.iter().map(|i| self.sigs[*i].clone()).collect();
                    together.push(ScriptCodePath { method: m.name.clone(), params });
                }
            }
        }
        (entries, together)
    }
}

/// `scriptCodeParams` and `scriptCodePaths` for a program whose script holds
/// `code_separator_count` OP_CODESEPARATORs. Empty = the artifact leaves the
/// field out.
pub fn script_code_params(
    program: &ANFProgram,
    code_separator_count: usize,
) -> (Vec<ScriptCodeParam>, Vec<ScriptCodePath>) {
    let none = (Vec::new(), Vec::new());
    if code_separator_count == 0 {
        return none;
    }
    let methods = || program.methods.iter().filter(|m| m.name != "constructor");
    let mut w = Walk {
        helpers: methods().filter(|m| !m.is_public).map(|m| (m.name.as_str(), m)).collect(),
        scan_memo: HashMap::new(),
        raw_separator: false,
        emitted: 0,
        prologue: false,
        sites: HashMap::new(),
        preimages: Vec::new(),
        type_of: HashMap::new(),
        must: BTreeSet::new(),
        sigs: Vec::new(),
        paths: Paths::new(),
        paths_unknown: false,
    };
    for m in &program.methods {
        w.has_check(&m.body);
    }
    if w.raw_separator {
        return none;
    }
    let stateful = program.parent_class == "StatefulSmartContract";
    let mut result = w.run(program);
    if w.emitted != code_separator_count as i64 {
        if !stateful || code_separator_count != 1 {
            return none;
        }
        w.prologue = true;
        result = w.run(program);
    }
    if stateful {
        let legacy = |method: &str| {
            let i = methods().filter(|m| m.is_public).position(|m| m.name == method).unwrap_or(0);
            if i < code_separator_count { i as i64 } else { 0 }
        };
        if result.0.iter().all(|e| e.separator == legacy(&e.method)) {
            return none;
        }
    }
    result
}
