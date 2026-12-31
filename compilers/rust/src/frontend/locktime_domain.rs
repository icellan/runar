//! D26: a block-height locktime gate must pin the locktime domain. Mirrors
//! `packages/runar-compiler/src/passes/locktime-domain.ts` (same rule and text
//! in all seven tiers); see that file for the full rule.
//!
//! Consensus reads an nLockTime below 500,000,000 as a block height and one at
//! or above it as a Unix timestamp, so `assert(extractLocktime(p) >= H)` for a
//! height H is passed at once by any timestamp-domain locktime. A GATE is a
//! lower-bound compare on a locktime read; a PIN is an asserted domain bound
//! on one (the asserted condition itself or a top-level `&&` conjunct of it).
//! PER PATH, with D18's path walk and two bits (gate seen / pin seen): every
//! path through a public method that carries a gate must also carry a pin. A
//! value DERIVED from a read (arithmetic, a ternary arm, a builtin call, or a
//! local with a non-direct binding) is a gate under any lower bound and never
//! a pin. The `--ir` path re-derives the same rule from the ANF.

use std::collections::{HashMap, HashSet};

use num_bigint::BigInt;
use num_traits::Signed;

use super::ast::{BinaryOp, ContractNode, Expression, MethodNode, Statement, Visibility};
use super::continuation_rules::PathSet;
use crate::ir::{ANFBinding, ANFMethod, ANFProgram, ANFValue, ConstValue};

/// D26: the shared error text.
pub fn locktime_domain_message(method: &str) -> String {
    format!(
        "method '{method}' compares extractLocktime against a lower bound without pinning the locktime domain: \
consensus reads an nLockTime of 500000000 or more as a Unix timestamp, so on that path any such locktime \
passes a block-height gate at once. On every path that compares, assert(extractLocktime(preimage) < \
500000000n) for a block-height gate, or assert(extractLocktime(preimage) >= 500000000n) for a timestamp gate"
    )
}

/// The first nLockTime value consensus reads as a Unix timestamp.
const LOCKTIME_THRESHOLD: i64 = 500_000_000;

/// Path-state bits: gate seen / pin seen.
const G: u8 = 1;
const P: u8 = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Gate,
    Pin,
    None,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cmp {
    Lt,
    Le,
    Gt,
    Ge,
}

impl Cmp {
    fn from_str(op: &str) -> Option<Cmp> {
        match op {
            "<" => Some(Cmp::Lt),
            "<=" => Some(Cmp::Le),
            ">" => Some(Cmp::Gt),
            ">=" => Some(Cmp::Ge),
            _ => None,
        }
    }
    fn flip(self) -> Cmp {
        match self {
            Cmp::Lt => Cmp::Gt,
            Cmp::Le => Cmp::Ge,
            Cmp::Gt => Cmp::Lt,
            Cmp::Ge => Cmp::Le,
        }
    }
    fn lower(self) -> bool {
        matches!(self, Cmp::Gt | Cmp::Ge)
    }
}

/// Classify `lt <op> other` (the locktime read on the left); `other` is the
/// literal's value, or None when it is not a bigint literal.
fn classify(op: Cmp, other: Option<&BigInt>) -> Kind {
    let t = BigInt::from(LOCKTIME_THRESHOLD);
    if op.lower() {
        // `>= 0` is vacuous (every locktime passes it): no gate. Only literal 0:
        // a negative bound is a negation in source but may be a literal in IR.
        if op == Cmp::Ge && other.is_some_and(|o| o.sign() == num_bigint::Sign::NoSign) {
            return Kind::None;
        }
        let ts = match other {
            Some(o) if op == Cmp::Ge => *o >= t,
            Some(o) => *o >= &t - 1,
            None => false,
        };
        return if ts { Kind::Pin } else { Kind::Gate };
    }
    let Some(o) = other else { return Kind::None };
    let height = if op == Cmp::Lt { o.is_positive() && *o <= t } else { !o.is_negative() && *o < t };
    if height {
        Kind::Pin
    } else {
        Kind::None
    }
}

/// Taint level of a value: not a locktime read / a direct read / derived from one.
const NONE: u8 = 0;
const DIRECT: u8 = 1;
const DERIVED: u8 = 2;

/// Binary / unary operators whose result derives from their operands.
fn propagates(op: &str) -> bool {
    matches!(op, "+" | "-" | "*" | "/" | "%" | "&" | "|" | "^" | "<<" | ">>")
}
fn propagates_unary(op: &str) -> bool {
    matches!(op, "-" | "~")
}

/// Least fixpoint for the tainted set, then greatest fixpoint (within it) for
/// the names all of whose bindings are direct reads.
fn solve_taint<B>(
    binds: &[(String, B)],
    tainted: impl Fn(&B, &HashSet<String>) -> bool,
    direct: impl Fn(&B, &HashSet<String>) -> bool,
) -> HashMap<String, u8> {
    let mut t: HashSet<String> = HashSet::new();
    let mut changed = true;
    while changed {
        changed = false;
        for (name, b) in binds {
            if !t.contains(name) && tainted(b, &t) {
                t.insert(name.clone());
                changed = true;
            }
        }
    }
    let mut d = t.clone();
    changed = true;
    while changed {
        changed = false;
        for (name, b) in binds {
            if d.contains(name) && !direct(b, &d) {
                d.remove(name);
                changed = true;
            }
        }
    }
    t.into_iter().map(|n| {
        let lv = if d.contains(&n) { DIRECT } else { DERIVED };
        (n, lv)
    }).collect()
}

/// Classify a compare given its operands' taint levels: a direct read
/// classifies against the other side's literal; a derived value is a gate
/// under any lower bound and never a pin. A gate on either side wins.
fn classify_compare<T: ?Sized>(
    op: &str,
    left: &T,
    right: &T,
    level: &dyn Fn(&T) -> u8,
    literal: &dyn Fn(&T) -> Option<BigInt>,
) -> Kind {
    let Some(op) = Cmp::from_str(op) else { return Kind::None };
    let side = |lv: u8, o: Cmp, other: &T| -> Kind {
        match lv {
            DIRECT => classify(o, literal(other).as_ref()),
            DERIVED if o.lower() => Kind::Gate,
            _ => Kind::None,
        }
    };
    let a = side(level(left), op, right);
    let b = side(level(right), op.flip(), left);
    if a == Kind::Gate || b == Kind::Gate {
        Kind::Gate
    } else if a == Kind::Pin || b == Kind::Pin {
        Kind::Pin
    } else {
        Kind::None
    }
}

fn helper_key(name: &str, params: &[&str], levels: &HashMap<String, u8>) -> String {
    let sig: Vec<String> = params.iter().map(|p| levels.get(*p).copied().unwrap_or(NONE).to_string()).collect();
    format!("{name}|{}", sig.join(","))
}

// ---------------------------------------------------------------------------
// Source path
// ---------------------------------------------------------------------------

fn is_call_to(e: &Expression, name: &str) -> bool {
    matches!(e, Expression::CallExpr { callee, .. }
        if matches!(callee.as_ref(), Expression::Identifier { name: n, .. } if n == name))
}

/// A D26 locktime read. currentBlockHeight() is not one: it asserts its own
/// value < 500000000 at the call (anf_lower.rs), so it is a height by
/// construction. Mirrors locktime-domain.ts.
fn is_read(e: &Expression) -> bool {
    is_call_to(e, "extractLocktime")
}

/// D26 prefilter: some method body calls extractLocktime anywhere. Mirrors `contractReadsLocktime`.
pub fn contract_reads_locktime(contract: &ContractNode) -> bool {
    fn expr(e: &Expression) -> bool {
        if is_read(e) {
            return true;
        }
        match e {
            Expression::BinaryExpr { left, right, .. } => expr(left) || expr(right),
            Expression::UnaryExpr { operand, .. }
            | Expression::IncrementExpr { operand, .. }
            | Expression::DecrementExpr { operand, .. } => expr(operand),
            Expression::CallExpr { callee, args, .. } => expr(callee) || args.iter().any(expr),
            Expression::MemberExpr { object, .. } => expr(object),
            Expression::TernaryExpr { condition, consequent, alternate } => {
                expr(condition) || expr(consequent) || expr(alternate)
            }
            Expression::IndexAccess { object, index } => expr(object) || expr(index),
            Expression::ArrayLiteral { elements } => elements.iter().any(expr),
            _ => false,
        }
    }
    fn stmt(st: &Statement) -> bool {
        match st {
            Statement::VariableDecl { init, .. } => expr(init),
            Statement::Assignment { target, value, .. } => expr(target) || expr(value),
            Statement::IfStatement { condition, then_branch, else_branch, .. } => {
                expr(condition)
                    || then_branch.iter().any(stmt)
                    || else_branch.as_ref().is_some_and(|e| e.iter().any(stmt))
            }
            Statement::ForStatement { init, condition, update, body, .. } => {
                stmt(init) || expr(condition) || stmt(update) || body.iter().any(stmt)
            }
            Statement::ReturnStatement { value, .. } => value.as_ref().is_some_and(expr),
            Statement::ExpressionStatement { expression, .. } => expr(expression),
        }
    }
    contract.methods.iter().any(|m| m.body.iter().any(stmt))
}

/// The shared error text for a currentBlockHeight() compare against a
/// timestamp-domain bound.
pub fn current_block_height_timestamp_message(method: &str) -> String {
    format!(
        "method '{method}' compares currentBlockHeight() against a Unix-timestamp bound: currentBlockHeight() asserts \
its value is below 500000000 (a block height), so this compare can never pass and an output gated on it \
could never be spent. Use extractLocktime(this.txPreimage) for a timestamp gate"
    )
}

/// True iff `method` contains, anywhere, a lower-bound compare of a direct
/// currentBlockHeight() call (or a local every binding of which is one)
/// against a timestamp-domain bigint literal (`>= N`,
/// N >= 500000000; `> N`, N >= 499999999; or reversed). currentBlockHeight()
/// asserts its value is below 500000000, so such a compare can never pass.
/// Mirrors comparesCurrentBlockHeightToTimestamp in locktime-domain.ts.
pub fn compares_current_block_height_to_timestamp(method: &MethodNode) -> bool {
    fn lit(e: &Expression) -> Option<BigInt> {
        match e {
            Expression::BigIntLiteral { value } => Some(value.clone()),
            _ => None,
        }
    }
    // Locals bound only to currentBlockHeight() (every declaration/assignment).
    fn collect(stmts: &[Statement], binds: &mut HashMap<String, bool>) {
        let bind = |name: &str, v: &Expression, binds: &mut HashMap<String, bool>| {
            let ok = is_call_to(v, "currentBlockHeight");
            let e = binds.entry(name.to_string()).or_insert(true);
            *e = *e && ok;
        };
        for st in stmts {
            match st {
                Statement::VariableDecl { name, init, .. } => bind(name, init, binds),
                Statement::Assignment { target: Expression::Identifier { name, .. }, value, .. } => bind(name, value, binds),
                Statement::IfStatement { then_branch, else_branch, .. } => {
                    collect(then_branch, binds);
                    if let Some(e) = else_branch {
                        collect(e, binds);
                    }
                }
                Statement::ForStatement { init, body, .. } => {
                    collect(std::slice::from_ref(init.as_ref()), binds);
                    collect(body, binds);
                }
                _ => {}
            }
        }
    }
    fn is_cbh(e: &Expression, cbh: &HashMap<String, bool>) -> bool {
        is_call_to(e, "currentBlockHeight")
            || matches!(e, Expression::Identifier { name, .. } if cbh.get(name).copied().unwrap_or(false))
    }
    fn hit(e: &Expression, cbh: &HashMap<String, bool>) -> bool {
        if let Expression::BinaryExpr { op, left, right, .. } = e {
            if let Some(c) = Cmp::from_str(op.as_str()) {
                if is_cbh(left, cbh) && c.lower() && classify(c, lit(right).as_ref()) == Kind::Pin {
                    return true;
                }
                let f = c.flip();
                if is_cbh(right, cbh) && f.lower() && classify(f, lit(left).as_ref()) == Kind::Pin {
                    return true;
                }
            }
        }
        let h = |x: &Expression| hit(x, cbh);
        match e {
            Expression::BinaryExpr { left, right, .. } => h(left) || h(right),
            Expression::UnaryExpr { operand, .. }
            | Expression::IncrementExpr { operand, .. }
            | Expression::DecrementExpr { operand, .. } => h(operand),
            Expression::CallExpr { callee, args, .. } => h(callee) || args.iter().any(h),
            Expression::MemberExpr { object, .. } => h(object),
            Expression::TernaryExpr { condition, consequent, alternate } => h(condition) || h(consequent) || h(alternate),
            Expression::IndexAccess { object, index } => h(object) || h(index),
            Expression::ArrayLiteral { elements } => elements.iter().any(h),
            _ => false,
        }
    }
    fn stmt(st: &Statement, cbh: &HashMap<String, bool>) -> bool {
        let h = |x: &Expression| hit(x, cbh);
        match st {
            Statement::VariableDecl { init, .. } => h(init),
            Statement::Assignment { target, value, .. } => h(target) || h(value),
            Statement::IfStatement { condition, then_branch, else_branch, .. } => {
                h(condition)
                    || then_branch.iter().any(|s| stmt(s, cbh))
                    || else_branch.as_ref().is_some_and(|e| e.iter().any(|s| stmt(s, cbh)))
            }
            Statement::ForStatement { init, condition, update, body, .. } => {
                stmt(init, cbh) || h(condition) || stmt(update, cbh) || body.iter().any(|s| stmt(s, cbh))
            }
            Statement::ReturnStatement { value, .. } => value.as_ref().is_some_and(h),
            Statement::ExpressionStatement { expression, .. } => h(expression),
        }
    }
    let mut cbh = HashMap::new();
    collect(&method.body, &mut cbh);
    method.body.iter().any(|s| stmt(s, &cbh))
}

/// D26 (source path): true iff some path through public `method` carries an unpinned gate.
pub fn has_unpinned_locktime_gate(contract: &ContractNode, method: &MethodNode) -> bool {
    SourceGates::new(contract).exits(method, HashMap::new()).unpinned(G, P)
}

/// Level of a private helper's RETURN value given its argument levels: DIRECT
/// when every `return` expression is a direct read, DERIVED when some is
/// tainted, else NONE (the rule a local with several bindings follows). A call
/// cycle contributes NONE; `None` when the name is no private helper. Mirrors
/// `SourceGates.helperReturn` in locktime-domain.ts.
struct SourceReturns<'a> {
    privates: HashMap<&'a str, &'a MethodNode>,
    memo: std::cell::RefCell<HashMap<String, u8>>,
    in_progress: std::cell::RefCell<HashSet<String>>,
    /// F-0178 round 2: the contract's property names (see `scoped_body`).
    props: HashSet<&'a str>,
}

impl<'a> SourceReturns<'a> {
    fn ret(&self, name: &str, arg_levels: &[u8]) -> Option<u8> {
        let m = *self.privates.get(name)?;
        let mut params = HashMap::new();
        for (i, p) in m.params.iter().enumerate() {
            let lv = arg_levels.get(i).copied().unwrap_or(NONE);
            if lv != NONE {
                params.insert(p.name.clone(), lv);
            }
        }
        let names: Vec<&str> = m.params.iter().map(|p| p.name.as_str()).collect();
        let key = helper_key(&m.name, &names, &params);
        if let Some(lv) = self.memo.borrow().get(&key) {
            return Some(*lv);
        }
        if !self.in_progress.borrow_mut().insert(key.clone()) {
            return Some(NONE);
        }
        let body = scoped_body(m, &self.props);
        let locals = collect_locktime_locals(&body, &seed_params(m, &params), Some(self));
        let levels: Vec<u8> = return_expressions(&body).iter().map(|r| expr_level(r, &locals, Some(self))).collect();
        self.in_progress.borrow_mut().remove(&key);
        let lv = if levels.iter().all(|l| *l == NONE) {
            NONE
        } else if levels.iter().all(|l| *l == DIRECT) {
            DIRECT
        } else {
            DERIVED
        };
        self.memo.borrow_mut().insert(key, lv);
        Some(lv)
    }
}

/// Every `return` expression of a method body (if arms and loop bodies included).
fn return_expressions(body: &[Statement]) -> Vec<&Expression> {
    let mut out = Vec::new();
    let mut work: Vec<&[Statement]> = vec![body];
    while let Some(stmts) = work.pop() {
        for st in stmts {
            match st {
                Statement::ReturnStatement { value: Some(v), .. } => out.push(v),
                Statement::IfStatement { then_branch, else_branch, .. } => {
                    work.push(then_branch);
                    if let Some(e) = else_branch {
                        work.push(e);
                    }
                }
                Statement::ForStatement { body, .. } => work.push(body),
                _ => {}
            }
        }
    }
    out
}

struct SourceGates<'a> {
    returns: SourceReturns<'a>,
    privates: HashMap<&'a str, &'a MethodNode>,
    /// Helper exits, by helper name and the taint level of each argument.
    helper_exits: HashMap<String, PathSet>,
    in_progress: HashSet<String>,
    /// Taint level of the locals and parameters of the method being walked.
    locals: HashMap<String, u8>,
}

impl<'a> SourceGates<'a> {
    fn new(contract: &'a ContractNode) -> Self {
        let privates: HashMap<&'a str, &'a MethodNode> = contract
            .methods
            .iter()
            .filter(|m| m.visibility == Visibility::Private)
            .map(|m| (m.name.as_str(), m))
            .collect();
        SourceGates {
            returns: SourceReturns {
                privates: privates.clone(),
                memo: std::cell::RefCell::new(HashMap::new()),
                in_progress: std::cell::RefCell::new(HashSet::new()),
                props: contract.properties.iter().map(|p| p.name.as_str()).collect(),
            },
            privates,
            helper_exits: HashMap::new(),
            in_progress: HashSet::new(),
            locals: HashMap::new(),
        }
    }

    fn exits(&mut self, method: &MethodNode, params: HashMap<String, u8>) -> PathSet {
        let body = scoped_body(method, &self.returns.props);
        let locals = collect_locktime_locals(&body, &seed_params(method, &params), Some(&self.returns));
        let saved = std::mem::replace(&mut self.locals, locals);
        let (live, returned) = self.stmts(&body, PathSet::FRESH);
        self.locals = saved;
        live.union(returned)
    }

    fn level(&self, e: &Expression) -> u8 {
        expr_level(e, &self.locals, Some(&self.returns))
    }

    fn compare(&self, e: &Expression) -> Kind {
        let Expression::BinaryExpr { op, left, right, .. } = e else { return Kind::None };
        let level = |x: &Expression| self.level(x);
        let literal = |x: &Expression| match x {
            Expression::BigIntLiteral { value } => Some(value.clone()),
            _ => None,
        };
        classify_compare(op.as_str(), left.as_ref(), right.as_ref(), &level, &literal)
    }

    fn asserted_pin(&self, e: &Expression) -> bool {
        if self.compare(e) == Kind::Pin {
            return true;
        }
        match e {
            Expression::BinaryExpr { op: BinaryOp::And, left, right, .. } => {
                self.asserted_pin(left) || self.asserted_pin(right)
            }
            _ => false,
        }
    }

    fn stmts(&mut self, stmts: &[Statement], states: PathSet) -> (PathSet, PathSet) {
        let mut live = states;
        let mut returned = PathSet::EMPTY;
        for st in stmts {
            if live.is_empty() {
                break;
            }
            let (l, r) = self.stmt(st, live);
            returned = returned.union(r);
            live = l;
        }
        (live, returned)
    }

    fn stmt(&mut self, st: &Statement, states: PathSet) -> (PathSet, PathSet) {
        let none = PathSet::EMPTY;
        match st {
            Statement::Assignment { target, value, .. } => {
                let s = self.expr(target, states);
                (self.expr(value, s), none)
            }
            Statement::ExpressionStatement { expression, .. } => (self.expr(expression, states), none),
            Statement::VariableDecl { init, .. } => (self.expr(init, states), none),
            Statement::ReturnStatement { value, .. } => match value {
                Some(v) => (none, self.expr(v, states)),
                None => (none, states),
            },
            Statement::IfStatement { condition, then_branch, else_branch, .. } => {
                let c = self.expr(condition, states);
                let (tl, tr) = self.stmts(then_branch, c);
                let (el, er) = match else_branch {
                    Some(e) => self.stmts(e, c),
                    None => (c, none),
                };
                (tl.union(el), tr.union(er))
            }
            Statement::ForStatement { init, condition, update, body, .. } => {
                let (il, ir) = self.stmt(init, states);
                let c = self.expr(condition, il);
                let (bl, br) = self.stmts(body, c);
                let (ul, ur) = self.stmt(update, bl);
                (c.union(ul), ir.union(br).union(ur))
            }
        }
    }

    fn expr(&mut self, e: &Expression, states: PathSet) -> PathSet {
        match e {
            Expression::CallExpr { callee, args, .. } => {
                let mut s = states;
                if !matches!(callee.as_ref(), Expression::Identifier { .. }) {
                    s = self.expr(callee, s);
                }
                for a in args {
                    s = self.expr(a, s);
                }
                if is_call_to(e, "assert") && args.first().is_some_and(|a| self.asserted_pin(a)) {
                    return s.or_all(P);
                }
                // A bare `h(...)` resolves to the private method first, as the
                // ANF lowerer resolves it (F-0175): it is how the Solidity,
                // Move, Java, Go, Rust, Python and Zig surfaces spell a helper call.
                if let Some(helper) = helper_call_name(callee, args).and_then(|n| self.privates.get(n).copied()) {
                    let levels: Vec<u8> = args.iter().map(|a| self.level(a)).collect();
                    let ex = self.helper(helper, &levels);
                    return s.compose_or(ex);
                }
                s
            }
            // The right operand of && / || runs on some paths only: union the
            // paths that skip it with the paths through it, as the ternary
            // case does (F-0175 review B2). Otherwise a pin helper there
            // pinned every path.
            Expression::BinaryExpr { op: BinaryOp::And | BinaryOp::Or, left, right, .. } => {
                let l = self.expr(left, states);
                let r = self.expr(right, l);
                l.union(r)
            }
            Expression::BinaryExpr { left, right, .. } => {
                let s = self.expr(left, states);
                let s = self.expr(right, s);
                if self.compare(e) == Kind::Gate {
                    s.or_all(G)
                } else {
                    s
                }
            }
            Expression::UnaryExpr { operand, .. } => self.expr(operand, states),
            Expression::TernaryExpr { condition, consequent, alternate } => {
                let c = self.expr(condition, states);
                let a = self.expr(consequent, c);
                a.union(self.expr(alternate, c))
            }
            Expression::IndexAccess { object, index } => {
                let s = self.expr(object, states);
                self.expr(index, s)
            }
            Expression::MemberExpr { object, .. } => self.expr(object, states),
            Expression::IncrementExpr { operand, .. } | Expression::DecrementExpr { operand, .. } => {
                self.expr(operand, states)
            }
            Expression::ArrayLiteral { elements } => {
                let mut s = states;
                for el in elements {
                    s = self.expr(el, s);
                }
                s
            }
            _ => states,
        }
    }

    fn helper(&mut self, m: &'a MethodNode, arg_levels: &[u8]) -> PathSet {
        let mut params = HashMap::new();
        for (i, p) in m.params.iter().enumerate() {
            let lv = arg_levels.get(i).copied().unwrap_or(NONE);
            if lv != NONE {
                params.insert(p.name.clone(), lv);
            }
        }
        let names: Vec<&str> = m.params.iter().map(|p| p.name.as_str()).collect();
        let key = helper_key(&m.name, &names, &params);
        if let Some(ex) = self.helper_exits.get(&key) {
            return *ex;
        }
        // Recursion is refused by the validator; a cycle contributes nothing.
        if self.in_progress.contains(&m.name) {
            return PathSet::FRESH;
        }
        self.in_progress.insert(m.name.clone());
        let ex = self.exits(m, params);
        self.in_progress.remove(&m.name);
        self.helper_exits.insert(key, ex);
        ex
    }
}

/// Taint level of a source expression, given the taint of the names in scope.
fn expr_level(e: &Expression, names: &HashMap<String, u8>, hr: Option<&SourceReturns>) -> u8 {
    if is_read(e) {
        return DIRECT;
    }
    let any = |xs: &[&Expression]| if xs.iter().any(|x| expr_level(x, names, hr) != NONE) { DERIVED } else { NONE };
    match e {
        Expression::Identifier { name, .. } => names.get(name).copied().unwrap_or(NONE),
        Expression::BinaryExpr { op, left, right, .. } if propagates(op.as_str()) => any(&[left, right]),
        Expression::UnaryExpr { op, operand, .. } if propagates_unary(op.as_str()) => any(&[operand]),
        // F-0177: a `++`/`--` value carries its operand's taint, as `t + 1n` does.
        Expression::IncrementExpr { operand, .. } | Expression::DecrementExpr { operand, .. } => any(&[operand]),
        Expression::TernaryExpr { consequent, alternate, .. } => any(&[consequent, alternate]),
        // A private helper's return carries the locktime taint into the
        // caller (inlined, `this.height()` IS its returned expression). A bare
        // `h(...)` naming a private method is that helper too (F-0175), as the
        // ANF lowerer resolves it.
        Expression::CallExpr { callee, args, .. } => {
            // The argument levels are computed once for both readings: computing
            // them again for the builtin doubled the work per nesting level (#326).
            let levels: Vec<u8> = args.iter().map(|a| expr_level(a, names, hr)).collect();
            if let (Some(name), Some(hr)) = (helper_call_name(callee, args), hr) {
                if let Some(lv) = hr.ret(name, &levels) {
                    return lv;
                }
            }
            // A builtin (identifier callee) derives from its arguments.
            if matches!(callee.as_ref(), Expression::Identifier { .. }) && levels.iter().any(|l| *l != NONE) {
                return DERIVED;
            }
            NONE
        }
        _ => NONE,
    }
}

/// Bare callees anf_lower.rs's lower_call_expr takes as an intrinsic BEFORE it
/// looks the name up among the private methods: a private helper of that name
/// called bare is never emitted, the intrinsic is (F-0175). Kept equal to the
/// lowerer by conformance/negatives/f0175-bare-helper-locktime-domain-parity.test.ts.
const LOWERER_FIRST: &[&str] = &[
    // F-0175 lowerer-first: begin
    "toByteString", // only with one byte-string literal argument
    "super",
    "assert",
    "checkPreimage", // only with at least one argument
    "extractPrevOutputScript",
    "requireOutputP2PKH",
    "continuationAmount",
    "currentBlockHeight",
    "asm",
    // F-0175 lowerer-first: end
];

/// True when the lowerer emits the intrinsic for this bare call, not a private helper.
pub(crate) fn lowers_as_intrinsic(name: &str, args: &[Expression]) -> bool {
    if !LOWERER_FIRST.contains(&name) {
        return false;
    }
    match name {
        "toByteString" => args.len() == 1 && matches!(args[0], Expression::ByteStringLiteral { .. }),
        "checkPreimage" => !args.is_empty(),
        _ => true,
    }
}

/// The private helper a call names, as the ANF lowerer resolves it: `this.h` /
/// member `h`, or a bare `h` (F-0175) unless the lowerer takes that bare call as
/// an intrinsic first; None for any other callee.
fn helper_call_name<'e>(callee: &'e Expression, args: &[Expression]) -> Option<&'e str> {
    match callee {
        Expression::PropertyAccess { property, .. } | Expression::MemberExpr { property, .. } => Some(property.as_str()),
        Expression::Identifier { name, .. } if !lowers_as_intrinsic(name, args) => Some(name.as_str()),
        _ => None,
    }
}

/// One binding of a local: an expression, or (for a tainted parameter) the
/// level its call passes it.
enum SourceBind<'e> {
    Expr(&'e Expression),
    Level(u8),
}

/// F-0178: every parameter of `m`, at the level its call passes it (NONE for a
/// public method's, or an untainted argument). Each is one binding of its
/// name, so a parameter that is also assigned a locktime read is DERIVED
/// (bound to both), never DIRECT. Mirrors `seedParams` in locktime-domain.ts.
fn seed_params(m: &MethodNode, params: &HashMap<String, u8>) -> HashMap<String, u8> {
    m.params.iter().map(|p| (p.name.clone(), params.get(&p.name).copied().unwrap_or(NONE))).collect()
}

/// F-0178: the method body with every shadowing declaration alpha-renamed, as
/// the ANF lowerer's `declare_local` renames it (N-046): a declaration (a
/// local or a loop variable) whose name is already in scope (a parameter, a
/// local of an enclosing block or declared earlier in this one, a loop
/// variable) is bound under the fresh `<name>@<n>` for the rest of its block,
/// and every use it binds is renamed with it. A declaration that collides with
/// nothing keeps its name, as the lowerer keeps it. Without this a
/// block-scoped `let y = extract_locktime(p)` lent its taint to the parameter
/// `y` it shadows, and an assert on the spender's `y` counted as the domain
/// pin. A call's identifier callee is a function name, never renamed. Mirrors
/// `scopedBody` in locktime-domain.ts.
///
/// Round 2 (N-016 `local_name`): a declaration that collides with nothing in
/// scope but shares a contract PROPERTY's name is bound as `<name>@local`, as
/// the lowerer binds it, so a bare read of the property outside the
/// declaration's block is not mistaken for the local (and its locktime taint).
fn scoped_body(m: &MethodNode, props: &HashSet<&str>) -> Vec<Statement> {
    struct Scoper<'p> {
        scopes: Vec<HashMap<String, String>>,
        seq: usize,
        props: &'p HashSet<&'p str>,
    }
    impl Scoper<'_> {
        fn lookup(&self, name: &str) -> Option<String> {
            self.scopes.iter().rev().find_map(|s| s.get(name).cloned())
        }
        fn declare(&mut self, name: &str) -> String {
            let binding = if self.scopes.iter().any(|s| s.contains_key(name)) {
                self.seq += 1;
                format!("{}@{}", name, self.seq)
            } else if self.props.contains(name) {
                format!("{}@local", name)
            } else {
                name.to_string()
            };
            self.scopes.last_mut().expect("scope").insert(name.to_string(), binding.clone());
            binding
        }
        fn expr(&mut self, e: &mut Expression) {
            match e {
                Expression::Identifier { name, .. } => {
                    if let Some(b) = self.lookup(name) {
                        *name = b;
                    }
                }
                Expression::BinaryExpr { left, right, .. } => {
                    self.expr(left);
                    self.expr(right);
                }
                Expression::UnaryExpr { operand, .. }
                | Expression::IncrementExpr { operand, .. }
                | Expression::DecrementExpr { operand, .. } => self.expr(operand),
                Expression::CallExpr { callee, args, .. } => {
                    if !matches!(**callee, Expression::Identifier { .. }) {
                        self.expr(callee);
                    }
                    for a in args {
                        self.expr(a);
                    }
                }
                Expression::MemberExpr { object, .. } => self.expr(object),
                Expression::TernaryExpr { condition, consequent, alternate } => {
                    self.expr(condition);
                    self.expr(consequent);
                    self.expr(alternate);
                }
                Expression::IndexAccess { object, index } => {
                    self.expr(object);
                    self.expr(index);
                }
                Expression::ArrayLiteral { elements } => {
                    for x in elements {
                        self.expr(x);
                    }
                }
                _ => {}
            }
        }
        fn block(&mut self, stmts: &mut [Statement]) {
            self.scopes.push(HashMap::new());
            for st in stmts.iter_mut() {
                self.stmt(st);
            }
            self.scopes.pop();
        }
        fn stmt(&mut self, st: &mut Statement) {
            match st {
                Statement::VariableDecl { name, init, .. } => {
                    // The initializer is read before the new name is bound.
                    self.expr(init);
                    *name = self.declare(name);
                }
                Statement::Assignment { target, value, .. } => {
                    self.expr(target);
                    self.expr(value);
                }
                Statement::ExpressionStatement { expression, .. } => self.expr(expression),
                Statement::ReturnStatement { value, .. } => {
                    if let Some(v) = value {
                        self.expr(v);
                    }
                }
                Statement::IfStatement { condition, then_branch, else_branch, .. } => {
                    self.expr(condition);
                    self.block(then_branch);
                    if let Some(e) = else_branch {
                        self.block(e);
                    }
                }
                Statement::ForStatement { init, condition, update, body, .. } => {
                    // The loop variable is scoped to the loop (header and body).
                    self.scopes.push(HashMap::new());
                    self.stmt(init);
                    self.expr(condition);
                    self.block(body);
                    self.stmt(update);
                    self.scopes.pop();
                }
            }
        }
    }
    let root = m.params.iter().map(|p| (p.name.clone(), p.name.clone())).collect();
    let mut sc = Scoper { scopes: vec![root], seq: 0, props };
    let mut body = m.body.clone();
    for st in body.iter_mut() {
        sc.stmt(st);
    }
    body
}

/// Taint of the method's locals and parameters, from every binding in the
/// body (declaration or assignment, anywhere) plus one binding per parameter
/// (F-0178: every parameter, NONE included), run on the alpha-renamed body
/// (`scoped_body`). Order-blind on purpose within a name.
fn collect_locktime_locals(
    body: &[Statement],
    params: &HashMap<String, u8>,
    hr: Option<&SourceReturns>,
) -> HashMap<String, u8> {
    fn visit<'e>(stmts: &'e [Statement], binds: &mut Vec<(String, SourceBind<'e>)>) {
        for st in stmts {
            match st {
                Statement::VariableDecl { name, init, .. } => binds.push((name.clone(), SourceBind::Expr(init))),
                Statement::Assignment { target: Expression::Identifier { name, .. }, value, .. } => {
                    binds.push((name.clone(), SourceBind::Expr(value)))
                }
                Statement::IfStatement { then_branch, else_branch, .. } => {
                    visit(then_branch, binds);
                    if let Some(e) = else_branch {
                        visit(e, binds);
                    }
                }
                Statement::ForStatement { init, body, .. } => {
                    visit(std::slice::from_ref(init.as_ref()), binds);
                    visit(body, binds);
                }
                _ => {}
            }
        }
    }
    // F-0177: `t++` / `--t` (anywhere, at any depth) is one more binding of the
    // local `t`, derived from it, exactly as `t = t + 1n` is.
    fn incs_stmts<'e>(stmts: &'e [Statement], binds: &mut Vec<(String, SourceBind<'e>)>) {
        for st in stmts {
            match st {
                Statement::VariableDecl { init, .. } => incs(init, binds),
                Statement::Assignment { target, value, .. } => {
                    incs(target, binds);
                    incs(value, binds);
                }
                Statement::IfStatement { condition, then_branch, else_branch, .. } => {
                    incs(condition, binds);
                    incs_stmts(then_branch, binds);
                    if let Some(e) = else_branch {
                        incs_stmts(e, binds);
                    }
                }
                Statement::ForStatement { init, condition, update, body, .. } => {
                    incs_stmts(std::slice::from_ref(init.as_ref()), binds);
                    incs(condition, binds);
                    incs_stmts(std::slice::from_ref(update.as_ref()), binds);
                    incs_stmts(body, binds);
                }
                Statement::ReturnStatement { value, .. } => {
                    if let Some(v) = value {
                        incs(v, binds);
                    }
                }
                Statement::ExpressionStatement { expression, .. } => incs(expression, binds),
            }
        }
    }
    fn incs<'e>(e: &'e Expression, binds: &mut Vec<(String, SourceBind<'e>)>) {
        match e {
            Expression::IncrementExpr { operand, .. } | Expression::DecrementExpr { operand, .. } => {
                if let Expression::Identifier { name, .. } = operand.as_ref() {
                    binds.push((name.clone(), SourceBind::Expr(e)));
                }
                incs(operand, binds);
            }
            Expression::BinaryExpr { left, right, .. } => {
                incs(left, binds);
                incs(right, binds);
            }
            Expression::UnaryExpr { operand, .. } => incs(operand, binds),
            Expression::CallExpr { callee, args, .. } => {
                incs(callee, binds);
                for a in args {
                    incs(a, binds);
                }
            }
            Expression::MemberExpr { object, .. } => incs(object, binds),
            Expression::TernaryExpr { condition, consequent, alternate } => {
                incs(condition, binds);
                incs(consequent, binds);
                incs(alternate, binds);
            }
            Expression::IndexAccess { object, index } => {
                incs(object, binds);
                incs(index, binds);
            }
            Expression::ArrayLiteral { elements } => {
                for x in elements {
                    incs(x, binds);
                }
            }
            _ => {}
        }
    }
    let mut binds: Vec<(String, SourceBind)> =
        params.iter().map(|(n, lv)| (n.clone(), SourceBind::Level(*lv))).collect();
    visit(body, &mut binds);
    incs_stmts(body, &mut binds);
    let as_map = |t: &HashSet<String>| -> HashMap<String, u8> { t.iter().map(|n| (n.clone(), DIRECT)).collect() };
    solve_taint(
        &binds,
        |b, t| match b {
            SourceBind::Level(lv) => *lv != NONE,
            SourceBind::Expr(e) => expr_level(e, &as_map(t), hr) != NONE,
        },
        |b, d| match b {
            SourceBind::Level(lv) => *lv == DIRECT,
            SourceBind::Expr(e) => {
                is_read(e)
                    || matches!(e, Expression::Identifier { name, .. } if d.contains(name))
                    // A builtin call is never DIRECT (expr_level derives it); a
                    // helper call, bare or `this.`, is DIRECT when its return is.
                    || (matches!(e, Expression::CallExpr { .. }) && expr_level(e, &as_map(d), hr) == DIRECT)
            }
        },
    )
}

// ---------------------------------------------------------------------------
// --ir path
// ---------------------------------------------------------------------------

fn ref_of(v: &ANFValue) -> Option<&str> {
    match v {
        ANFValue::LoadConst { value: serde_json::Value::String(s) } => s.strip_prefix("@ref:"),
        _ => None,
    }
}

/// `bs[i]` is the ANF image of `currentBlockHeight()` (anf_lower.rs): a
/// `call extractLocktime` followed in the same block by `load_const 500000000;
/// bin_op < (bs[i], that const); assert (that compare)`. The assert runs on
/// every path through the block before any later use, so the read is a height
/// by construction and the `--ir` path does not count it as a locktime read
/// (nothing derived from it is a gate), as the source path does not count
/// `currentBlockHeight()`. Its assert still counts as a pin. Matches only that
/// exact four-binding shape. Mirrors `isSelfPinnedLocktimeRead`.
pub fn is_self_pinned_locktime_read(bs: &[ANFBinding], i: usize) -> bool {
    if i + 3 >= bs.len() {
        return false;
    }
    let (r, l, c, a) = (&bs[i], &bs[i + 1], &bs[i + 2], &bs[i + 3]);
    matches!(&r.value, ANFValue::Call { func, .. } if func == "extractLocktime")
        && matches!(&l.value, ANFValue::LoadConst { .. })
        && matches!(l.value.const_value(), Some(ConstValue::Int(n)) if n == BigInt::from(500_000_000i64))
        && matches!(&c.value, ANFValue::BinOp { op, left, right, .. }
            if op == "<" && *left == r.name && *right == l.name)
        && matches!(&a.value, ANFValue::Assert { value, .. } if *value == c.name)
}

/// D26 on the `--ir` path: `--ir` skips typecheck, so the rule is re-derived
/// from the ANF of every public method (stateless and stateful). Mirrors
/// `assertIrLocktimeDomain`.
pub fn assert_ir_locktime_domain(program: &ANFProgram) -> Result<(), String> {
    // Prefilter (as contract_reads_locktime): no extractLocktime call that is
    // not currentBlockHeight()'s self-pinned one, no gate.
    fn reads(bs: &[ANFBinding]) -> bool {
        bs.iter().enumerate().any(|(i, b)| match &b.value {
            ANFValue::Call { func, .. } => func == "extractLocktime" && !is_self_pinned_locktime_read(bs, i),
            ANFValue::If { then, else_branch, .. } => reads(then) || reads(else_branch),
            ANFValue::Loop { body, .. } => reads(body),
            _ => false,
        })
    }
    if !program.methods.iter().any(|m| reads(&m.body)) {
        return Ok(());
    }
    let privates: HashMap<&str, &ANFMethod> = program
        .methods
        .iter()
        .filter(|m| !m.is_public && m.name != "constructor")
        .map(|m| (m.name.as_str(), m))
        .collect();
    let returns = IrReturns {
        privates: privates.clone(),
        memo: std::cell::RefCell::new(HashMap::new()),
        in_progress: std::cell::RefCell::new(HashSet::new()),
    };
    let mut walk = IrWalk { privates, exits_of: HashMap::new(), in_progress: HashSet::new(), returns: &returns };
    for m in &program.methods {
        if !m.is_public || m.name == "constructor" {
            continue;
        }
        if walk.exits(m, &[]).unpinned(G, P) {
            return Err(locktime_domain_message(&m.name));
        }
    }
    Ok(())
}

struct IrWalk<'a> {
    privates: HashMap<&'a str, &'a ANFMethod>,
    exits_of: HashMap<String, PathSet>,
    in_progress: HashSet<String>,
    returns: &'a IrReturns<'a>,
}

/// A helper's RETURN level on the `--ir` path: the level of its last binding
/// (the value the inlined call yields), given its argument levels. A cycle
/// contributes NONE; `None` when the name is no private helper.
struct IrReturns<'a> {
    privates: HashMap<&'a str, &'a ANFMethod>,
    memo: std::cell::RefCell<HashMap<String, u8>>,
    in_progress: std::cell::RefCell<HashSet<String>>,
}

impl<'a> IrReturns<'a> {
    fn ret(&self, name: &str, arg_levels: &[u8]) -> Option<u8> {
        let m = *self.privates.get(name)?;
        let mut params = HashMap::new();
        for (i, p) in m.params.iter().enumerate() {
            let lv = arg_levels.get(i).copied().unwrap_or(NONE);
            if lv != NONE {
                params.insert(p.name.clone(), lv);
            }
        }
        let names: Vec<&str> = m.params.iter().map(|p| p.name.as_str()).collect();
        let key = helper_key(&m.name, &names, &params);
        if let Some(lv) = self.memo.borrow().get(&key) {
            return Some(*lv);
        }
        let Some(last) = m.body.last() else { return Some(NONE) };
        if !self.in_progress.borrow_mut().insert(key.clone()) {
            return Some(NONE);
        }
        let lv = IrGates::new(m, &params, self).level(&last.name);
        self.in_progress.borrow_mut().remove(&key);
        self.memo.borrow_mut().insert(key, lv);
        Some(lv)
    }
}

impl<'a> IrWalk<'a> {
    fn exits(&mut self, m: &'a ANFMethod, arg_levels: &[u8]) -> PathSet {
        let mut params = HashMap::new();
        for (i, p) in m.params.iter().enumerate() {
            let lv = arg_levels.get(i).copied().unwrap_or(NONE);
            if lv != NONE {
                params.insert(p.name.clone(), lv);
            }
        }
        let names: Vec<&str> = m.params.iter().map(|p| p.name.as_str()).collect();
        let key = helper_key(&m.name, &names, &params);
        if let Some(ex) = self.exits_of.get(&key) {
            return *ex;
        }
        if self.in_progress.contains(&m.name) {
            return PathSet::FRESH;
        }
        self.in_progress.insert(m.name.clone());
        let gates = IrGates::new(m, &params, self.returns);
        let ex = gates.run(&m.body, PathSet::FRESH, self);
        self.in_progress.remove(&m.name);
        self.exits_of.insert(key, ex);
        ex
    }
}

struct IrGates<'a> {
    /// Every binding of the method, by name (a name bound more than once keeps all its values).
    defs: HashMap<&'a str, Vec<&'a ANFValue>>,
    /// Taint level of every temp.
    taint: HashMap<String, u8>,
    /// The `bin_op <` of each currentBlockHeight() image: its read is no
    /// locktime read, but its assert still pins the domain on its path (the
    /// pin bounds the transaction's nLockTime, whichever read it is spelled on).
    self_pin_compares: HashSet<*const ANFValue>,
}

impl<'a> IrGates<'a> {
    fn new(method: &'a ANFMethod, params: &HashMap<String, u8>, returns: &IrReturns) -> Self {
        type Pinned = (HashSet<*const ANFValue>, HashSet<*const ANFValue>);
        fn index<'a>(
            bs: &'a [ANFBinding],
            defs: &mut HashMap<&'a str, Vec<&'a ANFValue>>,
            binds: &mut Vec<(String, &'a ANFValue)>,
            pinned: &mut Pinned,
        ) {
            for (i, b) in bs.iter().enumerate() {
                if is_self_pinned_locktime_read(bs, i) {
                    pinned.0.insert(&b.value as *const ANFValue);
                    pinned.1.insert(&bs[i + 2].value as *const ANFValue);
                }
                defs.entry(b.name.as_str()).or_default().push(&b.value);
                binds.push((b.name.clone(), &b.value));
                match &b.value {
                    ANFValue::If { then, else_branch, .. } => {
                        index(then, defs, binds, pinned);
                        index(else_branch, defs, binds, pinned);
                    }
                    ANFValue::Loop { body, .. } => index(body, defs, binds, pinned),
                    _ => {}
                }
            }
        }
        let mut defs = HashMap::new();
        let mut binds = Vec::new();
        // currentBlockHeight()'s reads (not locktime reads) and their compares.
        let mut pinned: Pinned = (HashSet::new(), HashSet::new());
        index(&method.body, &mut defs, &mut binds, &mut pinned);
        let (self_pinned, self_pin_compares) = pinned;
        let raw_read = |v: &ANFValue| !self_pinned.contains(&(v as *const ANFValue));
        let last = |arm: &[ANFBinding]| arm.last().map(|b| b.name.clone());
        let taint = solve_taint(
            &binds,
            |v, t| {
                if let Some(r) = ref_of(v) {
                    return t.contains(r);
                }
                match v {
                    ANFValue::Call { func, args, .. } => {
                        (func == "extractLocktime" && raw_read(v)) || args.iter().any(|a| t.contains(a))
                    }
                    ANFValue::LoadParam { name } => params.get(name).copied().unwrap_or(NONE) != NONE,
                    ANFValue::BinOp { op, left, right, .. } => propagates(op) && (t.contains(left) || t.contains(right)),
                    ANFValue::UnaryOp { op, operand, .. } => propagates_unary(op) && t.contains(operand),
                    ANFValue::If { then, else_branch, .. } => {
                        [last(then), last(else_branch)].iter().flatten().any(|n| t.contains(n))
                    }
                    // The inlined call yields the helper's return value: it
                    // carries the helper's locktime taint into the caller.
                    ANFValue::MethodCall { method, args, .. } => {
                        let levels: Vec<u8> = args.iter().map(|a| if t.contains(a) { DIRECT } else { NONE }).collect();
                        returns.ret(method, &levels).unwrap_or(NONE) != NONE
                    }
                    _ => false,
                }
            },
            |v, d| {
                if let Some(r) = ref_of(v) {
                    return d.contains(r);
                }
                match v {
                    ANFValue::Call { func, .. } => func == "extractLocktime" && raw_read(v),
                    ANFValue::LoadParam { name } => params.get(name).copied() == Some(DIRECT),
                    ANFValue::MethodCall { method, args, .. } => {
                        let levels: Vec<u8> = args.iter().map(|a| if d.contains(a) { DIRECT } else { NONE }).collect();
                        returns.ret(method, &levels) == Some(DIRECT)
                    }
                    _ => false,
                }
            },
        );
        IrGates { defs, taint, self_pin_compares }
    }

    fn level(&self, name: &str) -> u8 {
        self.taint.get(name).copied().unwrap_or(NONE)
    }

    fn literal(&self, name: &str) -> Option<BigInt> {
        let mut name = name;
        let mut seen = HashSet::new();
        while seen.insert(name) {
            let vs = self.defs.get(name)?;
            if vs.len() != 1 {
                return None;
            }
            let v = vs[0];
            if !matches!(v, ANFValue::LoadConst { .. }) {
                return None;
            }
            if let Some(ConstValue::Int(i)) = v.const_value() {
                return Some(i);
            }
            name = ref_of(v)?;
        }
        None
    }

    fn compare(&self, v: &ANFValue) -> Kind {
        let ANFValue::BinOp { op, left, right, .. } = v else { return Kind::None };
        let level = |x: &str| self.level(x);
        let literal = |x: &str| self.literal(x);
        classify_compare(op.as_str(), left.as_str(), right.as_str(), &level, &literal)
    }

    /// Does `assert(name)` imply a pin?
    fn asserted_pin<'s>(&'s self, name: &'s str, seen: &mut HashSet<&'s str>) -> bool {
        if !seen.insert(name) {
            return false;
        }
        let Some(vs) = self.defs.get(name) else { return false };
        if vs.len() != 1 {
            return false;
        }
        let v = vs[0];
        if self.compare(v) == Kind::Pin || self.self_pin_compares.contains(&(v as *const ANFValue)) {
            return true;
        }
        if let Some(r) = ref_of(v) {
            return self.asserted_pin(r, seen);
        }
        // `a && b` lowers to `if a then [..., b] else [false]`.
        if let ANFValue::If { cond, then, else_branch, .. } = v {
            if is_const_false_arm(else_branch) {
                if let Some(lastb) = then.last() {
                    return self.asserted_pin(cond, seen) || self.asserted_pin(&lastb.name, seen);
                }
            }
        }
        false
    }

    fn run(&self, bs: &'a [ANFBinding], states: PathSet, walk: &mut IrWalk<'a>) -> PathSet {
        let mut s = states;
        for b in bs {
            match &b.value {
                v @ ANFValue::BinOp { .. } => {
                    if self.compare(v) == Kind::Gate {
                        s = s.or_all(G);
                    }
                }
                ANFValue::Assert { value, .. } => {
                    if self.asserted_pin(value, &mut HashSet::new()) {
                        s = s.or_all(P);
                    }
                }
                ANFValue::MethodCall { method, args, .. } => {
                    if let Some(t) = walk.privates.get(method.as_str()).copied() {
                        let levels: Vec<u8> = args.iter().map(|a| self.level(a)).collect();
                        let ex = walk.exits(t, &levels);
                        s = s.compose_or(ex);
                    }
                }
                ANFValue::If { then, else_branch, .. } => {
                    let t = self.run(then, s, walk);
                    let e = self.run(else_branch, s, walk);
                    s = t.union(e);
                }
                ANFValue::Loop { body, .. } => {
                    let r = self.run(body, s, walk);
                    s = s.union(r);
                }
                _ => {}
            }
        }
        s
    }
}

fn is_const_false_arm(arm: &[ANFBinding]) -> bool {
    arm.len() == 1 && matches!(&arm[0].value, ANFValue::LoadConst { value: serde_json::Value::Bool(false) })
}
