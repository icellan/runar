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
//!
//! F-0459: a lower bound also has spellings that are no lower-bound compare
//! (`!(lt < H)`, `within`, `max(lt, H) === lt`, `-lt <= -H`, `if (lt < H) {
//! assert(false) }`). Each value carries a level (the `DIRECT`.. bits) saying
//! whether a boolean's true / false outcome relies on a large locktime, and a
//! second, stricter-only gate (`G2`) is charged where that outcome is consumed.

use std::collections::{HashMap, HashSet};

use num_bigint::BigInt;
use num_traits::Signed;

use super::ast::{BinaryOp, ContractNode, Expression, MethodNode, Statement, Visibility};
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
/// F-0459: gate by polarity seen / pin in any spelling seen / path cannot
/// complete. `RET` tags a returned state while the two arms of an `if` are walked.
const G2: u8 = 4;
const P2: u8 = 8;
const DEAD: u8 = 16;
const RET: u8 = 32;

/// A set of path states (each 0..=63) as a 64-bit mask.
#[derive(Clone, Copy, PartialEq, Eq)]
struct PathSet(u64);

impl PathSet {
    const EMPTY: PathSet = PathSet(0);
    /// `{0}`: a fresh path.
    const FRESH: PathSet = PathSet(1);

    fn is_empty(self) -> bool {
        self.0 == 0
    }
    fn states(self) -> impl Iterator<Item = u8> {
        (0u8..64).filter(move |x| self.0 & (1 << x) != 0)
    }
    fn of(states: impl Iterator<Item = u8>) -> PathSet {
        PathSet(states.fold(0, |m, x| m | (1 << x)))
    }
    fn union(self, o: PathSet) -> PathSet {
        PathSet(self.0 | o.0)
    }
    /// `{x | bits for x in self}`.
    fn or_all(self, bits: u8) -> PathSet {
        PathSet::of(self.states().map(|x| x | bits))
    }
    /// `{x | y for x in self, y in o}`.
    fn compose_or(self, o: PathSet) -> PathSet {
        PathSet::of(self.states().flat_map(|x| o.states().map(move |y| x | y)))
    }
    fn dead(self) -> bool {
        self.states().all(|x| x & DEAD != 0)
    }
    /// Some path carries a gate and no pin for it.
    fn unpinned(self) -> bool {
        self.states().any(|x| (x & G != 0 && x & P == 0) || (x & G2 != 0 && x & (P | P2 | DEAD) == 0))
    }
}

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
    fn negate(self) -> Cmp {
        match self {
            Cmp::Lt => Cmp::Ge,
            Cmp::Le => Cmp::Gt,
            Cmp::Gt => Cmp::Le,
            Cmp::Ge => Cmp::Lt,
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

// ---------------------------------------------------------------------------
// Levels (F-0459): what a value says about the locktime, as a bit set. Mirrors
// the "Levels" section of locktime-domain.ts.
// ---------------------------------------------------------------------------

type Level = i32;
/// No locktime read.
const NONE: Level = 0;
/// The read itself.
const DIRECT: Level = 1;
/// Derived from it: can grow / can shrink as the locktime grows.
const INC: Level = 2;
const DEC: Level = 4;
/// Derived so that even an EQUALITY on it can encode an order test.
const OPQ: Level = 8;
/// A boolean whose TRUE / FALSE outcome relies on a large locktime.
const BT: Level = 16;
const BF: Level = 32;
/// A boolean whose TRUE / FALSE outcome pins the locktime domain.
const PT: Level = 64;
const PF: Level = 128;
const ANY: Level = INC | DEC | OPQ;
const BOOL: Level = BT | BF | PT | PF;
/// A name whose bindings are not solved yet (`solve_levels` only).
const BOT: Level = -1;

/// A literal operand.
#[derive(Clone, PartialEq, Eq)]
enum Lit {
    Int(BigInt),
    Bool(bool),
    None,
}

impl Lit {
    fn int(&self) -> Option<&BigInt> {
        match self {
            Lit::Int(i) => Some(i),
            _ => None,
        }
    }
    fn boolean(&self) -> Option<bool> {
        match self {
            Lit::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn positive(&self) -> bool {
        self.int().is_some_and(|i| i.is_positive())
    }
}

/// Binary / unary operators whose result derives from their operands.
fn propagates(op: &str) -> bool {
    matches!(op, "+" | "-" | "*" | "/" | "%" | "&" | "|" | "^" | "<<" | ">>")
}
fn propagates_unary(op: &str) -> bool {
    matches!(op, "-" | "~")
}

fn bits(c: bool, v: Level) -> Level {
    if c {
        v
    } else {
        0
    }
}
fn path_bits(c: bool, v: u8) -> u8 {
    if c {
        v
    } else {
        0
    }
}

/// The value as a number operand: a direct read grows with itself; a boolean is opaque.
fn num(lv: Level) -> Level {
    if lv & BOOL != 0 {
        ANY
    } else {
        bits(lv & DIRECT != 0, INC) | (lv & ANY)
    }
}
fn flip_dir(lv: Level) -> Level {
    (lv & OPQ) | bits(lv & INC != 0, DEC) | bits(lv & DEC != 0, INC)
}
/// The value as a boolean: an opaque one may be an order test either way round.
fn as_bool(lv: Level) -> Level {
    (lv & BOOL) | bits(lv & OPQ != 0, BT | BF)
}
fn not_bits(lv: Level) -> Level {
    let b = as_bool(lv);
    bits(b & BT != 0, BF) | bits(b & BF != 0, BT) | bits(b & PT != 0, PF) | bits(b & PF != 0, PT)
}
/// A derived number (not the read itself): the operand of a failing operation.
fn is_derived(lv: Level) -> bool {
    lv > 0 && lv != DIRECT
}

/// Level of a name with several bindings (or a helper with several returns).
fn join_levels(levels: &[Level]) -> Level {
    if levels.len() == 1 {
        return levels[0];
    }
    let seen: Vec<Level> = levels.iter().copied().filter(|l| *l != BOT).collect();
    if seen.is_empty() {
        return if levels.is_empty() { NONE } else { BOT };
    }
    if seen.iter().all(|l| *l == DIRECT) {
        return DIRECT;
    }
    // Pins do not survive a join: two bindings may pin different domains.
    seen.iter().fold(NONE, |a, l| a | bits(l & DIRECT != 0, INC) | (l & (ANY | BT | BF)))
}

/// Least solution of the names' levels from their bindings, order-blind.
fn solve_levels<B>(binds: &[(String, B)], level: impl Fn(&B, &HashMap<String, Level>) -> Level) -> HashMap<String, Level> {
    let mut names: Vec<&str> = Vec::new();
    let mut of: HashMap<&str, Vec<&B>> = HashMap::new();
    for (name, b) in binds {
        let list = of.entry(name).or_default();
        if list.is_empty() {
            names.push(name);
        }
        list.push(b);
    }
    let mut env: HashMap<String, Level> = names.iter().map(|n| (n.to_string(), BOT)).collect();
    let mut changed = true;
    while changed {
        changed = false;
        for n in &names {
            let levels: Vec<Level> = of[n].iter().map(|b| level(b, &env)).collect();
            let lv = join_levels(&levels);
            if env[*n] != lv {
                env.insert(n.to_string(), lv);
                changed = true;
            }
        }
    }
    // A name bound only to itself has no value: fail closed.
    for lv in env.values_mut() {
        if *lv == BOT {
            *lv = ANY;
        }
    }
    env
}

/// Boolean bits of `l <op> r`; `lower_is_gate` counts what the first rule
/// already charges at the compare.
fn order_bits(op: Cmp, l: Level, r: Level, ll: &Lit, rl: &Lit, lower_is_gate: bool) -> Level {
    let side = |lv: Level, o: Cmp, other: &Lit| -> Level {
        if lv == NONE {
            return 0;
        }
        if lv == DIRECT {
            let (t, f) = (classify(o, other.int()), classify(o.negate(), other.int()));
            return bits(t == Kind::Gate && lower_is_gate, BT)
                | bits(t == Kind::Pin, PT)
                | bits(f == Kind::Gate, BF)
                | bits(f == Kind::Pin, PF);
        }
        let n = num(lv);
        if o.lower() {
            bits(lower_is_gate, BT) | bits(n & DEC != 0, BF)
        } else {
            bits(n & DEC != 0, BT) | bits(n & INC != 0, BF)
        }
    };
    side(l, op, rl) | side(r, op.flip(), ll)
}

/// Level of `c ? t : e`; a literal arm makes it a boolean value of `c` (`&&` /
/// `||` are two such shapes). `tl` / `el` are the arms' boolean literals.
fn ternary_level(c: Level, t: Level, e: Level, tl: Option<bool>, el: Option<bool>) -> Level {
    if c == BOT || t == BOT || e == BOT {
        return BOT;
    }
    let mut out = if (t | e) & BOOL != 0 { (t | e) & ANY } else { num(t) | num(e) };
    out |= (t | e) & (BT | BF);
    if tl.is_none() && el.is_none() {
        return out;
    }
    let b = as_bool(c);
    let on = |bit: Level| b & bit != 0;
    let (t_f, t_t, e_f, e_t) = (tl == Some(false), tl == Some(true), el == Some(false), el == Some(true));
    out |= bits((!t_f && !e_t && on(BT)) || (!e_f && !t_t && on(BF)), BT);
    out |= bits((!t_t && !e_f && on(BT)) || (!e_t && !t_f && on(BF)), BF);
    // A pin needs the outcome to have ONE way: two ways may pin two domains.
    if (e_f && !t_f && (on(PT) || t & PT != 0)) || (t_f && !e_f && (on(PF) || e & PT != 0)) {
        out = (out | PT) & !BT;
    }
    if (e_t && !t_t && (on(PT) || t & PF != 0)) || (t_t && !e_t && (on(PF) || e & PF != 0)) {
        out = (out | PF) & !BF;
    }
    out
}

/// Level of a binary operation from its operands' levels and literal values.
fn binary_level(op: &str, l: Level, r: Level, ll: &Lit, rl: &Lit) -> Level {
    if l == BOT || r == BOT {
        return BOT;
    }
    match op {
        "&&" => return ternary_level(l, r, NONE, rl.boolean(), Some(false)),
        "||" => return ternary_level(l, NONE, r, Some(true), rl.boolean()),
        _ => {}
    }
    if l == NONE && r == NONE {
        return NONE;
    }
    if let Some(c) = Cmp::from_str(op) {
        return order_bits(c, l, r, ll, rl, false);
    }
    match op {
        "===" | "!==" => {
            let keep = op == "===";
            let (lit, other) = if rl.boolean().is_some() { (rl.boolean(), l) } else { (ll.boolean(), r) };
            match lit {
                Some(b) if b == keep => as_bool(other),
                Some(_) => not_bits(other),
                None => bits((l | r) & (OPQ | BT | BF) != 0, BT | BF),
            }
        }
        "+" => num(l) | num(r),
        "-" => num(l) | flip_dir(num(r)),
        "*" if rl.positive() => num(l),
        "*" if ll.positive() => num(r),
        "/" if rl.positive() => num(l) | OPQ,
        _ => bits(propagates(op), ANY),
    }
}

fn unary_level(op: &str, lv: Level) -> Level {
    match op {
        _ if lv == BOT || lv == NONE => lv,
        "!" => not_bits(lv),
        "-" => flip_dir(num(lv)),
        _ => bits(propagates_unary(op), ANY),
    }
}

/// Builtins that carry their argument exactly (an encoding, a hash, a
/// signature check): equality stays exact.
fn is_exact_builtin(name: &str) -> bool {
    matches!(
        name,
        "num2bin" | "bin2num" | "int2str" | "pack" | "unpack" | "cat" | "reverseBytes" | "toByteString" | "sha256"
            | "ripemd160" | "hash160" | "hash256" | "sha256Compress" | "sha256Finalize" | "blake3Compress"
            | "blake3Hash" | "checkSig" | "checkMultiSig"
    ) || name.starts_with("verify")
}

/// Level of a builtin call.
fn builtin_level(name: &str, args: &[Level], lits: &[Lit]) -> Level {
    if args.contains(&BOT) {
        return BOT;
    }
    if args.iter().all(|a| *a == NONE) {
        return NONE;
    }
    if name == "within" && args.len() == 3 {
        // within(x, lo, hi) is x >= lo && x < hi.
        let b = order_bits(Cmp::Ge, args[0], args[1], &lits[0], &lits[1], true)
            | order_bits(Cmp::Lt, args[0], args[2], &lits[0], &lits[2], true);
        return INC | DEC | (b & (BF | PT)) | bits(b & PT == 0, b & BT);
    }
    let opaque = args.iter().any(|a| a & (OPQ | BOOL) != 0);
    match name {
        "bool" => INC | DEC | bits(opaque, BT | BF),
        "min" | "max" => args.iter().fold(OPQ, |a, l| a | num(*l)),
        _ if is_exact_builtin(name) => INC | DEC | bits(opaque, OPQ),
        _ => ANY,
    }
}

/// Argument positions at which a builtin FAILS the script for a negative (or
/// too small) value.
fn fails_negative(name: &str) -> &'static [usize] {
    match name {
        "sqrt" | "log2" => &[0],
        "pow" | "left" | "right" | "split" | "num2bin" | "int2str" => &[1],
        "substr" => &[1, 2],
        _ => &[],
    }
}
/// The argument position at which a builtin FAILS the script for zero.
fn fails_zero(name: &str) -> Option<usize> {
    match name {
        "safediv" | "safemod" | "divmod" | "ecModReduce" => Some(1),
        "mulDiv" => Some(2),
        _ => None,
    }
}

/// Does this builtin call consume a boolean hazard, or fail for a small locktime?
fn call_consumes(name: &str, args: &[Level]) -> bool {
    args.iter().any(|a| a & (BT | BF) != 0)
        || fails_negative(name).iter().any(|i| args.get(*i).is_some_and(|a| is_derived(*a)))
        || fails_zero(name).and_then(|i| args.get(i)).is_some_and(|a| a & OPQ != 0)
}

/// Does this operator fail for a small locktime (zero divisor, negative shift)?
fn op_fails(op: &str, r: Level) -> bool {
    match op {
        "/" | "%" => r & OPQ != 0,
        "<<" | ">>" => is_derived(r),
        _ => false,
    }
}

/// States after `assert(v)`.
fn assert_states(s: PathSet, lv: Level, lit: &Lit) -> PathSet {
    if *lit == Lit::Bool(false) {
        return s.or_all(DEAD);
    }
    let b = as_bool(lv);
    s.or_all(path_bits(b & BT != 0, G2) | path_bits(b & PT != 0, P2))
}

/// The states the two arms of `if (c)` are entered with: each is charged when
/// the condition enters it on a large locktime (not when `value_only`: the
/// result carries it).
fn enter_arms(s: PathSet, cond: Level, value_only: bool) -> (PathSet, PathSet) {
    let c = if value_only { 0 } else { as_bool(cond) };
    (s.or_all(path_bits(c & BT != 0, G2)), s.or_all(path_bits(c & BF != 0, G2)))
}

/// The arms' exit states joined: an arm that cannot complete asserts the other outcome.
fn join_arms(t: PathSet, e: PathSet, cond: Level, value_only: bool) -> PathSet {
    let c = if value_only { 0 } else { as_bool(cond) };
    if t.dead() && c & PF != 0 {
        t.union(e.or_all(P2))
    } else if e.dead() && c & PT != 0 {
        t.or_all(P2).union(e)
    } else {
        t.union(e)
    }
}

/// Classify a compare given its operands' taint levels: a direct read
/// classifies against the other side's literal; a derived value is a gate
/// under any lower bound and never a pin. A gate on either side wins.
fn classify_compare<T: ?Sized>(
    op: &str,
    left: &T,
    right: &T,
    level: &dyn Fn(&T) -> Level,
    literal: &dyn Fn(&T) -> Option<BigInt>,
) -> Kind {
    let Some(op) = Cmp::from_str(op) else { return Kind::None };
    let side = |lv: Level, o: Cmp, other: &T| -> Kind {
        match lv {
            NONE => Kind::None,
            DIRECT => classify(o, literal(other).as_ref()),
            _ if o.lower() => Kind::Gate,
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

fn helper_key(name: &str, params: &[&str], levels: &HashMap<String, Level>) -> String {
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
    SourceGates::new(contract).exits(method, HashMap::new()).unpinned()
}

/// Level of a private helper's RETURN value given its argument levels: its
/// `return` expressions joined (the rule a local with several bindings
/// follows). A call cycle contributes NONE; `None` when the name is no private helper. Mirrors
/// `SourceGates.helperReturn` in locktime-domain.ts.
struct SourceReturns<'a> {
    privates: HashMap<&'a str, &'a MethodNode>,
    memo: std::cell::RefCell<HashMap<String, Level>>,
    in_progress: std::cell::RefCell<HashSet<String>>,
    /// F-0178 round 2: the contract's property names (see `scoped_body`).
    props: HashSet<&'a str>,
}

impl<'a> SourceReturns<'a> {
    fn ret(&self, name: &str, arg_levels: &[Level]) -> Option<Level> {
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
        let levels: Vec<Level> = return_expressions(&body).iter().map(|r| expr_level(r, &locals, Some(self))).collect();
        self.in_progress.borrow_mut().remove(&key);
        let lv = join_levels(&levels);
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
    locals: HashMap<String, Level>,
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

    fn exits(&mut self, method: &MethodNode, params: HashMap<String, Level>) -> PathSet {
        let body = scoped_body(method, &self.returns.props);
        let locals = collect_locktime_locals(&body, &seed_params(method, &params), Some(&self.returns));
        let saved = std::mem::replace(&mut self.locals, locals);
        let (live, returned) = self.stmts(&body, PathSet::FRESH);
        self.locals = saved;
        live.union(returned)
    }

    fn level(&self, e: &Expression) -> Level {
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
                let s = self.expr(value, s);
                // F-0459: a boolean stored in a property leaves the analysis.
                let out = !matches!(target, Expression::Identifier { .. }) && self.level(value) & (BT | BF) != 0;
                (s.or_all(path_bits(out, G2)), none)
            }
            Statement::ExpressionStatement { expression, .. } => (self.expr(expression, states), none),
            Statement::VariableDecl { init, .. } => (self.expr(init, states), none),
            Statement::ReturnStatement { value, .. } => match value {
                Some(v) => (none, self.expr(v, states)),
                None => (none, states),
            },
            Statement::IfStatement { condition, then_branch, else_branch, .. } => {
                let c = self.expr(condition, states);
                let cond = self.level(condition);
                let (tin, ein) = enter_arms(c, cond, false);
                let (tl, tr) = self.stmts(then_branch, tin);
                let (el, er) = match else_branch {
                    Some(e) => self.stmts(e, ein),
                    None => (ein, none),
                };
                // A returned state is tagged RET while the arms are joined.
                let out = join_arms(tl.union(tr.or_all(RET)), el.union(er.or_all(RET)), cond, false);
                (
                    PathSet::of(out.states().filter(|x| x & RET == 0)),
                    PathSet::of(out.states().filter(|x| x & RET != 0).map(|x| x & !RET)),
                )
            }
            Statement::ForStatement { init, condition, update, body, .. } => {
                let (il, ir) = self.stmt(init, states);
                let c = self.expr(condition, il);
                let c = c.or_all(path_bits(as_bool(self.level(condition)) & (BT | BF) != 0, G2));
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
                let is_assert = is_call_to(e, "assert");
                if let (true, Some(a)) = (is_assert || is_call_to(e, "exit"), args.first()) {
                    let s = assert_states(s, self.level(a), &source_lit(a));
                    return s.or_all(path_bits(is_assert && self.asserted_pin(a), P));
                }
                // A bare `h(...)` resolves to the private method first, as the
                // ANF lowerer resolves it (F-0175): it is how the Solidity,
                // Move, Java, Go, Rust, Python and Zig surfaces spell a helper call.
                let levels: Vec<Level> = args.iter().map(|a| self.level(a)).collect();
                if let Some(helper) = helper_call_name(callee, args).and_then(|n| self.privates.get(n).copied()) {
                    let ex = self.helper(helper, &levels);
                    return s.compose_or(ex);
                }
                let builtin = match callee.as_ref() {
                    Expression::Identifier { name, .. } => name.as_str(),
                    _ => "",
                };
                s.or_all(path_bits(call_consumes(builtin, &levels), G2))
            }
            // The right operand of && / || runs on some paths only: union the
            // paths that skip it with the paths through it, as the ternary
            // case does (F-0175 review B2). Otherwise a pin helper there
            // pinned every path.
            Expression::BinaryExpr { op: op @ (BinaryOp::And | BinaryOp::Or), left, right, .. } => {
                let l = self.expr(left, states);
                // F-0459: the outcome carries the left operand's polarity, but
                // a private helper on the right can have effects: that is a path.
                let c = if self.calls_helper(right) { as_bool(self.level(left)) } else { 0 };
                let bit = if matches!(op, BinaryOp::And) { BT } else { BF };
                let r = self.expr(right, l.or_all(path_bits(c & bit != 0, G2)));
                l.union(r)
            }
            Expression::BinaryExpr { op, left, right, .. } => {
                let s = self.expr(left, states);
                let s = self.expr(right, s);
                if op_fails(op.as_str(), self.level(right)) {
                    return s.or_all(G2);
                }
                if self.compare(e) == Kind::Gate {
                    s.or_all(G)
                } else {
                    s
                }
            }
            Expression::UnaryExpr { operand, .. } => self.expr(operand, states),
            Expression::TernaryExpr { condition, consequent, alternate } => {
                let c = self.expr(condition, states);
                let literal_arm = source_lit(consequent).boolean().is_some() || source_lit(alternate).boolean().is_some();
                let value_only = literal_arm && !self.calls_helper(consequent) && !self.calls_helper(alternate);
                let cond = self.level(condition);
                let (tin, ein) = enter_arms(c, cond, value_only);
                let t = self.expr(consequent, tin);
                let a = self.expr(alternate, ein);
                join_arms(t, a, cond, value_only)
            }
            Expression::IndexAccess { object, index } => {
                let s = self.expr(object, states);
                let s = self.expr(index, s);
                s.or_all(path_bits(is_derived(self.level(index)), G2))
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

    /// True iff `e` calls a private helper anywhere.
    fn calls_helper(&self, e: &Expression) -> bool {
        let c = |x: &Expression| self.calls_helper(x);
        match e {
            Expression::CallExpr { callee, args, .. } => {
                helper_call_name(callee, args).is_some_and(|n| self.privates.contains_key(n)) || c(callee) || args.iter().any(c)
            }
            Expression::BinaryExpr { left, right, .. } => c(left) || c(right),
            Expression::UnaryExpr { operand, .. }
            | Expression::IncrementExpr { operand, .. }
            | Expression::DecrementExpr { operand, .. } => c(operand),
            Expression::MemberExpr { object, .. } => c(object),
            Expression::TernaryExpr { condition, consequent, alternate } => c(condition) || c(consequent) || c(alternate),
            Expression::IndexAccess { object, index } => c(object) || c(index),
            Expression::ArrayLiteral { elements } => elements.iter().any(c),
            _ => false,
        }
    }

    fn helper(&mut self, m: &'a MethodNode, arg_levels: &[Level]) -> PathSet {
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

fn source_lit(e: &Expression) -> Lit {
    match e {
        Expression::BigIntLiteral { value } => Lit::Int(value.clone()),
        Expression::BoolLiteral { value } => Lit::Bool(*value),
        _ => Lit::None,
    }
}

/// Level of a source expression, given the levels of the names in scope. Each
/// operand is read once (#326).
fn expr_level(e: &Expression, names: &HashMap<String, Level>, hr: Option<&SourceReturns>) -> Level {
    if is_read(e) {
        return DIRECT;
    }
    let of = |x: &Expression| expr_level(x, names, hr);
    match e {
        Expression::Identifier { name, .. } => names.get(name).copied().unwrap_or(NONE),
        Expression::BinaryExpr { op, left, right, .. } => {
            binary_level(op.as_str(), of(left), of(right), &source_lit(left), &source_lit(right))
        }
        Expression::UnaryExpr { op, operand, .. } => unary_level(op.as_str(), of(operand)),
        // F-0177: a `++`/`--` value carries its operand's taint, as `t + 1n` does.
        Expression::IncrementExpr { operand, .. } | Expression::DecrementExpr { operand, .. } => {
            binary_level("+", of(operand), NONE, &Lit::None, &Lit::None)
        }
        Expression::TernaryExpr { condition, consequent, alternate } => ternary_level(
            of(condition),
            of(consequent),
            of(alternate),
            source_lit(consequent).boolean(),
            source_lit(alternate).boolean(),
        ),
        Expression::IndexAccess { object, index } => builtin_level("", &[of(object), of(index)], &[]),
        Expression::ArrayLiteral { elements } => {
            builtin_level("", &elements.iter().map(of).collect::<Vec<_>>(), &[])
        }
        // A private helper's return carries the locktime taint into the
        // caller (inlined, `this.height()` IS its returned expression). A bare
        // `h(...)` naming a private method is that helper too (F-0175), as the
        // ANF lowerer resolves it.
        Expression::CallExpr { callee, args, .. } => {
            let levels: Vec<Level> = args.iter().map(of).collect();
            if levels.contains(&BOT) {
                return BOT;
            }
            if let (Some(name), Some(hr)) = (helper_call_name(callee, args), hr) {
                if let Some(lv) = hr.ret(name, &levels) {
                    return lv;
                }
            }
            // A builtin (identifier callee) derives from its arguments.
            match callee.as_ref() {
                Expression::Identifier { name, .. } => {
                    builtin_level(name, &levels, &args.iter().map(source_lit).collect::<Vec<_>>())
                }
                _ => NONE,
            }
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
    Level(Level),
}

/// F-0178: every parameter of `m`, at the level its call passes it (NONE for a
/// public method's, or an untainted argument). Each is one binding of its
/// name, so a parameter that is also assigned a locktime read is DERIVED
/// (bound to both), never DIRECT. Mirrors `seedParams` in locktime-domain.ts.
fn seed_params(m: &MethodNode, params: &HashMap<String, Level>) -> HashMap<String, Level> {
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
    params: &HashMap<String, Level>,
    hr: Option<&SourceReturns>,
) -> HashMap<String, Level> {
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
                Statement::ForStatement { init, body, update, .. } => {
                    visit(std::slice::from_ref(init.as_ref()), binds);
                    visit(body, binds);
                    visit(std::slice::from_ref(update.as_ref()), binds);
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
    solve_levels(&binds, |b, env| match b {
        SourceBind::Level(lv) => *lv,
        SourceBind::Expr(e) => expr_level(e, env, hr),
    })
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
        if walk.exits(m, &[]).unpinned() {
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
    memo: std::cell::RefCell<HashMap<String, Level>>,
    in_progress: std::cell::RefCell<HashSet<String>>,
}

impl<'a> IrReturns<'a> {
    fn ret(&self, name: &str, arg_levels: &[Level]) -> Option<Level> {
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
    fn exits(&mut self, m: &'a ANFMethod, arg_levels: &[Level]) -> PathSet {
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
    taint: HashMap<String, Level>,
    /// The `bin_op <` of each currentBlockHeight() image: its read is no
    /// locktime read, but its assert still pins the domain on its path (the
    /// pin bounds the transaction's nLockTime, whichever read it is spelled on).
    self_pin_compares: HashSet<*const ANFValue>,
    param_names: HashSet<&'a str>,
}

impl<'a> IrGates<'a> {
    fn new(method: &'a ANFMethod, params: &HashMap<String, Level>, returns: &IrReturns) -> Self {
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
                // Nested bindings first: an `if` value is read from its arms' last ones.
                match &b.value {
                    ANFValue::If { then, else_branch, .. } => {
                        index(then, defs, binds, pinned);
                        index(else_branch, defs, binds, pinned);
                    }
                    ANFValue::Loop { body, .. } => index(body, defs, binds, pinned),
                    _ => {}
                }
                defs.entry(b.name.as_str()).or_default().push(&b.value);
                binds.push((b.name.clone(), &b.value));
            }
        }
        let mut defs = HashMap::new();
        let mut binds = Vec::new();
        // currentBlockHeight()'s reads (not locktime reads) and their compares.
        let mut pinned: Pinned = (HashSet::new(), HashSet::new());
        index(&method.body, &mut defs, &mut binds, &mut pinned);
        let (self_pinned, self_pin_compares) = pinned;
        let raw_read = |v: &ANFValue| !self_pinned.contains(&(v as *const ANFValue));
        let param_names = method.params.iter().map(|p| p.name.as_str()).collect();
        let mut g = IrGates { defs, taint: HashMap::new(), self_pin_compares, param_names };
        g.taint = solve_levels(&binds, |v, env| {
            let of = |n: &str| env.get(n).copied().unwrap_or(NONE);
            let last = |arm: &[ANFBinding]| arm.last().map_or(NONE, |b| of(&b.name));
            if let Some(r) = ref_of(v) {
                return of(r);
            }
            match v {
                ANFValue::Call { func, .. } if func == "extractLocktime" => bits(raw_read(v), DIRECT),
                ANFValue::Call { func, args, .. } => builtin_level(
                    func,
                    &args.iter().map(|a| of(a)).collect::<Vec<_>>(),
                    &args.iter().map(|a| g.lit(a)).collect::<Vec<_>>(),
                ),
                // A reassigned parameter is bound under its own name, and read
                // back with load_param all the same (F-0459, X-0024).
                ANFValue::LoadParam { name } => {
                    let own = params.get(name).copied().unwrap_or(NONE);
                    env.get(name).map_or(own, |lv| join_levels(&[own, *lv]))
                }
                ANFValue::BinOp { op, left, right, .. } => {
                    binary_level(op, of(left), of(right), &g.lit(left), &g.lit(right))
                }
                ANFValue::UnaryOp { op, operand, .. } => unary_level(op, of(operand)),
                ANFValue::If { cond, then, else_branch, .. } => {
                    let (tl, el) = g.value_arms(then, else_branch);
                    ternary_level(of(cond), last(then), last(else_branch), tl, el)
                }
                ANFValue::ArrayLiteral { elements } => {
                    builtin_level("", &elements.iter().map(|a| of(a)).collect::<Vec<_>>(), &[])
                }
                // The inlined call yields the helper's return value: it
                // carries the helper's locktime taint into the caller.
                ANFValue::MethodCall { method, args, .. } => {
                    let levels: Vec<Level> = args.iter().map(|a| of(a)).collect();
                    if levels.contains(&BOT) {
                        return BOT;
                    }
                    returns.ret(method, &levels).unwrap_or(NONE)
                }
                _ => NONE,
            }
        });
        g
    }

    /// The boolean literal each arm of a VALUE `if` is (`&&`, `||`, a ternary
    /// with a literal arm). An arm that assigns a name the method binds
    /// elsewhere (or a parameter) is a statement, not a value.
    fn value_arms(&self, then: &[ANFBinding], else_branch: &[ANFBinding]) -> (Option<bool>, Option<bool>) {
        let arm = |bs: &[ANFBinding]| match bs {
            [ANFBinding { name, value: ANFValue::LoadConst { value: serde_json::Value::Bool(b) }, .. }]
                if self.defs.get(name.as_str()).map_or(0, |d| d.len()) == 1
                    && !self.param_names.contains(name.as_str()) =>
            {
                Some(*b)
            }
            _ => None,
        };
        if then.is_empty() || else_branch.is_empty() {
            (None, None)
        } else {
            (arm(then), arm(else_branch))
        }
    }

    fn level(&self, name: &str) -> Level {
        self.taint.get(name).copied().unwrap_or(NONE)
    }

    fn literal(&self, name: &str) -> Option<BigInt> {
        self.lit(name).int().cloned()
    }

    /// The bigint or boolean constant a temp is bound to.
    fn lit(&self, name: &str) -> Lit {
        let mut name = name;
        let mut seen = HashSet::new();
        while seen.insert(name) {
            let v = match self.defs.get(name).map(|vs| vs.as_slice()) {
                Some([v @ ANFValue::LoadConst { .. }]) => *v,
                _ => return Lit::None,
            };
            match v.const_value() {
                Some(ConstValue::Int(i)) => return Lit::Int(i),
                Some(ConstValue::Bool(b)) => return Lit::Bool(b),
                _ => {}
            }
            let Some(r) = ref_of(v) else { return Lit::None };
            name = r;
        }
        Lit::None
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
                v @ ANFValue::BinOp { op, right, .. } => {
                    if self.compare(v) == Kind::Gate {
                        s = s.or_all(G);
                    }
                    s = s.or_all(path_bits(op_fails(op, self.level(right)), G2));
                }
                ANFValue::Call { func, args, .. } => {
                    let levels: Vec<Level> = args.iter().map(|a| self.level(a)).collect();
                    s = match args.first() {
                        Some(a) if func == "exit" => assert_states(s, levels[0], &self.lit(a)),
                        _ => s.or_all(path_bits(call_consumes(func, &levels), G2)),
                    };
                }
                ANFValue::UpdateProp { value, .. } => {
                    s = s.or_all(path_bits(self.level(value) & (BT | BF) != 0, G2));
                }
                ANFValue::AddOutput { state_values, .. } => {
                    s = s.or_all(path_bits(state_values.iter().any(|a| self.level(a) & (BT | BF) != 0), G2));
                }
                ANFValue::Assert { value, .. } => {
                    s = assert_states(s, self.level(value), &self.lit(value));
                    if self.asserted_pin(value, &mut HashSet::new()) {
                        s = s.or_all(P);
                    }
                }
                ANFValue::MethodCall { method, args, .. } => {
                    if let Some(t) = walk.privates.get(method.as_str()).copied() {
                        let levels: Vec<Level> = args.iter().map(|a| self.level(a)).collect();
                        let ex = walk.exits(t, &levels);
                        s = s.compose_or(ex);
                    }
                }
                ANFValue::If { cond, then, else_branch, .. } => {
                    let value_only = self.value_arms(then, else_branch) != (None, None)
                        && !calls_helper(then)
                        && !calls_helper(else_branch);
                    let cond = self.level(cond);
                    let (tin, ein) = enter_arms(s, cond, value_only);
                    let t = self.run(then, tin, walk);
                    let e = self.run(else_branch, ein, walk);
                    s = join_arms(t, e, cond, value_only);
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

/// True iff a method_call sits anywhere in `bs`.
fn calls_helper(bs: &[ANFBinding]) -> bool {
    bs.iter().any(|b| match &b.value {
        ANFValue::MethodCall { .. } => true,
        ANFValue::If { then, else_branch, .. } => calls_helper(then) || calls_helper(else_branch),
        ANFValue::Loop { body, .. } => calls_helper(body),
        _ => false,
    })
}

fn is_const_false_arm(arm: &[ANFBinding]) -> bool {
    arm.len() == 1 && matches!(&arm[0].value, ANFValue::LoadConst { value: serde_json::Value::Bool(false) })
}
