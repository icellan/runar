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
//!
//! Not seen here (full list in locktime-domain.ts): a locktime equated with
//! `continuationAmount()` and a gate on that amount, which this source rule accepts
//! (as do the other tiers except Go) and every --ir path refuses. And the plain
//! read as a size argument, `num2bin(x, lt)`, in every tier and on --ir.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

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
/// A number or byte string that carries the locktime (a boolean carries only BOOL bits).
fn carries(lv: Level) -> bool {
    lv > 0 && lv & (DIRECT | ANY) != 0
}
/// A value the analysis may not lose sight of: it carries the locktime, or a boolean hazard.
fn escapes(lv: Level) -> bool {
    lv > 0 && lv & (DIRECT | ANY | BT | BF) != 0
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

/// Hashes and signature checks: an equality on the result is an equality on the
/// argument, whatever it encodes.
fn is_hash_builtin(name: &str) -> bool {
    matches!(
        name,
        "sha256" | "ripemd160" | "hash160" | "hash256" | "sha256Compress" | "sha256Finalize" | "blake3Compress"
            | "blake3Hash" | "checkSig" | "checkMultiSig"
    ) || name.starts_with("verify")
}
/// Builtins whose result is a boolean.
fn returns_boolean(name: &str) -> bool {
    matches!(name, "within" | "bool" | "checkSig" | "checkMultiSig" | "checkPreimage")
        || name.starts_with("verify")
        || name.ends_with("OnCurve")
}
/// Encodings: exact for the read itself. An encoding of a DERIVED number is
/// opaque: `bin2num(cat(num2bin(x, 4n), toByteString('00'))) === x` is `x >= 0`.
fn is_encode_builtin(name: &str) -> bool {
    matches!(
        name,
        "num2bin" | "bin2num" | "int2str" | "pack" | "unpack" | "cat" | "reverseBytes" | "toByteString"
    )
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
        _ if is_hash_builtin(name) => INC | DEC | bits(opaque, OPQ),
        _ if is_encode_builtin(name) => INC | DEC | bits(args.iter().any(|a| is_derived(*a)), OPQ),
        _ => ANY,
    }
}

/// Builtins that cannot fail the script, whatever their arguments (audited;
/// every other one may).
fn never_fails(name: &str) -> bool {
    matches!(
        name,
        "sha256" | "ripemd160" | "hash160" | "hash256" | "len" | "cat" | "pack" | "unpack" | "bin2num"
            | "toByteString" | "abs" | "min" | "max" | "within" | "sign" | "bool"
    )
}
/// The argument position at which a builtin fails only for zero.
fn fails_zero(name: &str) -> Option<usize> {
    match name {
        "safediv" | "safemod" | "divmod" | "ecModReduce" => Some(1),
        "mulDiv" => Some(2),
        _ => None,
    }
}

/// Does this builtin call consume a boolean hazard, or may it fail for a small locktime?
fn call_consumes(name: &str, args: &[Level]) -> bool {
    if args.iter().any(|a| a & (BT | BF) != 0) {
        return true;
    }
    match fails_zero(name) {
        Some(i) => args.get(i).is_some_and(|a| a & OPQ != 0),
        None => !never_fails(name) && args.iter().any(|a| is_derived(*a)),
    }
}

/// Does this operator fail for a small locktime? A zero divisor; or an operator
/// on the BYTES of a value: OP_AND / OP_OR / OP_XOR abort when their operands
/// differ in length, and the length of a number is its magnitude. OP_LSHIFT /
/// OP_RSHIFT / OP_INVERT abort by themselves only on a negative count, but all
/// of them can leave a number that is not minimally encoded, which aborts the
/// next numeric opcode where minimal encoding is enforced.
///
/// One that computes with a boolean hazard (only --ir can: `b & 0`, `1 / !b`) is
/// read as one that does.
fn op_fails(op: &str, l: Level, r: Level) -> bool {
    if matches!(op, "===" | "!==" | "&&" | "||" | "!") {
        return false;
    }
    if [l, r].iter().any(|lv| *lv > 0 && lv & (BT | BF) != 0) {
        return true;
    }
    match op {
        "/" | "%" => r & OPQ != 0,
        "&" | "|" | "^" | "~" => carries(l) || carries(r),
        "<<" | ">>" => carries(l) || is_derived(r),
        _ => false,
    }
}

/// May this operator fail at all, given its right operand's literal?
///
/// A byte operator anywhere in the contract can leave a number that is not
/// minimally encoded, in a local, a property, a helper's parameter or return
/// value, and the next numeric opcode aborts on it. Where it flows is not
/// followed: in such a contract every operator and builtin counts as able to fail.
fn op_may_fail(op: &str, rl: &Lit, byte_ops: bool) -> bool {
    if byte_ops {
        return true;
    }
    match op {
        "/" | "%" => !rl.positive(),
        _ => is_byte_op(op),
    }
}

/// An operator on the bytes of a value (see `op_fails`).
fn is_byte_op(op: &str) -> bool {
    matches!(op, "&" | "|" | "^" | "~" | "<<" | ">>")
}

fn source_has_byte_op(contract: &ContractNode) -> bool {
    contract.methods.iter().any(|m| {
        let (mut ss, mut es) = (Vec::new(), Vec::new());
        flatten(&m.body, &mut ss, &mut es);
        es.iter().any(|e| match e {
            Expression::BinaryExpr { op, .. } => is_byte_op(op.as_str()),
            Expression::UnaryExpr { op, .. } => is_byte_op(op.as_str()),
            _ => false,
        })
    })
}

fn ir_has_byte_op(bs: &[ANFBinding]) -> bool {
    bs.iter().any(|b| match &b.value {
        ANFValue::BinOp { op, .. } | ANFValue::UnaryOp { op, .. } => is_byte_op(op),
        ANFValue::If { then, else_branch, .. } => ir_has_byte_op(then) || ir_has_byte_op(else_branch),
        ANFValue::Loop { body, .. } => ir_has_byte_op(body),
        _ => false,
    })
}

/// Output intrinsics: what they are given leaves the analysis.
fn is_output(name: &str) -> bool {
    matches!(name, "addOutput" | "addRawOutput" | "addDataOutput")
}

/// States after `assert(v)`.
fn assert_states(s: PathSet, lv: Level, lit: &Lit) -> PathSet {
    if *lit == Lit::Bool(false) {
        return s.or_all(DEAD);
    }
    let b = as_bool(lv);
    s.or_all(path_bits(b & BT != 0, G2) | path_bits(b & PT != 0, P2))
}

/// What the walk needs to know about one arm of an `if` / ternary / `&&` / `||`:
/// the boolean literal it is, whether it may fail the script or has an effect,
/// and whether it has an effect (or calls a private helper, which may).
#[derive(Clone, Copy)]
struct Arm {
    lit: Option<bool>,
    active: bool,
    effect: bool,
}

/// States through `if (c) then else alt`. An arm is charged when the condition
/// enters it on a large locktime, unless the whole is a boolean VALUE of the
/// condition (one arm a literal), which carries the outcome itself. Such an arm
/// is charged all the same when it has an effect, or when the OTHER arm may fail
/// the script: completing through this one then says something the value does
/// not. Not when it is the literal `false` of a value an assert requires
/// (`must`): that path fails too. An arm that cannot complete asserts the other
/// outcome. Mirrors `branchStates` in locktime-domain.ts.
fn branch_states(
    s: PathSet,
    cond: Level,
    must: bool,
    arms: [Arm; 2],
    then: impl FnOnce(PathSet) -> PathSet,
    alt: impl FnOnce(PathSet) -> PathSet,
) -> PathSet {
    let c = as_bool(cond);
    let value = arms[0].lit.is_some() || arms[1].lit.is_some();
    let charged =
        |arm: Arm, other: Arm| !value || arm.effect || (other.active && !(must && arm.lit == Some(false)));
    let t = then(s.or_all(path_bits(c & BT != 0 && charged(arms[0], arms[1]), G2)));
    let e = alt(s.or_all(path_bits(c & BF != 0 && charged(arms[1], arms[0]), G2)));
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

/// A helper's tainted parameters from its call's argument levels, and its cache key.
fn helper_params(name: &str, params: &[&str], arg_levels: &[Level]) -> (HashMap<String, Level>, String) {
    let level = |i: usize| arg_levels.get(i).copied().unwrap_or(NONE);
    let out = params.iter().enumerate().filter(|(i, _)| level(*i) != NONE);
    let out = out.map(|(i, p)| (p.to_string(), level(i))).collect();
    let sig: Vec<String> = (0..params.len()).map(|i| level(i).to_string()).collect();
    (out, format!("{name}|{}", sig.join(",")))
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
    SourceGates::new(contract).unpinned(method)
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

/// One analysis of a method for given parameter levels.
struct SourceAnalysis {
    /// The alpha-renamed body (`scoped_body`).
    body: Vec<Statement>,
    /// Level of every local and parameter.
    locals: HashMap<String, Level>,
    /// F-0459: parameters, by position, an equality ties to a locktime-derived value.
    tied: HashSet<usize>,
}

struct SourceGates<'a> {
    privates: HashMap<&'a str, &'a MethodNode>,
    /// F-0178 round 2: the contract's property names (see `scoped_body`).
    props: HashSet<&'a str>,
    /// F-0459: does the contract use a byte operator (see `op_may_fail`)?
    byte_ops: bool,
    /// Analyses, by helper key (name + argument levels); None while in progress.
    analyses: RefCell<HashMap<String, Option<Rc<SourceAnalysis>>>>,
    /// F-0459: properties an equality ties to a locktime-derived value, in the
    /// public method being checked or a helper it calls. Grows while that method
    /// is walked; the walk repeats until it does not.
    tied_props: RefCell<HashSet<String>>,
    returns_reached: RefCell<HashSet<String>>,
    /// Helper exits, by helper name and the taint level of each argument.
    helper_exits: HashMap<String, PathSet>,
    in_progress: HashSet<String>,
    /// The analysis of the method being walked.
    current: Option<Rc<SourceAnalysis>>,
}

/// Every statement and every expression of a body, at any depth.
fn flatten<'e>(stmts: &'e [Statement], ss: &mut Vec<&'e Statement>, es: &mut Vec<&'e Expression>) {
    for st in stmts {
        ss.push(st);
        match st {
            Statement::VariableDecl { init, .. } => all_exprs(init, es),
            Statement::Assignment { target, value, .. } => {
                all_exprs(target, es);
                all_exprs(value, es);
            }
            Statement::IfStatement { condition, then_branch, else_branch, .. } => {
                all_exprs(condition, es);
                flatten(then_branch, ss, es);
                flatten(else_branch.as_deref().unwrap_or(&[]), ss, es);
            }
            Statement::ForStatement { init, condition, update, body, .. } => {
                flatten(std::slice::from_ref(init.as_ref()), ss, es);
                all_exprs(condition, es);
                flatten(std::slice::from_ref(update.as_ref()), ss, es);
                flatten(body, ss, es);
            }
            Statement::ReturnStatement { value, .. } => {
                if let Some(v) = value {
                    all_exprs(v, es);
                }
            }
            Statement::ExpressionStatement { expression, .. } => all_exprs(expression, es),
        }
    }
}

fn all_exprs<'e>(e: &'e Expression, out: &mut Vec<&'e Expression>) {
    out.push(e);
    for x in sub_exprs(e) {
        all_exprs(x, out);
    }
}

/// The direct operands of an expression.
fn sub_exprs(e: &Expression) -> Vec<&Expression> {
    match e {
        Expression::BinaryExpr { left, right, .. } => vec![left, right],
        Expression::UnaryExpr { operand, .. }
        | Expression::IncrementExpr { operand, .. }
        | Expression::DecrementExpr { operand, .. } => vec![operand],
        Expression::CallExpr { callee, args, .. } => std::iter::once(callee.as_ref()).chain(args).collect(),
        Expression::MemberExpr { object, .. } => vec![object],
        Expression::TernaryExpr { condition, consequent, alternate } => vec![condition, consequent, alternate],
        Expression::IndexAccess { object, index } => vec![object, index],
        Expression::ArrayLiteral { elements } => elements.iter().collect(),
        _ => vec![],
    }
}

/// The expressions each parameter (none) and local is bound to.
fn name_bindings<'e>(m: &MethodNode, body: &'e [Statement]) -> HashMap<String, Vec<&'e Expression>> {
    let mut names: HashMap<String, Vec<&Expression>> = m.params.iter().map(|p| (p.name.clone(), vec![])).collect();
    for (n, e) in local_bindings(body) {
        names.entry(n).or_default().push(e);
    }
    names
}

fn source_helper_params(m: &MethodNode, arg_levels: &[Level]) -> (HashMap<String, Level>, String) {
    let names: Vec<&str> = m.params.iter().map(|p| p.name.as_str()).collect();
    helper_params(&m.name, &names, arg_levels)
}

impl<'a> SourceGates<'a> {
    fn new(contract: &'a ContractNode) -> Self {
        SourceGates {
            privates: contract
                .methods
                .iter()
                .filter(|m| m.visibility == Visibility::Private)
                .map(|m| (m.name.as_str(), m))
                .collect(),
            props: contract.properties.iter().map(|p| p.name.as_str()).collect(),
            byte_ops: source_has_byte_op(contract),
            analyses: RefCell::default(),
            tied_props: RefCell::default(),
            returns_reached: RefCell::default(),
            helper_exits: HashMap::new(),
            in_progress: HashSet::new(),
            current: None,
        }
    }

    /// True iff some path through public `method` carries an unpinned gate.
    fn unpinned(&mut self, method: &MethodNode) -> bool {
        loop {
            self.analyses.borrow_mut().clear();
            self.returns_reached.borrow_mut().clear();
            self.helper_exits.clear();
            let before = self.tied_props.borrow().len();
            let ex = self.exits(method, &HashMap::new(), format!("public {}", method.name));
            if self.tied_props.borrow().len() == before {
                return ex.unpinned();
            }
        }
    }

    /// The analysis of `m`; None inside a call cycle (the validator refuses
    /// those). Mirrors `SourceGates.analyse` in locktime-domain.ts.
    fn analyse(&self, m: &MethodNode, params: &HashMap<String, Level>, key: String) -> Option<Rc<SourceAnalysis>> {
        if let Some(a) = self.analyses.borrow().get(&key) {
            return a.clone();
        }
        self.analyses.borrow_mut().insert(key.clone(), None);
        let body = scoped_body(m, &self.props);
        let (locals, tied) = {
            let names = name_bindings(m, &body);
            let (mut stmts, mut exprs) = (Vec::new(), Vec::new());
            flatten(&body, &mut stmts, &mut exprs);
            let mut binds: Vec<(String, SourceBind)> =
                seed_params(m, params).into_iter().map(|(n, lv)| (n, SourceBind::Level(lv))).collect();
            for (n, es) in &names {
                binds.extend(es.iter().map(|e| (n.clone(), SourceBind::Expr(e))));
            }
            loop {
                let locals = solve_levels(&binds, |b, env| match b {
                    SourceBind::Level(lv) => *lv,
                    SourceBind::Expr(e) => self.level_in(e, env),
                });
                let before = self.tied_props.borrow().len();
                let reached = self.reach(&names, self.equated(&stmts, &exprs, &locals));
                let fresh: Vec<String> = (m.params.iter().map(|p| &p.name))
                    .filter(|n| reached.contains(*n) && locals[*n] == NONE)
                    .cloned()
                    .collect();
                if fresh.is_empty() && self.tied_props.borrow().len() == before {
                    let tied = m.params.iter().enumerate().filter(|(_, p)| reached.contains(&p.name));
                    break (locals, tied.map(|(i, _)| i).collect());
                }
                binds.extend(fresh.into_iter().map(|n| (n, SourceBind::Level(INC | DEC))));
            }
        };
        let a = Rc::new(SourceAnalysis { body, locals, tied });
        self.analyses.borrow_mut().insert(key, Some(a.clone()));
        Some(a)
    }

    /// F-0459: what the body equates with a locktime-derived value: both sides
    /// of an `===` / `!==`, the argument of `bool()` (a compare with zero), what
    /// it passes to a helper that does so, and what it stores in a property so tied.
    fn equated<'e>(
        &self,
        stmts: &[&'e Statement],
        exprs: &[&'e Expression],
        locals: &HashMap<String, Level>,
    ) -> Vec<&'e Expression> {
        let level = |e: &Expression| self.level_in(e, locals);
        let mut out = Vec::new();
        for e in exprs {
            match e {
                Expression::BinaryExpr { op, left, right, .. } if matches!(op.as_str(), "===" | "!==") => {
                    let literal = [left, right].iter().any(|x| source_lit(x).boolean().is_some());
                    if !literal && (carries(level(left)) || carries(level(right))) {
                        out.push(left.as_ref());
                        out.push(right.as_ref());
                    }
                }
                Expression::CallExpr { callee, args, .. } => {
                    if let Some(h) = self.private_callee(callee, args) {
                        let levels: Vec<Level> = args.iter().map(level).collect();
                        let (params, key) = source_helper_params(h, &levels);
                        if let Some(a) = self.analyse(h, &params, key) {
                            out.extend(args.iter().enumerate().filter(|(i, _)| a.tied.contains(i)).map(|(_, x)| x));
                        }
                    } else if is_call_to(e, "bool") {
                        out.extend(args.first().filter(|x| carries(level(x))));
                    }
                }
                _ => {}
            }
        }
        for st in stmts {
            if let Statement::Assignment { target: Expression::PropertyAccess { property, .. }, value, .. } = st {
                if self.tied_props.borrow().contains(property) {
                    out.push(value);
                }
            }
        }
        out
    }

    /// Every name the expressions are computed from, through locals; adds the
    /// properties to `tied_props`.
    fn reach<'e>(&self, names: &HashMap<String, Vec<&'e Expression>>, roots: Vec<&'e Expression>) -> HashSet<String> {
        let mut seen = HashSet::new();
        let mut work = roots;
        while let Some(e) = work.pop() {
            match e {
                Expression::Identifier { name, .. } => {
                    if !seen.insert(name.clone()) {
                        continue;
                    }
                    if let Some(binds) = names.get(name) {
                        work.extend(binds);
                    } else if self.props.contains(name.as_str()) {
                        self.tied_props.borrow_mut().insert(name.clone());
                    }
                }
                Expression::PropertyAccess { property, .. } => {
                    self.tied_props.borrow_mut().insert(property.clone());
                }
                // The read itself is no name.
                Expression::CallExpr { callee, args, .. } if !is_read(e) => {
                    if let Some(h) = self.private_callee(callee, args) {
                        self.reach_return(h);
                    }
                    work.extend(args);
                }
                Expression::CallExpr { .. } => {}
                _ => work.extend(sub_exprs(e)),
            }
        }
        seen
    }

    /// Ties the properties a helper's return value is computed from.
    fn reach_return(&self, m: &MethodNode) {
        if !self.returns_reached.borrow_mut().insert(m.name.clone()) {
            return;
        }
        let body = scoped_body(m, &self.props);
        self.reach(&name_bindings(m, &body), return_expressions(&body));
    }

    fn private_callee(&self, callee: &Expression, args: &[Expression]) -> Option<&'a MethodNode> {
        helper_call_name(callee, args).and_then(|n| self.privates.get(n).copied())
    }

    /// Level of a private helper's RETURN value given its argument levels: its
    /// `return` expressions joined (the rule a local with several bindings
    /// follows). A call cycle contributes NONE. Mirrors
    /// `SourceGates.helperReturn` in locktime-domain.ts.
    fn helper_return(&self, m: &MethodNode, arg_levels: &[Level]) -> Level {
        let (params, key) = source_helper_params(m, arg_levels);
        let Some(a) = self.analyse(m, &params, key) else { return NONE };
        let levels: Vec<Level> = return_expressions(&a.body).iter().map(|r| self.level_in(r, &a.locals)).collect();
        join_levels(&levels)
    }

    fn exits(&mut self, method: &MethodNode, params: &HashMap<String, Level>, key: String) -> PathSet {
        let Some(a) = self.analyse(method, params, key) else { return PathSet::FRESH };
        let saved = self.current.replace(a.clone());
        let (live, returned) = self.stmts(&a.body, PathSet::FRESH);
        self.current = saved;
        live.union(returned)
    }

    fn level(&self, e: &Expression) -> Level {
        self.current.as_ref().map_or(NONE, |a| self.level_in(e, &a.locals))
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
                let s = self.expr(target, states, false);
                let s = self.expr(value, s, false);
                // F-0459: a value stored in a property leaves the analysis.
                let out = !matches!(target, Expression::Identifier { .. }) && escapes(self.level(value));
                (s.or_all(path_bits(out, G2)), none)
            }
            Statement::ExpressionStatement { expression, .. } => (self.expr(expression, states, false), none),
            Statement::VariableDecl { init, .. } => (self.expr(init, states, false), none),
            Statement::ReturnStatement { value, .. } => match value {
                Some(v) => (none, self.expr(v, states, false)),
                None => (none, states),
            },
            Statement::IfStatement { condition, then_branch, else_branch, .. } => {
                let c = self.expr(condition, states, false);
                let cond = self.level(condition);
                let arm = Arm { lit: None, active: true, effect: true };
                // A returned state is tagged RET while the arms are joined.
                let this = RefCell::new(self);
                let walk = |body: &[Statement], s: PathSet| {
                    let (live, returned) = this.borrow_mut().stmts(body, s);
                    live.union(returned.or_all(RET))
                };
                let otherwise = else_branch.as_deref().unwrap_or(&[]);
                let out = branch_states(c, cond, false, [arm, arm], |s| walk(then_branch, s), |s| walk(otherwise, s));
                (
                    PathSet::of(out.states().filter(|x| x & RET == 0)),
                    PathSet::of(out.states().filter(|x| x & RET != 0).map(|x| x & !RET)),
                )
            }
            Statement::ForStatement { init, condition, update, body, .. } => {
                let (il, ir) = self.stmt(init, states);
                let c = self.expr(condition, il, false);
                let c = c.or_all(path_bits(as_bool(self.level(condition)) & (BT | BF) != 0, G2));
                let (bl, br) = self.stmts(body, c);
                let (ul, ur) = self.stmt(update, bl);
                (c.union(ul), ir.union(br).union(ur))
            }
        }
    }

    /// Path states through `e`. `must`: an assert requires `e` to be true (F-0459).
    fn expr(&mut self, e: &Expression, states: PathSet, must: bool) -> PathSet {
        match e {
            Expression::CallExpr { callee, args, .. } => {
                let mut s = states;
                if !matches!(callee.as_ref(), Expression::Identifier { .. }) {
                    s = self.expr(callee, s, false);
                }
                let is_assert = is_call_to(e, "assert");
                for a in args {
                    s = self.expr(a, s, is_assert);
                }
                if let (true, Some(a)) = (is_assert || is_call_to(e, "exit"), args.first()) {
                    let s = assert_states(s, self.level(a), &source_lit(a));
                    return s.or_all(path_bits(is_assert && self.asserted_pin(a), P));
                }
                // A bare `h(...)` resolves to the private method first, as the
                // ANF lowerer resolves it (F-0175): it is how the Solidity,
                // Move, Java, Go, Rust, Python and Zig surfaces spell a helper call.
                let levels: Vec<Level> = args.iter().map(|a| self.level(a)).collect();
                let bare = matches!(callee.as_ref(), Expression::Identifier { .. });
                // F-0459: a value committed in an output leaves the analysis.
                if !bare && helper_call_name(callee, args).is_some_and(is_output) {
                    return s.or_all(path_bits(levels.iter().any(|a| escapes(*a)), G2));
                }
                if let Some(helper) = self.private_callee(callee, args) {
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
            // pinned every path. F-0459: `a && b` is `a ? b : false`, `a || b`
            // is `a ? true : b`.
            Expression::BinaryExpr { op: op @ (BinaryOp::And | BinaryOp::Or), left, right, .. } => {
                let conj = matches!(op, BinaryOp::And);
                let l = self.expr(left, states, must && conj);
                let cond = self.level(left);
                let skip = Arm { lit: Some(!conj), active: false, effect: false };
                let arm = self.arm(right);
                if conj {
                    branch_states(l, cond, must, [arm, skip], |s| self.expr(right, s, must), |s| s)
                } else {
                    branch_states(l, cond, must, [skip, arm], |s| s, |s| self.expr(right, s, must))
                }
            }
            Expression::BinaryExpr { op, left, right, .. } => {
                let s = self.expr(left, states, false);
                let s = self.expr(right, s, false);
                if op_fails(op.as_str(), self.level(left), self.level(right)) {
                    return s.or_all(G2);
                }
                if self.compare(e) == Kind::Gate {
                    s.or_all(G)
                } else {
                    s
                }
            }
            Expression::UnaryExpr { op, operand, .. } => {
                let s = self.expr(operand, states, false);
                s.or_all(path_bits(op_fails(op.as_str(), self.level(operand), NONE), G2))
            }
            Expression::TernaryExpr { condition, consequent, alternate } => {
                let (ca, aa) = (self.arm(consequent), self.arm(alternate));
                let c = self.expr(condition, states, must && aa.lit == Some(false));
                let cond = self.level(condition);
                let this = RefCell::new(self);
                branch_states(
                    c,
                    cond,
                    must,
                    [ca, aa],
                    |s| this.borrow_mut().expr(consequent, s, must),
                    |s| this.borrow_mut().expr(alternate, s, must),
                )
            }
            Expression::IndexAccess { object, index } => {
                let s = self.expr(object, states, false);
                let s = self.expr(index, s, false);
                s.or_all(path_bits(is_derived(self.level(index)), G2))
            }
            Expression::MemberExpr { object, .. } => self.expr(object, states, false),
            Expression::IncrementExpr { operand, .. } | Expression::DecrementExpr { operand, .. } => {
                let s = self.expr(operand, states, false);
                let stored = !matches!(operand.as_ref(), Expression::Identifier { .. });
                s.or_all(path_bits(stored && escapes(self.level(operand)), G2))
            }
            Expression::ArrayLiteral { elements } => {
                let mut s = states;
                for el in elements {
                    s = self.expr(el, s, false);
                }
                s
            }
            _ => states,
        }
    }

    /// F-0459: what `e` is as one arm of a boolean value (see `branch_states`).
    fn arm(&self, e: &Expression) -> Arm {
        let mut arm = Arm { lit: source_lit(e).boolean(), active: false, effect: false };
        let mut exprs = Vec::new();
        all_exprs(e, &mut exprs);
        for x in exprs {
            let (active, effect) = match x {
                Expression::CallExpr { callee, args, .. } => {
                    let helper = self.private_callee(callee, args).is_some();
                    let safe = matches!(callee.as_ref(), Expression::Identifier { name, .. } if never_fails(name));
                    let safe = safe && !self.byte_ops;
                    (helper || !safe, helper)
                }
                Expression::BinaryExpr { op, right, .. } => {
                    let byte_ops = self.byte_ops && !matches!(op.as_str(), "&&" | "||");
                    (op_may_fail(op.as_str(), &source_lit(right), byte_ops), false)
                },
                Expression::UnaryExpr { op, .. } => (op_may_fail(op.as_str(), &Lit::None, self.byte_ops), false),
                Expression::IndexAccess { index, .. } => {
                    (!matches!(index.as_ref(), Expression::BigIntLiteral { .. }), false)
                }
                Expression::IncrementExpr { .. } | Expression::DecrementExpr { .. } => (true, true),
                _ => (false, false),
            };
            arm.active |= active;
            arm.effect |= effect;
        }
        arm
    }

    fn helper(&mut self, m: &'a MethodNode, arg_levels: &[Level]) -> PathSet {
        let (params, key) = source_helper_params(m, arg_levels);
        if let Some(ex) = self.helper_exits.get(&key) {
            return *ex;
        }
        // Recursion is refused by the validator; a cycle contributes nothing.
        if self.in_progress.contains(&m.name) {
            return PathSet::FRESH;
        }
        self.in_progress.insert(m.name.clone());
        let ex = self.exits(m, &params, key.clone());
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

impl SourceGates<'_> {
    /// Level of a source expression, given the levels of the names in scope. Each
    /// operand is read once (#326).
    fn level_in(&self, e: &Expression, names: &HashMap<String, Level>) -> Level {
        if is_read(e) {
            return DIRECT;
        }
        let of = |x: &Expression| self.level_in(x, names);
        let tied = |name: &str| bits(self.tied_props.borrow().contains(name), INC | DEC);
        match e {
            Expression::Identifier { name, .. } => names.get(name).copied().unwrap_or_else(|| tied(name)),
            Expression::PropertyAccess { property, .. } => tied(property),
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
                if let Some(h) = self.private_callee(callee, args) {
                    return self.helper_return(h, &levels);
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

/// Every binding of the method's locals (declaration or assignment, anywhere in
/// the body), on the alpha-renamed body (`scoped_body`). Order-blind on purpose
/// within a name.
fn local_bindings(body: &[Statement]) -> Vec<(String, &Expression)> {
    fn visit<'e>(stmts: &'e [Statement], binds: &mut Vec<(String, &'e Expression)>) {
        for st in stmts {
            match st {
                Statement::VariableDecl { name, init, .. } => binds.push((name.clone(), init)),
                Statement::Assignment { target: Expression::Identifier { name, .. }, value, .. } => {
                    binds.push((name.clone(), value))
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
    fn incs_stmts<'e>(stmts: &'e [Statement], binds: &mut Vec<(String, &'e Expression)>) {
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
    fn incs<'e>(e: &'e Expression, binds: &mut Vec<(String, &'e Expression)>) {
        match e {
            Expression::IncrementExpr { operand, .. } | Expression::DecrementExpr { operand, .. } => {
                if let Expression::Identifier { name, .. } = operand.as_ref() {
                    binds.push((name.clone(), e));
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
    let mut binds = Vec::new();
    visit(body, &mut binds);
    incs_stmts(body, &mut binds);
    binds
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
    let byte_ops = program.methods.iter().any(|m| ir_has_byte_op(&m.body));
    for m in &program.methods {
        if !m.is_public || m.name == "constructor" {
            continue;
        }
        // F-0459: as `SourceGates::tied_props`: the walk repeats until it stops growing.
        let mut tied_props = HashSet::new();
        loop {
            let before = tied_props.len();
            let helpers = IrHelpers {
                privates: privates.clone(),
                byte_ops,
                tied_props: RefCell::new(tied_props),
                exits_of: RefCell::default(),
                gates_of: RefCell::default(),
                in_progress: RefCell::default(),
                returns_reached: RefCell::default(),
                numbers: RefCell::default(),
            };
            let ex = helpers.exits(m, &[]);
            tied_props = helpers.tied_props.into_inner();
            if tied_props.len() > before {
                continue;
            }
            if ex.unpinned() {
                return Err(locktime_domain_message(&m.name));
            }
            break;
        }
    }
    Ok(())
}

/// What an `IrGates` asks about the private helpers its method calls (by name
/// and argument levels). Mirrors `IrHelpers` in locktime-domain.ts.
struct IrHelpers<'a> {
    privates: HashMap<&'a str, &'a ANFMethod>,
    /// F-0459: does the program use a byte operator (see `op_may_fail`)?
    byte_ops: bool,
    tied_props: RefCell<HashSet<String>>,
    exits_of: RefCell<HashMap<String, PathSet>>,
    gates_of: RefCell<HashMap<String, Option<Rc<IrGates<'a>>>>>,
    in_progress: RefCell<HashSet<String>>,
    returns_reached: RefCell<HashSet<String>>,
    numbers: RefCell<HashMap<String, bool>>,
}

impl<'a> IrHelpers<'a> {
    /// The analysis of `m` for these argument levels (None inside a call cycle)
    /// and its cache key.
    fn gates(&self, m: &'a ANFMethod, arg_levels: &[Level]) -> (Option<Rc<IrGates<'a>>>, String) {
        let names: Vec<&str> = m.params.iter().map(|p| p.name.as_str()).collect();
        let (params, key) = helper_params(&m.name, &names, arg_levels);
        if let Some(g) = self.gates_of.borrow().get(&key) {
            return (g.clone(), key);
        }
        self.gates_of.borrow_mut().insert(key.clone(), None);
        let g = Rc::new(IrGates::new(m, &params, self));
        self.gates_of.borrow_mut().insert(key.clone(), Some(g.clone()));
        (Some(g), key)
    }

    fn exits(&self, m: &'a ANFMethod, arg_levels: &[Level]) -> PathSet {
        let (g, key) = self.gates(m, arg_levels);
        if let Some(ex) = self.exits_of.borrow().get(&key) {
            return *ex;
        }
        let Some(g) = g else { return PathSet::FRESH };
        if !self.in_progress.borrow_mut().insert(m.name.clone()) {
            return PathSet::FRESH;
        }
        let ex = g.run(&m.body, PathSet::FRESH, self);
        self.in_progress.borrow_mut().remove(&m.name);
        self.exits_of.borrow_mut().insert(key, ex);
        ex
    }

    /// A helper's RETURN level: the level of its last binding (the value the
    /// inlined call yields), given its argument levels. A cycle contributes NONE.
    fn returns(&self, name: &str, arg_levels: &[Level]) -> Level {
        let Some(m) = self.privates.get(name).copied() else { return NONE };
        let Some(last) = m.body.last() else { return NONE };
        self.gates(m, arg_levels).0.map_or(NONE, |g| g.level(&last.name))
    }

    /// F-0459: the helper's parameters, by position, an equality ties.
    fn tied(&self, name: &str, arg_levels: &[Level]) -> HashSet<usize> {
        let g = self.privates.get(name).and_then(|m| self.gates(m, arg_levels).0);
        g.map_or_else(HashSet::new, |g| g.tied.clone())
    }

    /// F-0459: as `SourceGates::reach_return`.
    fn reach_return(&self, name: &str) {
        let Some(m) = self.privates.get(name).copied() else { return };
        if !self.returns_reached.borrow_mut().insert(name.to_string()) {
            return;
        }
        if let (Some(g), Some(last)) = (self.gates(m, &[]).0, m.body.last()) {
            g.reach(vec![last.name.as_str()], self);
        }
    }

    /// F-0459: `IrGates::is_number` of the helper's return value.
    fn returns_number(&self, name: &str) -> bool {
        let Some(m) = self.privates.get(name).copied() else { return false };
        let Some(last) = m.body.last() else { return false };
        if let Some(n) = self.numbers.borrow().get(name) {
            return *n;
        }
        self.numbers.borrow_mut().insert(name.to_string(), false); // a call cycle
        let n = self.gates(m, &[]).0.is_some_and(|g| g.is_number(&last.name, &mut HashSet::new(), self));
        self.numbers.borrow_mut().insert(name.to_string(), n);
        n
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
    /// Parameters not declared boolean.
    number_params: HashSet<&'a str>,
    /// The block each name is (last) bound in.
    home: HashMap<&'a str, *const ANFBinding>,
    /// F-0459: values an assert requires to be true (`SourceGates::expr`'s `must`).
    must: HashSet<*const ANFValue>,
    /// F-0459: as `SourceAnalysis::tied`.
    tied: HashSet<usize>,
}

impl<'a> IrGates<'a> {
    fn new(method: &'a ANFMethod, params: &HashMap<String, Level>, helpers: &IrHelpers<'a>) -> Self {
        type Pinned = (HashSet<*const ANFValue>, HashSet<*const ANFValue>);
        fn index<'a>(
            bs: &'a [ANFBinding],
            defs: &mut HashMap<&'a str, Vec<&'a ANFValue>>,
            binds: &mut Vec<(String, &'a ANFValue)>,
            pinned: &mut Pinned,
            home: &mut HashMap<&'a str, *const ANFBinding>,
        ) {
            for (i, b) in bs.iter().enumerate() {
                if is_self_pinned_locktime_read(bs, i) {
                    pinned.0.insert(&b.value as *const ANFValue);
                    pinned.1.insert(&bs[i + 2].value as *const ANFValue);
                }
                // Nested bindings first: an `if` value is read from its arms' last ones.
                match &b.value {
                    ANFValue::If { then, else_branch, .. } => {
                        index(then, defs, binds, pinned, home);
                        index(else_branch, defs, binds, pinned, home);
                    }
                    ANFValue::Loop { body, .. } => index(body, defs, binds, pinned, home),
                    _ => {}
                }
                defs.entry(b.name.as_str()).or_default().push(&b.value);
                binds.push((b.name.clone(), &b.value));
                home.insert(b.name.as_str(), bs.as_ptr());
            }
        }
        let mut defs = HashMap::new();
        let mut binds = Vec::new();
        // currentBlockHeight()'s reads (not locktime reads) and their compares.
        let mut pinned: Pinned = (HashSet::new(), HashSet::new());
        let mut home = HashMap::new();
        index(&method.body, &mut defs, &mut binds, &mut pinned, &mut home);
        let (self_pinned, self_pin_compares) = pinned;
        let raw_read = |v: &ANFValue| !self_pinned.contains(&(v as *const ANFValue));
        let param_names = method.params.iter().map(|p| p.name.as_str()).collect();
        let mut g = IrGates {
            defs,
            taint: HashMap::new(),
            self_pin_compares,
            param_names,
            number_params: method.params.iter().filter(|p| p.param_type != "boolean").map(|p| p.name.as_str()).collect(),
            home,
            must: HashSet::new(),
            tied: HashSet::new(),
        };
        g.require_asserted(&method.body);
        let mut ties: HashSet<&str> = HashSet::new();
        loop {
            let taint = solve_levels(&binds, |v, env| {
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
                        let mut own = params.get(name).copied().unwrap_or(NONE);
                        if ties.contains(name.as_str()) {
                            own = join_levels(&[own, INC | DEC]);
                        }
                        env.get(name).map_or(own, |lv| join_levels(&[own, *lv]))
                    }
                    ANFValue::LoadProp { name, .. } => bits(helpers.tied_props.borrow().contains(name), INC | DEC),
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
                        helpers.returns(method, &levels)
                    }
                    _ => NONE,
                }
            });
            g.taint = taint;
            let before = helpers.tied_props.borrow().len();
            let reached = g.reach(g.equated(helpers), helpers);
            // A parameter's own level, its reassignments aside, as the source path solves it.
            let own = |n: &str| join_levels(&[params.get(n).copied().unwrap_or(NONE), g.level(n)]);
            let fresh: Vec<&str> = (method.params.iter().map(|p| p.name.as_str()))
                .filter(|n| reached.contains(n) && !ties.contains(n) && own(n) == NONE)
                .collect();
            ties.extend(&fresh);
            if fresh.is_empty() && helpers.tied_props.borrow().len() == before {
                let tied = method.params.iter().enumerate().filter(|(_, p)| reached.contains(p.name.as_str()));
                g.tied = tied.map(|(i, _)| i).collect();
                return g;
            }
        }
    }

    /// F-0459: marks the `if`s an assert of the same block requires to be true:
    /// the asserted one, and through it what each arm yields and (when the else
    /// arm is the literal `false`, the `&&` lowering) the condition.
    fn require_asserted(&mut self, bs: &'a [ANFBinding]) {
        for b in bs {
            match &b.value {
                ANFValue::Assert { value, .. } => self.mark(value, bs),
                ANFValue::If { then, else_branch, .. } => {
                    self.require_asserted(then);
                    self.require_asserted(else_branch);
                }
                ANFValue::Loop { body, .. } => self.require_asserted(body),
                _ => {}
            }
        }
    }

    fn mark(&mut self, name: &str, block: &[ANFBinding]) {
        let Some([v]) = self.defs.get(name).map(|vs| vs.as_slice()) else { return };
        let v: &'a ANFValue = v;
        let ANFValue::If { cond, then, else_branch, .. } = v else { return };
        if self.home.get(name) != Some(&block.as_ptr()) {
            return;
        }
        self.must.insert(v as *const ANFValue);
        if is_const_false_arm(else_branch) {
            self.mark(cond, block);
        }
        for arm in [then, else_branch] {
            if let Some(last) = arm.last() {
                self.mark(&last.name, arm);
            }
        }
    }

    /// F-0459: as `SourceGates::equated`: the names the method equates with a
    /// locktime-derived value.
    fn equated(&self, helpers: &IrHelpers<'a>) -> Vec<&'a str> {
        let mut out: Vec<&str> = Vec::new();
        for v in self.defs.values().flatten() {
            let v: &'a ANFValue = v;
            let mut tests: Vec<&'a String> = Vec::new();
            match v {
                ANFValue::BinOp { op, left, right, .. } if matches!(op.as_str(), "===" | "!==") => {
                    let literal = [left, right].iter().any(|n| self.lit(n).boolean().is_some());
                    if literal {
                        tests = vec![left, right];
                    } else if carries(self.level(left)) || carries(self.level(right)) {
                        out.extend([left.as_str(), right.as_str()]);
                    }
                }
                ANFValue::MethodCall { method, args, .. } => {
                    let levels: Vec<Level> = args.iter().map(|a| self.level(a)).collect();
                    let tied = helpers.tied(method, &levels);
                    out.extend(args.iter().enumerate().filter(|(i, _)| tied.contains(i)).map(|(_, a)| a.as_str()));
                }
                ANFValue::Call { func, args, .. } if func == "bool" => {
                    out.extend(args.first().filter(|a| carries(self.level(a))).map(|a| a.as_str()));
                }
                ANFValue::UpdateProp { name, value } if helpers.tied_props.borrow().contains(name) => out.push(value),
                ANFValue::If { cond, .. } => tests.push(cond),
                ANFValue::UnaryOp { op, operand, .. } if op == "!" => tests.push(operand),
                _ => {}
            }
            // A number used as a boolean (hand-written IR only) is a compare with zero.
            let number = |n: &&String| self.is_number(n, &mut HashSet::new(), helpers) && carries(self.level(n));
            out.extend(tests.into_iter().filter(number).map(|n| n.as_str()));
        }
        out
    }

    /// May this value be a number (or byte string), not a boolean?
    fn is_number(&self, name: &str, seen: &mut HashSet<String>, helpers: &IrHelpers<'a>) -> bool {
        if !seen.insert(name.to_string()) {
            return false;
        }
        self.defs.get(name).into_iter().flatten().any(|v| {
            if let Some(r) = ref_of(v) {
                return self.is_number(r, seen, helpers);
            }
            match v {
                ANFValue::BinOp { op, .. } => propagates(op),
                ANFValue::UnaryOp { op, .. } => propagates_unary(op),
                ANFValue::Call { func, .. } => !returns_boolean(func),
                ANFValue::MethodCall { method, .. } => helpers.returns_number(method),
                ANFValue::If { then, else_branch, .. } => {
                    [then, else_branch].iter().filter_map(|arm| arm.last()).any(|b| self.is_number(&b.name, seen, helpers))
                }
                ANFValue::LoadParam { name } => self.number_params.contains(name.as_str()),
                _ => false,
            }
        })
    }

    /// F-0459: as `SourceGates::reach`, over temps; returns the parameters.
    fn reach(&self, roots: Vec<&'a str>, helpers: &IrHelpers<'a>) -> HashSet<&'a str> {
        let (mut seen, mut params) = (HashSet::new(), HashSet::new());
        let mut work = roots;
        while let Some(n) = work.pop() {
            if !seen.insert(n) {
                continue;
            }
            for v in self.defs.get(n).into_iter().flatten() {
                let v: &'a ANFValue = v;
                if let Some(r) = ref_of(v) {
                    work.push(r);
                    continue;
                }
                match v {
                    ANFValue::LoadParam { name } => {
                        if self.param_names.contains(name.as_str()) {
                            params.insert(name.as_str());
                        }
                        work.push(name);
                    }
                    ANFValue::LoadProp { name, .. } => {
                        helpers.tied_props.borrow_mut().insert(name.clone());
                    }
                    ANFValue::BinOp { left, right, .. } => work.extend([left.as_str(), right.as_str()]),
                    ANFValue::UnaryOp { operand, .. } => work.push(operand),
                    // The read itself is no name.
                    ANFValue::Call { func, args, .. } if func != "extractLocktime" => {
                        work.extend(args.iter().map(|a| a.as_str()))
                    }
                    ANFValue::MethodCall { method, args, .. } => {
                        helpers.reach_return(method);
                        work.extend(args.iter().map(|a| a.as_str()));
                    }
                    ANFValue::ArrayLiteral { elements } => work.extend(elements.iter().map(|a| a.as_str())),
                    ANFValue::If { cond, then, else_branch, .. } => {
                        work.push(cond);
                        work.extend([then, else_branch].iter().filter_map(|arm| arm.last()).map(|b| b.name.as_str()));
                    }
                    _ => {}
                }
            }
        }
        params
    }

    /// F-0459: as `SourceGates::arm`.
    fn arm(&self, bs: &[ANFBinding], lit: Option<bool>, byte_ops: bool) -> Arm {
        let mut arm = Arm { lit, active: false, effect: false };
        for b in bs {
            let name = b.name.as_str();
            let rebound = self.defs.get(name).map_or(0, |d| d.len()) != 1 || self.param_names.contains(name);
            let (active, effect) = match &b.value {
                ANFValue::LoadParam { .. }
                | ANFValue::LoadProp { .. }
                | ANFValue::LoadConst { .. }
                | ANFValue::ArrayLiteral { .. } => (false, false),
                ANFValue::UnaryOp { op, .. } => (op_may_fail(op, &Lit::None, byte_ops), false),
                ANFValue::BinOp { op, right, .. } => (op_may_fail(op, &self.direct_lit(right), byte_ops), false),
                ANFValue::Call { func, .. } => (byte_ops || !never_fails(func), false),
                ANFValue::If { then, else_branch, .. } => {
                    let (t, e) = (self.arm(then, None, byte_ops), self.arm(else_branch, None, byte_ops));
                    (t.active || e.active, t.effect || e.effect)
                }
                ANFValue::Assert { .. }
                | ANFValue::CheckPreimage { .. }
                | ANFValue::GetStateScript { .. }
                | ANFValue::DeserializeState { .. } => (true, false),
                _ => (true, true),
            };
            arm.active |= active || rebound;
            arm.effect |= effect || rebound;
        }
        arm
    }

    /// The constant a temp is bound to itself (not through a local, as the
    /// source path reads a literal).
    fn direct_lit(&self, name: &str) -> Lit {
        match self.defs.get(name).and_then(|vs| vs.first()) {
            Some(v) if ref_of(v).is_none() => self.lit(name),
            _ => Lit::None,
        }
    }

    /// F-0459: does storing `value` in property `prop` lose sight of the
    /// locktime? An arm that stores the property's own value back stores
    /// nothing: a store in one arm of a statement `if` is lowered to
    /// `prop = if c then value else prop`.
    fn store_escapes(&self, prop: &str, value: &str) -> bool {
        let vs = self.defs.get(value).map_or(&[][..], |vs| vs.as_slice());
        if !vs.is_empty() && vs.iter().all(|v| matches!(v, ANFValue::LoadProp { name, .. } if name == prop)) {
            return false;
        }
        if let [ANFValue::If { then, else_branch, .. }] = vs {
            if let (Some(t), Some(e), (None, None)) = (then.last(), else_branch.last(), self.value_arms(then, else_branch)) {
                return self.store_escapes(prop, &t.name) || self.store_escapes(prop, &e.name);
            }
        }
        escapes(self.level(value))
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

    fn run(&self, bs: &'a [ANFBinding], states: PathSet, helpers: &IrHelpers<'a>) -> PathSet {
        let mut s = states;
        for b in bs {
            match &b.value {
                ANFValue::UnaryOp { op, operand, .. } => {
                    s = s.or_all(path_bits(op_fails(op, self.level(operand), NONE), G2));
                }
                v @ ANFValue::BinOp { op, left, right, .. } => {
                    if self.compare(v) == Kind::Gate {
                        s = s.or_all(G);
                    }
                    s = s.or_all(path_bits(op_fails(op, self.level(left), self.level(right)), G2));
                }
                ANFValue::Call { func, args, .. } => {
                    let levels: Vec<Level> = args.iter().map(|a| self.level(a)).collect();
                    s = match args.first() {
                        Some(a) if func == "exit" => assert_states(s, levels[0], &self.lit(a)),
                        _ => s.or_all(path_bits(call_consumes(func, &levels), G2)),
                    };
                }
                ANFValue::UpdateProp { name, value } => {
                    s = s.or_all(path_bits(self.store_escapes(name, value), G2));
                }
                ANFValue::AddOutput { satoshis, state_values, .. } => {
                    let out = std::iter::once(satoshis).chain(state_values).any(|a| escapes(self.level(a)));
                    s = s.or_all(path_bits(out, G2));
                }
                ANFValue::AddRawOutput { satoshis, script_bytes } | ANFValue::AddDataOutput { satoshis, script_bytes } => {
                    s = s.or_all(path_bits([satoshis, script_bytes].iter().any(|a| escapes(self.level(a))), G2));
                }
                ANFValue::Assert { value, .. } => {
                    s = assert_states(s, self.level(value), &self.lit(value));
                    if self.asserted_pin(value, &mut HashSet::new()) {
                        s = s.or_all(P);
                    }
                }
                ANFValue::MethodCall { method, args, .. } => {
                    if let Some(t) = helpers.privates.get(method.as_str()).copied() {
                        let levels: Vec<Level> = args.iter().map(|a| self.level(a)).collect();
                        let ex = helpers.exits(t, &levels);
                        s = s.compose_or(ex);
                    }
                }
                ANFValue::If { cond, then, else_branch, .. } => {
                    let (tl, el) = self.value_arms(then, else_branch);
                    let must = self.must.contains(&(&b.value as *const ANFValue));
                    s = branch_states(
                        s,
                        self.level(cond),
                        must,
                        [self.arm(then, tl, helpers.byte_ops), self.arm(else_branch, el, helpers.byte_ops)],
                        |x| self.run(then, x, helpers),
                        |x| self.run(else_branch, x, helpers),
                    );
                }
                ANFValue::Loop { body, .. } => {
                    let r = self.run(body, s, helpers);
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
