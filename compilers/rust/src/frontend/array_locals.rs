//! How pass 4 must lower the array locals of one method body. Mirrors
//! `packages/runar-compiler/src/passes/array-locals.ts`.
//!
//! A local array (`const k = [a, b]`, only ever read by `checkMultiSig`) has no
//! slot of its own: stack lowering keeps the NAMES of its elements and resolves
//! them where the array is read. Two source shapes break that.
//!
//!   - The array is reassigned in one arm of an `if` and read after it. There is
//!     no slot the arms could merge, so the read saw the array from before. Such
//!     an array is `scalar`: pass 4 binds each element as an ordinary local and
//!     rebuilds the array at every read.
//!   - An element is a local that is reassigned before the array is read. The
//!     read saw the new value. The element is copied when the array is built
//!     (`snapshots`).
//!
//! Every other array keeps the lowering, and the bytes, it always had.

use std::collections::{HashMap, HashSet};

use super::anf_lower::{branch_ends_with_return, collect_expression_reads};
use super::ast::{Expression, Statement};

#[derive(Default)]
pub(super) struct ArrayLocalPlan {
    /// Source names of the arrays lowered element by element.
    pub(super) scalar: HashSet<String>,
    /// Array name -> the locals copied when that array is built.
    pub(super) snapshots: HashMap<String, HashSet<String>>,
}

#[derive(Clone, Copy, PartialEq)]
enum BlockKind {
    Loop,
    Then,
    Else,
}

/// One enclosing block of an event: a loop, or an arm of an `if`.
#[derive(Clone, Copy, PartialEq)]
struct Block {
    id: usize,
    kind: BlockKind,
}

#[derive(PartialEq)]
enum EventKind {
    Read,
    Decl,
    Assign,
}

struct Event<'a> {
    kind: EventKind,
    name: String,
    index: usize,
    path: Vec<Block>,
    value: Option<&'a Expression>,
}

/// Whether `b` can run after `a`: later in the text, or in a later lap of a
/// shared loop.
fn may_follow(a: &Event, b: &Event) -> bool {
    for (pa, pb) in a.path.iter().zip(&b.path) {
        if pa == pb {
            if pa.kind == BlockKind::Loop {
                return true;
            }
            continue;
        }
        if pa.id == pb.id {
            return false; // the two arms of one `if`
        }
        break;
    }
    b.index > a.index
}

/// Records every read, declaration and assignment of a bare local, in source
/// order.
#[derive(Default)]
struct Collector<'a> {
    events: Vec<Event<'a>>,
    next_block: usize,
}

impl<'a> Collector<'a> {
    fn add(&mut self, kind: EventKind, name: &str, path: &[Block], value: Option<&'a Expression>) {
        let index = self.events.len();
        self.events.push(Event { kind, name: name.to_string(), index, path: path.to_vec(), value });
    }

    fn reads(&mut self, expr: &Expression, path: &[Block]) {
        let mut names = HashSet::new();
        collect_expression_reads(expr, &mut names);
        for name in &names {
            self.add(EventKind::Read, name, path, None);
        }
    }

    fn block_id(&mut self) -> usize {
        self.next_block += 1;
        self.next_block
    }

    fn walk(&mut self, stmts: &'a [Statement], path: &[Block]) {
        let enter = |id: usize, kind: BlockKind| -> Vec<Block> {
            let mut inner = path.to_vec();
            inner.push(Block { id, kind });
            inner
        };
        for (i, stmt) in stmts.iter().enumerate() {
            match stmt {
                Statement::VariableDecl { name, init, .. } => {
                    self.reads(init, path);
                    self.add(EventKind::Decl, name, path, Some(init));
                }
                Statement::Assignment { target, value, .. } => {
                    self.reads(value, path);
                    match target {
                        Expression::Identifier { name, .. } => {
                            self.add(EventKind::Assign, name, path, Some(value));
                        }
                        _ => self.reads(target, path),
                    }
                }
                Statement::IfStatement { condition, then_branch, else_branch, .. } => {
                    self.reads(condition, path);
                    let id = self.block_id();
                    self.walk(then_branch, &enter(id, BlockKind::Then));
                    // `lower_statements_with_reads` moves the statements after an
                    // early return into the else arm.
                    if else_branch.is_none() && i + 1 < stmts.len() && branch_ends_with_return(then_branch) {
                        self.walk(&stmts[i + 1..], &enter(id, BlockKind::Else));
                        return;
                    }
                    if let Some(otherwise) = else_branch {
                        self.walk(otherwise, &enter(id, BlockKind::Else));
                    }
                }
                Statement::ForStatement { init, condition, body, .. } => {
                    if let Statement::VariableDecl { init, .. } = init.as_ref() {
                        self.reads(init, path);
                    }
                    let inner = enter(self.block_id(), BlockKind::Loop);
                    self.reads(condition, &inner);
                    self.walk(body, &inner);
                }
                Statement::ReturnStatement { value, .. } => {
                    if let Some(value) = value {
                        self.reads(value, path);
                    }
                }
                Statement::ExpressionStatement { expression, .. } => self.reads(expression, path),
            }
        }
    }
}

/// The array values an expression can evaluate to, looking through `?:`.
fn array_sources(expr: &Expression) -> Vec<&Expression> {
    match expr {
        Expression::TernaryExpr { consequent, alternate, .. } => {
            let mut out = array_sources(consequent);
            out.extend(array_sources(alternate));
            out
        }
        Expression::ArrayLiteral { .. } | Expression::Identifier { .. } => vec![expr],
        _ => Vec::new(),
    }
}

fn identifier(expr: &Expression) -> Option<&String> {
    match expr {
        Expression::Identifier { name, .. } => Some(name),
        _ => None,
    }
}

/// Repeat `step` until `set` stops growing.
fn grow(set: &mut HashSet<String>, step: impl Fn(&mut HashSet<String>)) {
    loop {
        let size = set.len();
        step(set);
        if set.len() == size {
            return;
        }
    }
}

/// Plan one body. Names are matched by their source spelling, so a shadowing
/// declaration can only add an array to the plan, which costs bytes and never
/// correctness.
///
/// `bound_params` are the parameters pass 4 binds as locals (those an inlined
/// helper reassigns). Any other parameter is read through a fresh copy.
pub(super) fn plan_array_locals(body: &[Statement], bound_params: &[String]) -> ArrayLocalPlan {
    let mut plan = ArrayLocalPlan::default();
    let mut collector = Collector::default();
    collector.walk(body, &[]);
    let of = |kind: EventKind| -> Vec<&Event> { collector.events.iter().filter(|e| e.kind == kind).collect() };
    let decls = of(EventKind::Decl);
    let assigns = of(EventKind::Assign);
    let reads = of(EventKind::Read);
    let sites: Vec<(&Event, Vec<&Expression>)> = decls
        .iter()
        .chain(&assigns)
        .map(|e| (*e, e.value.map(array_sources).unwrap_or_default()))
        .collect();

    // The locals that hold an array.
    let mut arrays: HashSet<String> = HashSet::new();
    grow(&mut arrays, |arrays| {
        for (e, sources) in &sites {
            if sources.iter().any(|v| identifier(v).map_or(true, |n| arrays.contains(n))) {
                arrays.insert(e.name.clone());
            }
        }
    });
    if arrays.is_empty() {
        return plan;
    }

    let declared_outside =
        |name: &str, block: &Block| decls.iter().any(|d| d.name == name && !d.path.contains(block));

    for w in &assigns {
        if !arrays.contains(&w.name) {
            continue;
        }
        // `k = c ? [..] : [..]` is an assignment in both arms of an `if`.
        let ternary = matches!(w.value, Some(Expression::TernaryExpr { .. }));
        // Assigned in an arm, read outside that arm (or by its next lap).
        let escapes_arm = w.path.iter().rev().find(|b| b.kind != BlockKind::Loop).map_or(false, |arm| {
            declared_outside(&w.name, arm)
                && reads.iter().any(|r| {
                    r.name == w.name && may_follow(w, r) && (!r.path.contains(arm) || r.index < w.index)
                })
        });
        // Built in one lap, read in the next before it is built again: the names
        // of its elements already mean the new lap's values.
        let read_next_lap = matches!(w.value, Some(Expression::ArrayLiteral { .. }))
            && w.path.iter().any(|b| {
                b.kind == BlockKind::Loop
                    && declared_outside(&w.name, b)
                    && reads.iter().any(|r| r.name == w.name && r.index < w.index && r.path.contains(b))
            });
        if ternary || escapes_arm || read_next_lap {
            plan.scalar.insert(w.name.clone());
        }
    }
    // The elements of an alias `k = j` are only known if `j` is scalar too.
    grow(&mut plan.scalar, |scalar| {
        for (e, sources) in &sites {
            if scalar.contains(&e.name) {
                for name in sources.iter().filter_map(|v| identifier(v)).filter(|n| arrays.contains(*n)) {
                    scalar.insert(name.clone());
                }
            }
        }
    });

    for (e, sources) in &sites {
        if !arrays.contains(&e.name) || plan.scalar.contains(&e.name) {
            continue;
        }
        // Every array that may share this one's elements.
        let mut sharing = HashSet::from([e.name.clone()]);
        grow(&mut sharing, |sharing| {
            for (s, sources) in &sites {
                if sources.iter().filter_map(|v| identifier(v)).any(|n| sharing.contains(n)) {
                    sharing.insert(s.name.clone());
                }
            }
        });
        for v in sources {
            let names: Vec<&String> = match v {
                Expression::ArrayLiteral { elements } => elements.iter().filter_map(identifier).collect(),
                _ => identifier(v).into_iter().filter(|n| plan.scalar.contains(*n)).collect(),
            };
            for name in names {
                let is_local = bound_params.contains(name) || decls.iter().any(|d| d.name == *name);
                let read_after_change = assigns.iter().any(|w| {
                    w.name == *name
                        && may_follow(e, w)
                        && reads.iter().any(|r| sharing.contains(&r.name) && may_follow(w, r))
                });
                if is_local && read_after_change {
                    plan.snapshots.entry(e.name.clone()).or_default().insert(name.clone());
                }
            }
        }
    }
    plan
}
