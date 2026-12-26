//! Side-effect summary pass.
//!
//! Mirrors `packages/runar-compiler/src/passes/side-effect-summary.ts`.
//!
//! Classifies each method on a `ContractNode` by the side effects it has
//! on the contract's continuation requirements. Walks the
//! private-method call graph so effects buried inside private helpers
//! surface to their public callers.
//!
//! Also consumed by `typecheck.rs`'s requireOutputP2PKH output-layout
//! guards (Crit-3, R-300, index-0 continuation collision) — F-075: those
//! guards must see the same effects the continuation is injected from.
//!
//! Consumed by `anf_lower.rs` for:
//!   - Auto-injecting continuation parameters (`_changePKH`,
//!     `_changeAmount`, `_newAmount`, `txPreimage`) on public stateful
//!     methods.
//!   - Gating emission of the hashOutputs continuation assertion.
//!   - Deciding whether a private-helper call should be inlined into
//!     the caller's binding stream so its `add_output` /
//!     `add_data_output` ANF nodes register on the caller's
//!     continuation hash.
//!
//! Recursion across private methods is forbidden by the language
//! validator, so the call-graph walk terminates.

use std::collections::{HashMap, HashSet};

use super::ast::{ContractNode, Expression, MethodNode, Statement, Visibility};

/// Effects a method has on the contract's continuation. Each flag is
/// `true` if the effect occurs anywhere reachable from the method
/// body, including transitively via private-method calls.
#[derive(Debug, Default, Clone)]
pub struct MethodEffects {
    /// Mutates a non-readonly property (assignment or `++`/`--`).
    pub mutates_state: bool,
    /// The mutable properties it writes, `mutates_state` by name.
    pub written_props: HashSet<String>,
    /// Calls `this.addOutput(...)` or `this.addRawOutput(...)`.
    pub has_state_output: bool,
    /// Calls `this.addDataOutput(...)`.
    pub has_data_output: bool,
    /// Calls `checkPreimage(...)` (manually, outside auto-injected one).
    pub uses_preimage: bool,
    /// Calls `requireOutputP2PKH(...)` with any output index.
    pub calls_require_output_p2pkh: bool,
    /// Calls `requireOutputP2PKH(0, ...)` (literal index 0).
    pub requires_output_p2pkh_zero: bool,
    /// Calls `extractPrevOutputScript(...)` (N-315).
    pub calls_extract_prev_output_script: bool,
}

impl MethodEffects {
    fn union(&mut self, other: &MethodEffects) {
        self.mutates_state |= other.mutates_state;
        self.written_props.extend(other.written_props.iter().cloned());
        self.has_state_output |= other.has_state_output;
        self.has_data_output |= other.has_data_output;
        self.uses_preimage |= other.uses_preimage;
        self.calls_require_output_p2pkh |= other.calls_require_output_p2pkh;
        self.requires_output_p2pkh_zero |= other.requires_output_p2pkh_zero;
        self.calls_extract_prev_output_script |= other.calls_extract_prev_output_script;
    }
}

/// Map from method name to that method's effects. Includes the
/// constructor under the key `"constructor"`.
pub type SideEffectSummary = HashMap<String, MethodEffects>;

/// Continuation-shape decision derived from MethodEffects.
///
/// `needs_change` is true when the method produces a continuation.
/// `includes_change` controls injection of `_changePKH` and
/// `_changeAmount` and the change segment of the continuation hash: it
/// equals `needs_change` except under a SIGHASH_SINGLE base, where BIP-143
/// commits hashOutputs to the same-index output ONLY, so the change output
/// is not committed and the method takes no change params (N-038).
/// `needs_new_amount` controls injection of `_newAmount`. These map
/// directly to ANF auto-param insertion; both sites must agree for a
/// deployed contract to be spendable.
#[derive(Debug, Clone, Copy)]
pub struct ContinuationShape {
    pub needs_change: bool,
    pub includes_change: bool,
    pub needs_new_amount: bool,
    pub is_terminal: bool,
}

/// Whether a method with a continuation under `sighash_type` commits (and
/// takes params for) the change output: false only under a SIGHASH_SINGLE
/// base (N-038).
pub fn includes_change_output(needs_change: bool, sighash_type: i64) -> bool {
    needs_change && (sighash_type & 0x1f) != 0x03
}

impl ContinuationShape {
    /// Shape under the default ALL|FORKID sighash mode.
    pub fn for_effects(eff: &MethodEffects) -> Self {
        Self::for_effects_sighash(eff, super::sighash_directive::SIGHASH_DEFAULT)
    }

    /// Shape under the method's declared sighash type (N-038).
    pub fn for_effects_sighash(eff: &MethodEffects, sighash_type: i64) -> Self {
        let needs_change = eff.mutates_state || eff.has_state_output || eff.has_data_output;
        // addOutput / addRawOutput already specify per-output amounts,
        // so when those are present the single-output _newAmount is
        // redundant. Otherwise the single-output continuation path
        // needs _newAmount to size the new state UTXO.
        let needs_new_amount =
            (eff.mutates_state || eff.has_data_output) && !eff.has_state_output;
        ContinuationShape {
            needs_change,
            includes_change: includes_change_output(needs_change, sighash_type),
            needs_new_amount,
            is_terminal: !needs_change,
        }
    }
}

const STATE_OUTPUT_INTRINSICS: &[&str] = &["addOutput", "addRawOutput"];
const DATA_OUTPUT_INTRINSICS: &[&str] = &["addDataOutput"];

/// Compute the side-effect summary for every method on the contract.
/// On-demand DFS with memoization. The caller does not need a
/// topological sort.
pub fn compute_side_effect_summary(contract: &ContractNode) -> SideEffectSummary {
    let mut summary: SideEffectSummary = HashMap::new();
    let mutable_props: HashSet<String> = contract
        .properties
        .iter()
        .filter(|p| !p.readonly)
        .map(|p| p.name.clone())
        .collect();
    let private_by_name: HashMap<String, &MethodNode> = contract
        .methods
        .iter()
        .filter(|m| !matches!(m.visibility, Visibility::Public))
        .map(|m| (m.name.clone(), m))
        .collect();

    let mut in_progress: HashSet<String> = HashSet::new();

    // Classify every method up front so callers do not need to
    // know about lazy evaluation order.
    classify(
        "constructor",
        &contract.constructor.body,
        &mutable_props,
        &private_by_name,
        &mut summary,
        &mut in_progress,
    );
    for m in &contract.methods {
        classify(
            &m.name,
            &m.body,
            &mutable_props,
            &private_by_name,
            &mut summary,
            &mut in_progress,
        );
    }
    summary
}

/// N-264: the walk is ITERATIVE across calls. It used to classify a callee by
/// recursing from inside the caller's statement walk, so the host stack held
/// every caller's nesting at once: a chain of D helpers that each call the
/// next under K nested ifs (both within their own bounds) needed D*K frames.
/// Now a body walk that meets an unclassified callee abandons itself (its
/// `Err` names the callee), the callee is classified first on an explicit
/// work stack, and the caller's walk restarts. The walk is pure, so a restart
/// yields exactly what the recursive walk did, in the same visit order with
/// the same in-progress set.
fn classify<'a>(
    method_name: &'a str,
    body: &'a [Statement],
    mutable_props: &HashSet<String>,
    private_by_name: &HashMap<String, &'a MethodNode>,
    summary: &mut SideEffectSummary,
    in_progress: &mut HashSet<String>,
) -> MethodEffects {
    if let Some(cached) = summary.get(method_name) {
        return cached.clone();
    }
    if in_progress.contains(method_name) {
        // Defensive: validation should reject recursion before we
        // get here. Returning empty avoids infinite recursion.
        return MethodEffects::default();
    }
    in_progress.insert(method_name.to_string());

    let mut work: Vec<(&'a str, &'a [Statement])> = vec![(method_name, body)];
    while let Some(&(name, stmts)) = work.last() {
        let mut effects = MethodEffects::default();
        let walk = stmts
            .iter()
            .try_for_each(|s| collect_stmt(s, &mut effects, mutable_props, private_by_name, summary, in_progress));
        match walk {
            Err(callee) => {
                in_progress.insert(callee.name.clone());
                work.push((&callee.name, &callee.body));
            }
            Ok(()) => {
                work.pop();
                in_progress.remove(name);
                summary.insert(name.to_string(), effects);
            }
        }
    }
    summary[method_name].clone()
}

/// A callee's effects for the walk in progress, or `Err(callee)` when it has
/// to be classified first (N-264; see `classify`).
fn callee_effects<'a>(
    target: &'a MethodNode,
    summary: &SideEffectSummary,
    in_progress: &HashSet<String>,
) -> Result<MethodEffects, &'a MethodNode> {
    if let Some(cached) = summary.get(&target.name) {
        return Ok(cached.clone());
    }
    if in_progress.contains(&target.name) {
        // Defensive: validation should reject recursion before we
        // get here. Returning empty avoids infinite recursion.
        return Ok(MethodEffects::default());
    }
    Err(target)
}

/// Record a write whose target is a mutable property, or an element of one
/// (`this.arr[i]`, `this.grid[i][j]`). The element form matters before
/// FixedArray expansion (validate / typecheck see the unexpanded contract,
/// D18); after it, element writes are already plain property writes.
fn record_write(target: &Expression, into: &mut MethodEffects, mutable_props: &HashSet<String>) {
    let mut t = target;
    while let Expression::IndexAccess { object, .. } = t {
        t = object.as_ref();
    }
    if let Expression::PropertyAccess { property, .. } = t {
        if mutable_props.contains(property) {
            into.mutates_state = true;
            into.written_props.insert(property.clone());
        }
    }
}

fn collect_stmt<'a>(
    stmt: &Statement,
    into: &mut MethodEffects,
    mutable_props: &HashSet<String>,
    private_by_name: &HashMap<String, &'a MethodNode>,
    summary: &mut SideEffectSummary,
    in_progress: &mut HashSet<String>,
) -> Result<(), &'a MethodNode> {
    match stmt {
        Statement::Assignment { target, value, .. } => {
            record_write(target, into, mutable_props);
            // Both sides may still contain calls (output intrinsics could hide
            // in the target's index/object as well as the value).
            collect_expr(target, into, mutable_props, private_by_name, summary, in_progress)?;
            collect_expr(value, into, mutable_props, private_by_name, summary, in_progress)?;
        }
        Statement::ExpressionStatement { expression, .. } => {
            collect_expr(expression, into, mutable_props, private_by_name, summary, in_progress)?;
        }
        Statement::IfStatement {
            condition,
            then_branch,
            else_branch,
            ..
        } => {
            collect_expr(condition, into, mutable_props, private_by_name, summary, in_progress)?;
            for inner in then_branch {
                collect_stmt(inner, into, mutable_props, private_by_name, summary, in_progress)?;
            }
            if let Some(else_body) = else_branch {
                for inner in else_body {
                    collect_stmt(inner, into, mutable_props, private_by_name, summary, in_progress)?;
                }
            }
        }
        Statement::ForStatement { init, condition, update, body, .. } => {
            // Walk the full loop header: an output intrinsic can hide in init or
            // condition, not only in update/body.
            collect_stmt(init, into, mutable_props, private_by_name, summary, in_progress)?;
            collect_expr(condition, into, mutable_props, private_by_name, summary, in_progress)?;
            collect_stmt(update, into, mutable_props, private_by_name, summary, in_progress)?;
            for inner in body {
                collect_stmt(inner, into, mutable_props, private_by_name, summary, in_progress)?;
            }
        }
        Statement::ReturnStatement { value, .. } => {
            if let Some(expr) = value {
                collect_expr(expr, into, mutable_props, private_by_name, summary, in_progress)?;
            }
        }
        Statement::VariableDecl { init, .. } => {
            collect_expr(init, into, mutable_props, private_by_name, summary, in_progress)?;
        }
    }
    Ok(())
}

fn collect_expr<'a>(
    expr: &Expression,
    into: &mut MethodEffects,
    mutable_props: &HashSet<String>,
    private_by_name: &HashMap<String, &'a MethodNode>,
    summary: &mut SideEffectSummary,
    in_progress: &mut HashSet<String>,
) -> Result<(), &'a MethodNode> {
    match expr {
        Expression::IncrementExpr { operand, .. } | Expression::DecrementExpr { operand, .. } => {
            record_write(operand, into, mutable_props);
            // F-0177: the operand may still hold a call
            // (`this.arr[this.h()]++`), whose helper's effects must surface.
            collect_expr(operand, into, mutable_props, private_by_name, summary, in_progress)?;
        }
        Expression::CallExpr { callee, args, .. } => {
            // this.X(...) or member.X(...) — output intrinsics or
            // private method calls.
            let callee_name: Option<&str> = match callee.as_ref() {
                Expression::PropertyAccess { property, .. } => Some(property.as_str()),
                Expression::MemberExpr { property, .. } => Some(property.as_str()),
                _ => None,
            };
            if let Some(name) = callee_name {
                if STATE_OUTPUT_INTRINSICS.contains(&name) {
                    into.has_state_output = true;
                }
                if DATA_OUTPUT_INTRINSICS.contains(&name) {
                    into.has_data_output = true;
                }
                if let Some(target) = private_by_name.get(name) {
                    let target_eff = callee_effects(target, summary, in_progress)?;
                    into.union(&target_eff);
                }
            }

            // Bareword calls: identifiers that resolve to private
            // methods (Go/Rust DSL surfaces route private helpers as
            // bare identifiers) or to builtins like checkPreimage.
            if let Expression::Identifier { name, .. } = callee.as_ref() {
                if name == "checkPreimage" {
                    into.uses_preimage = true;
                }
                if name == "requireOutputP2PKH" {
                    into.calls_require_output_p2pkh = true;
                    if let Some(Expression::BigIntLiteral { value }) = args.first() {
                        use num_traits::Zero;
                        if value.is_zero() {
                            into.requires_output_p2pkh_zero = true;
                        }
                    }
                }
                if name == "extractPrevOutputScript" {
                    into.calls_extract_prev_output_script = true;
                }
                if let Some(target) = private_by_name.get(name) {
                    let target_eff = callee_effects(target, summary, in_progress)?;
                    into.union(&target_eff);
                }
            }

            for arg in args {
                collect_expr(arg, into, mutable_props, private_by_name, summary, in_progress)?;
            }
            // Walk the callee subexpression too, except for plain
            // identifiers (already handled above).
            if !matches!(callee.as_ref(), Expression::Identifier { .. }) {
                collect_expr(callee, into, mutable_props, private_by_name, summary, in_progress)?;
            }
        }
        Expression::BinaryExpr { left, right, .. } => {
            collect_expr(left, into, mutable_props, private_by_name, summary, in_progress)?;
            collect_expr(right, into, mutable_props, private_by_name, summary, in_progress)?;
        }
        Expression::UnaryExpr { operand, .. } => {
            collect_expr(operand, into, mutable_props, private_by_name, summary, in_progress)?;
        }
        Expression::TernaryExpr {
            condition,
            consequent,
            alternate,
        } => {
            collect_expr(condition, into, mutable_props, private_by_name, summary, in_progress)?;
            collect_expr(consequent, into, mutable_props, private_by_name, summary, in_progress)?;
            collect_expr(alternate, into, mutable_props, private_by_name, summary, in_progress)?;
        }
        Expression::IndexAccess { object, index } => {
            collect_expr(object, into, mutable_props, private_by_name, summary, in_progress)?;
            collect_expr(index, into, mutable_props, private_by_name, summary, in_progress)?;
        }
        Expression::MemberExpr { object, .. } => {
            collect_expr(object, into, mutable_props, private_by_name, summary, in_progress)?;
        }
        Expression::ArrayLiteral { elements } => {
            for el in elements {
                collect_expr(el, into, mutable_props, private_by_name, summary, in_progress)?;
            }
        }
        _ => {}
    }
    Ok(())
}
