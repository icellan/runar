//! F-0028 — the loop variable is read-only inside the loop body.
//!
//! The unrolled loop takes its trip count from the loop header alone and binds
//! the iterator to `start + k*step` at the top of every lap. A write to the
//! iterator in the body (`i = e`, `i += e`, `i++`, `--i`) therefore changes
//! nothing about which laps run: the source's skipped lap is still executed.
//! With a signature or hash check in lap 0 and a permissive arm in lap 1, that
//! phantom lap makes the predicate spendable by anyone (audit probe IterSkip).
//!
//! `find_loop_variable_writes` returns the location of every such write. It is
//! scope-aware, because shadowing the iterator is legal and compiles (N-046):
//! a declaration of the iterator's name in a block hides it for the rest of
//! that block (its own initializer still sees the loop variable), and a nested
//! `for` declaring the same name hides it for that loop's condition, update
//! and body.
//!
//! Two callers: the validator (diagnostics) and `lower_for_statement`
//! (backstop, since `lower_to_anf` is public and cannot rely on validation).
//! The rule and the sentence are identical in all seven tiers.

use super::ast::{Expression, SourceLocation, Statement};

/// The one sentence every tier emits for a write to loop variable `name`.
pub fn loop_variable_read_only_message(name: &str) -> String {
    format!(
        "Cannot assign to '{}' inside the loop body: the loop variable is read-only. \
         The unrolled loop binds it to start + k*step on every lap and takes its trip count \
         from the loop header alone, so a write to it in the body would not change which laps run",
        name
    )
}

fn is_identifier_named(e: &Expression, iter: &str) -> bool {
    matches!(e, Expression::Identifier { name, .. } if name == iter)
}

fn expr_writes(e: &Expression, iter: &str, loc: &SourceLocation, out: &mut Vec<SourceLocation>) {
    match e {
        Expression::IncrementExpr { operand, .. } | Expression::DecrementExpr { operand, .. } => {
            if is_identifier_named(operand, iter) {
                out.push(loc.clone());
            }
            expr_writes(operand, iter, loc, out);
        }
        Expression::BinaryExpr { left, right, .. } => {
            expr_writes(left, iter, loc, out);
            expr_writes(right, iter, loc, out);
        }
        Expression::UnaryExpr { operand, .. } => expr_writes(operand, iter, loc, out),
        Expression::CallExpr { callee, args, .. } => {
            expr_writes(callee, iter, loc, out);
            for a in args {
                expr_writes(a, iter, loc, out);
            }
        }
        Expression::MemberExpr { object, .. } => expr_writes(object, iter, loc, out),
        Expression::TernaryExpr { condition, consequent, alternate } => {
            expr_writes(condition, iter, loc, out);
            expr_writes(consequent, iter, loc, out);
            expr_writes(alternate, iter, loc, out);
        }
        Expression::IndexAccess { object, index } => {
            expr_writes(object, iter, loc, out);
            expr_writes(index, iter, loc, out);
        }
        Expression::ArrayLiteral { elements, .. } => {
            for el in elements {
                expr_writes(el, iter, loc, out);
            }
        }
        _ => {}
    }
}

fn statement_writes(stmt: &Statement, iter: &str, out: &mut Vec<SourceLocation>) {
    match stmt {
        Statement::VariableDecl { init, source_location, .. } => {
            expr_writes(init, iter, source_location, out);
        }
        Statement::Assignment { target, value, source_location } => {
            if is_identifier_named(target, iter) {
                out.push(source_location.clone());
            }
            expr_writes(target, iter, source_location, out);
            expr_writes(value, iter, source_location, out);
        }
        Statement::IfStatement { condition, then_branch, else_branch, source_location } => {
            expr_writes(condition, iter, source_location, out);
            block_writes(then_branch, iter, out);
            if let Some(e) = else_branch {
                block_writes(e, iter, out);
            }
        }
        Statement::ForStatement { init, condition, update, body, source_location } => {
            if let Statement::VariableDecl { name, init: init_expr, .. } = init.as_ref() {
                expr_writes(init_expr, iter, source_location, out);
                // A nested loop declaring the same name owns it from here on.
                if name == iter {
                    return;
                }
            }
            expr_writes(condition, iter, source_location, out);
            statement_writes(update, iter, out);
            block_writes(body, iter, out);
        }
        Statement::ReturnStatement { value, source_location } => {
            if let Some(v) = value {
                expr_writes(v, iter, source_location, out);
            }
        }
        Statement::ExpressionStatement { expression, source_location } => {
            expr_writes(expression, iter, source_location, out);
        }
    }
}

fn block_writes(stmts: &[Statement], iter: &str, out: &mut Vec<SourceLocation>) {
    for stmt in stmts {
        statement_writes(stmt, iter, out);
        // A declaration of the same name shadows the loop variable for the
        // rest of this block.
        if matches!(stmt, Statement::VariableDecl { name, .. } if name == iter) {
            return;
        }
    }
}

/// Locations of every write to the loop variable `iter` in a loop `body`.
pub fn find_loop_variable_writes(body: &[Statement], iter: &str) -> Vec<SourceLocation> {
    let mut out = Vec::new();
    block_writes(body, iter, &mut out);
    out
}
