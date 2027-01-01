use super::ast::Statement;

/// N-511: on `.runar.rs` and `.runar.move`, with a declared return type, the
/// trailing expression statement becomes an explicit return, also in both arms
/// of a trailing if/else (`if c { x } else { 0 }`). The return keeps the
/// expression statement's own source location, so the lowered ANF is unchanged.
pub(crate) fn promote_tail_returns(stmts: &mut Vec<Statement>) {
    match stmts.pop() {
        Some(Statement::ExpressionStatement { expression, source_location }) => {
            stmts.push(Statement::ReturnStatement { value: Some(expression), source_location });
        }
        Some(Statement::IfStatement { condition, mut then_branch, else_branch: Some(mut else_stmts), source_location }) => {
            if !else_stmts.is_empty() {
                promote_tail_returns(&mut then_branch);
                promote_tail_returns(&mut else_stmts);
            }
            stmts.push(Statement::IfStatement { condition, then_branch, else_branch: Some(else_stmts), source_location });
        }
        Some(other) => stmts.push(other),
        None => {}
    }
}
