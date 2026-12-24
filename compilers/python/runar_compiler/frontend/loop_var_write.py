"""F-0028 -- the loop variable is read-only inside the loop body.

The unrolled loop takes its trip count from the loop header alone and binds
the iterator to ``start + k*step`` at the top of every lap. A write to the
iterator in the body (``i = e``, ``i += e``, ``i++``, ``--i``) therefore
changes nothing about which laps run: the source's skipped lap is still
executed. With a signature or hash check in lap 0 and a permissive arm in
lap 1, that phantom lap makes the predicate spendable by anyone (audit probe
IterSkip).

``find_loop_variable_writes`` returns the location of every such write. It is
scope-aware, because shadowing the iterator is legal and compiles (N-046): a
declaration of the iterator's name in a block hides it for the rest of that
block (its own initializer still sees the loop variable), and a nested ``for``
declaring the same name hides it for that loop's condition, update and body.

Two callers: the validator (diagnostics) and ``_lower_for_statement``
(backstop, since ``lower_to_anf`` is public and cannot rely on validation).
The rule and the sentence are identical in all seven tiers.
"""

from __future__ import annotations

from runar_compiler.frontend.ast_nodes import (
    ArrayLiteralExpr,
    AssignmentStmt,
    BinaryExpr,
    CallExpr,
    DecrementExpr,
    ExpressionStmt,
    ForStmt,
    Identifier,
    IfStmt,
    IncrementExpr,
    IndexAccessExpr,
    MemberExpr,
    ReturnStmt,
    SourceLocation,
    Statement,
    TernaryExpr,
    UnaryExpr,
    VariableDeclStmt,
)


def loop_variable_read_only_message(name: str) -> str:
    """The one sentence every tier emits for a write to loop variable ``name``."""
    return (
        f"Cannot assign to '{name}' inside the loop body: the loop variable is read-only. "
        "The unrolled loop binds it to start + k*step on every lap and takes its trip count "
        "from the loop header alone, so a write to it in the body would not change which laps run"
    )


def _is_identifier_named(e, iter_name: str) -> bool:
    return isinstance(e, Identifier) and e.name == iter_name


def _expr_writes(e, iter_name: str, loc: SourceLocation, out: list[SourceLocation]) -> None:
    if e is None:
        return
    if isinstance(e, (IncrementExpr, DecrementExpr)):
        if _is_identifier_named(e.operand, iter_name):
            out.append(loc)
        _expr_writes(e.operand, iter_name, loc, out)
    elif isinstance(e, BinaryExpr):
        _expr_writes(e.left, iter_name, loc, out)
        _expr_writes(e.right, iter_name, loc, out)
    elif isinstance(e, UnaryExpr):
        _expr_writes(e.operand, iter_name, loc, out)
    elif isinstance(e, CallExpr):
        _expr_writes(e.callee, iter_name, loc, out)
        for a in e.args:
            _expr_writes(a, iter_name, loc, out)
    elif isinstance(e, MemberExpr):
        _expr_writes(e.object, iter_name, loc, out)
    elif isinstance(e, TernaryExpr):
        _expr_writes(e.condition, iter_name, loc, out)
        _expr_writes(e.consequent, iter_name, loc, out)
        _expr_writes(e.alternate, iter_name, loc, out)
    elif isinstance(e, IndexAccessExpr):
        _expr_writes(e.object, iter_name, loc, out)
        _expr_writes(e.index, iter_name, loc, out)
    elif isinstance(e, ArrayLiteralExpr):
        for el in e.elements:
            _expr_writes(el, iter_name, loc, out)


def _statement_writes(stmt, iter_name: str, out: list[SourceLocation]) -> None:
    if stmt is None:
        return
    loc = stmt.source_location
    if isinstance(stmt, VariableDeclStmt):
        _expr_writes(stmt.init, iter_name, loc, out)
    elif isinstance(stmt, AssignmentStmt):
        if _is_identifier_named(stmt.target, iter_name):
            out.append(loc)
        _expr_writes(stmt.target, iter_name, loc, out)
        _expr_writes(stmt.value, iter_name, loc, out)
    elif isinstance(stmt, IfStmt):
        _expr_writes(stmt.condition, iter_name, loc, out)
        _block_writes(stmt.then, iter_name, out)
        _block_writes(stmt.else_, iter_name, out)
    elif isinstance(stmt, ForStmt):
        if stmt.init is not None:
            _expr_writes(stmt.init.init, iter_name, loc, out)
            # A nested loop declaring the same name owns it from here on.
            if stmt.init.name == iter_name:
                return
        _expr_writes(stmt.condition, iter_name, loc, out)
        _statement_writes(stmt.update, iter_name, out)
        _block_writes(stmt.body, iter_name, out)
    elif isinstance(stmt, ReturnStmt):
        _expr_writes(stmt.value, iter_name, loc, out)
    elif isinstance(stmt, ExpressionStmt):
        _expr_writes(stmt.expr, iter_name, loc, out)


def _block_writes(stmts: list[Statement], iter_name: str, out: list[SourceLocation]) -> None:
    for stmt in stmts or []:
        _statement_writes(stmt, iter_name, out)
        # A declaration of the same name shadows the loop variable for the
        # rest of this block.
        if isinstance(stmt, VariableDeclStmt) and stmt.name == iter_name:
            return


def find_loop_variable_writes(body: list[Statement], iter_name: str) -> list[SourceLocation]:
    """Locations of every write to the loop variable ``iter_name`` in ``body``."""
    out: list[SourceLocation] = []
    _block_writes(body, iter_name, out)
    return out
