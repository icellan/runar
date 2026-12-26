"""N-342 -- a ``const`` local on the ``.runar.ts`` surface cannot be reassigned;
since N-344 the same holds for ``.runar.rs`` (``let`` without ``mut``) and
``.runar.zig`` (``const``).

spec/grammar.md section 9: "``const`` variables cannot be reassigned." The
parser recorded ``mutable=False`` for ``const`` and nothing ever read it, so
``const s = 1n; s = s + x;`` compiled. Refused, with one sentence in all seven
tiers: ``x = e`` (and the compound forms the parser desugars to it), ``x++`` /
``++x`` / ``x--`` / ``--x``, as a statement or anywhere inside an expression
(F-0319), located at the enclosing statement, and a ``const`` for-initializer,
which the loop's own ``i++`` then advances. Element writes (``x[0] = e``) are not touched.
Scoping follows blocks. Runs on the ``.runar.ts``, ``.runar.rs`` and
``.runar.zig`` parse results, whose parsers record the declaration kind
faithfully: other surfaces spell immutability differently and several parsers
record ``mutable`` as a constant.
"""

from __future__ import annotations

from runar_compiler.frontend.ast_nodes import (
    ArrayLiteralExpr,
    AssignmentStmt,
    BinaryExpr,
    CallExpr,
    ContractNode,
    DecrementExpr,
    Expression,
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
from runar_compiler.frontend.diagnostic import Diagnostic, Severity


def const_reassign_message(name: str) -> str:
    """The one sentence every tier emits for reassigning const ``name``."""
    return f"Cannot assign to '{name}' because it is a constant."


def _lookup(scopes: list[dict[str, bool]], name: str) -> bool | None:
    for scope in reversed(scopes):
        if name in scope:
            return scope[name]
    return None


def _check_target(target, scopes, loc: SourceLocation, out: list[Diagnostic]) -> None:
    if isinstance(target, Identifier) and _lookup(scopes, target.name) is False:
        out.append(Diagnostic(const_reassign_message(target.name), Severity.ERROR, loc))


def _check_expr(expr, scopes, loc: SourceLocation, out: list[Diagnostic]) -> None:
    """Report every ``++`` / ``--`` on a const local in ``expr``, nested ones included."""
    subs: list = []
    if isinstance(expr, (IncrementExpr, DecrementExpr)):
        _check_target(expr.operand, scopes, loc, out)
        subs = [expr.operand]
    elif isinstance(expr, BinaryExpr):
        subs = [expr.left, expr.right]
    elif isinstance(expr, UnaryExpr):
        subs = [expr.operand]
    elif isinstance(expr, CallExpr):
        subs = [expr.callee, *expr.args]
    elif isinstance(expr, MemberExpr):
        subs = [expr.object]
    elif isinstance(expr, TernaryExpr):
        subs = [expr.condition, expr.consequent, expr.alternate]
    elif isinstance(expr, IndexAccessExpr):
        subs = [expr.object, expr.index]
    elif isinstance(expr, ArrayLiteralExpr):
        subs = expr.elements
    for sub in subs:
        _check_expr(sub, scopes, loc, out)


def _check_simple(stmt, scopes, out: list[Diagnostic]) -> None:
    if isinstance(stmt, AssignmentStmt):
        _check_target(stmt.target, scopes, stmt.source_location, out)
        _check_expr(stmt.target, scopes, stmt.source_location, out)
        _check_expr(stmt.value, scopes, stmt.source_location, out)
    elif isinstance(stmt, ExpressionStmt):
        _check_expr(stmt.expr, scopes, stmt.source_location, out)
    elif isinstance(stmt, ReturnStmt):
        _check_expr(stmt.value, scopes, stmt.source_location, out)


def _walk(stmts: list[Statement], scopes: list[dict[str, bool]], out: list[Diagnostic]) -> None:
    here: dict[str, bool] = {}
    scopes.append(here)
    for stmt in stmts:
        if isinstance(stmt, VariableDeclStmt):
            _check_expr(stmt.init, scopes, stmt.source_location, out)
            here[stmt.name] = stmt.mutable
        elif isinstance(stmt, IfStmt):
            _check_expr(stmt.condition, scopes, stmt.source_location, out)
            _walk(stmt.then, scopes, out)
            _walk(stmt.else_, scopes, out)
        elif isinstance(stmt, ForStmt):
            loop_scope: dict[str, bool] = {}
            if stmt.init is not None:
                _check_expr(stmt.init.init, scopes, stmt.source_location, out)
                loop_scope[stmt.init.name] = stmt.init.mutable
            scopes.append(loop_scope)
            _check_expr(stmt.condition, scopes, stmt.source_location, out)
            _check_simple(stmt.update, scopes, out)
            _walk(stmt.body, scopes, out)
            scopes.pop()
        else:
            _check_simple(stmt, scopes, out)
    scopes.pop()


def check_const_reassignment(contract: ContractNode) -> list[Diagnostic]:
    """A diagnostic for every reassigned ``const`` local in ``contract``."""
    out: list[Diagnostic] = []
    _walk(contract.constructor.body, [], out)
    for method in contract.methods:
        _walk(method.body, [], out)
    return out
