"""Statements in a constructor body, or in a ``.runar.go`` / ``.runar.rs`` ``init()``,
that no compiled contract would carry.

The constructor body is not compiled into the locking script. One statement in it
sets a value: a top-level ``this.p = x``, where ``x`` is a constructor parameter,
which gives ``p`` its deploy-time slot. Every other write used to vanish without a
word: ``c: bigint = 0n`` with ``this.c = 5n`` in the constructor deployed 0, and
``if (c > 5n) { c = 5n; } this.c = c;`` deployed the argument unclamped.

``find_ignored_constructor_writes`` returns every such write, following calls to
the contract's own methods. A bare name counts as a write when it is a parameter
or a property (``.runar.sol`` writes ``c++`` for ``this.c++``) and no local of that
name is in scope. A property that has no initializer and is never assigned a
parameter is left out for its top-level writes: the "has no deploy-time value"
check already refuses it.

An output intrinsic (``this.addOutput(...)``) reached from the constructor is
reported too: the constructor adds no output.

An ``assert`` reached from the constructor is reported too: it does not check the
deployment arguments.

A call to any other built-in is reported too, whether or not its value is used:
``safediv(1n, k)`` looks like a zero check and checks nothing.

The rule and the sentences are identical in all seven tiers.
"""

from __future__ import annotations

from runar_compiler.frontend.ast_nodes import (
    ArrayLiteralExpr,
    AssignmentStmt,
    BinaryExpr,
    CallExpr,
    ContractNode,
    DecrementExpr,
    ExpressionStmt,
    ForStmt,
    Identifier,
    IfStmt,
    IncrementExpr,
    IndexAccessExpr,
    MemberExpr,
    PropertyAccessExpr,
    ReturnStmt,
    SourceLocation,
    TernaryExpr,
    UnaryExpr,
    VariableDeclStmt,
)

# A statement in init() other than ``property = value``.
INIT_STATEMENT_MESSAGE = (
    "init() may contain only 'property = value' assignments to declared properties; "
    "any other statement in it would be ignored"
)


# An exported ``Init()`` without parameters in .runar.go. It lowers to the name of
# the init() hook and would be consumed as one, not kept as a public method (F-0093).
INIT_EXPORTED_MESSAGE = (
    "exported Init() is not the property-initializer hook: name it init() (unexported) to set "
    "property defaults, or give it parameters to make it a public method"
)


def ignored_constructor_write_message(name: str) -> str:
    return (
        f"The constructor's write to '{name}' would be ignored: the constructor body is not compiled "
        "into the locking script, and only a top-level assignment of a constructor parameter to a "
        "property sets a value. Give the property a literal initializer, or pass the value as a "
        "constructor argument."
    )


def ignored_constructor_output_message(name: str) -> str:
    return (
        f"The constructor's call to '{name}' would be ignored: the constructor body is not compiled "
        "into the locking script, so it cannot add an output. Add the output in a public method."
    )


def ignored_constructor_call_message(name: str) -> str:
    return (
        f"The constructor's call to '{name}' would be ignored: the constructor body is not compiled "
        "into the locking script, so the call has no effect. Compute or check the value before "
        "deploying, or make the call in a public method."
    )


_ASSERT_MESSAGE = (
    "The constructor's assert would be ignored: the constructor body is not compiled into the locking script, so it d"
    "oes not check the deployment arguments. Check them before deploying, or assert the condition in a public method."
)

_OUTPUT_INTRINSICS = frozenset(("addOutput", "addRawOutput", "addDataOutput"))


class _Finder:
    def __init__(self, contract: ContractNode) -> None:
        ctor = contract.constructor
        self.params = frozenset(p.name for p in ctor.params)
        self.initialized = {p.name for p in contract.properties if p.initializer is not None}
        self.methods = {m.name: m for m in contract.methods}
        self.param_fed = {
            s.target.property
            for s in ctor.body
            if isinstance(s, AssignmentStmt)
            and isinstance(s.target, PropertyAccessExpr)
            and self._is_param(s.value, self.params)
        }
        # (message, location)
        self.out: list[tuple[str, SourceLocation]] = []
        # (called own method, location of the constructor statement that reaches it)
        self.calls: list[tuple[str, SourceLocation]] = []
        # Set while a called method is walked: its writes are reported at the call.
        self.call_loc: SourceLocation | None = None

        self._block(ctor.body, self.params | {p.name for p in contract.properties}, True)
        visited: set[str] = set()
        for name, loc in self.calls:  # grows while iterating
            if name in visited:
                continue
            visited.add(name)
            self.call_loc = loc
            self._block(self.methods[name].body, frozenset(), False)

    def _is_param(self, e, in_scope: frozenset[str]) -> bool:
        """``e`` is a bare constructor parameter that no local shadows."""
        return isinstance(e, Identifier) and e.name in self.params and e.name in in_scope

    def _write(self, target, names: frozenset[str], loc: SourceLocation) -> None:
        while isinstance(target, IndexAccessExpr):
            target = target.object
        if isinstance(target, PropertyAccessExpr):
            self.out.append((ignored_constructor_write_message(target.property), self.call_loc or loc))
        elif isinstance(target, Identifier) and target.name in names:
            self.out.append((ignored_constructor_write_message(target.name), self.call_loc or loc))

    def _expr(self, e, names: frozenset[str], loc: SourceLocation) -> None:
        if isinstance(e, (IncrementExpr, DecrementExpr)):
            self._write(e.operand, names, loc)
            self._expr(e.operand, names, loc)
        elif isinstance(e, BinaryExpr):
            self._expr(e.left, names, loc)
            self._expr(e.right, names, loc)
        elif isinstance(e, UnaryExpr):
            self._expr(e.operand, names, loc)
        elif isinstance(e, CallExpr):
            c = e.callee
            name = (
                c.name if isinstance(c, Identifier)
                else c.property if isinstance(c, (PropertyAccessExpr, MemberExpr))
                else None
            )
            # A bare super(...) runs no method of the contract.
            if name in self.methods and not (name == "super" and isinstance(c, Identifier)):
                self.calls.append((name, self.call_loc or loc))
            builtin = name not in ("super", "assert") if isinstance(c, Identifier) else name == "getStateScript"
            if builtin and name not in self.methods:
                self.out.append((ignored_constructor_call_message(name), self.call_loc or loc))
            if name == "assert" and isinstance(c, Identifier):
                self.out.append((_ASSERT_MESSAGE, self.call_loc or loc))
            if name in _OUTPUT_INTRINSICS and not isinstance(c, Identifier):
                self.out.append((ignored_constructor_output_message(name), self.call_loc or loc))
            self._expr(c, names, loc)
            for a in e.args:
                self._expr(a, names, loc)
        elif isinstance(e, MemberExpr):
            self._expr(e.object, names, loc)
        elif isinstance(e, TernaryExpr):
            self._expr(e.condition, names, loc)
            self._expr(e.consequent, names, loc)
            self._expr(e.alternate, names, loc)
        elif isinstance(e, IndexAccessExpr):
            self._expr(e.object, names, loc)
            self._expr(e.index, names, loc)
        elif isinstance(e, ArrayLiteralExpr):
            for el in e.elements:
                self._expr(el, names, loc)

    def _statement(self, stmt, names: frozenset[str], top: bool) -> None:
        if stmt is None:
            return
        loc = stmt.source_location
        if isinstance(stmt, VariableDeclStmt):
            self._expr(stmt.init, names, loc)
        elif isinstance(stmt, AssignmentStmt):
            handled = top and isinstance(stmt.target, PropertyAccessExpr) and (
                self._is_param(stmt.value, names)
                or (stmt.target.property not in self.initialized and stmt.target.property not in self.param_fed)
            )
            if not handled:
                self._write(stmt.target, names, loc)
            # A call as the target (``abs(a) = 5n``) is refused by the type checker.
            if not isinstance(stmt.target, CallExpr):
                self._expr(stmt.target, names, loc)
            self._expr(stmt.value, names, loc)
        elif isinstance(stmt, IfStmt):
            self._expr(stmt.condition, names, loc)
            self._block(stmt.then, names, False)
            self._block(stmt.else_, names, False)
        elif isinstance(stmt, ForStmt):
            if stmt.init is not None:
                self._expr(stmt.init.init, names, loc)
                names = names - {stmt.init.name}
            self._expr(stmt.condition, names, loc)
            self._statement(stmt.update, names, False)
            self._block(stmt.body, names, False)
        elif isinstance(stmt, ReturnStmt):
            self._expr(stmt.value, names, loc)
        elif isinstance(stmt, ExpressionStmt):
            self._expr(stmt.expr, names, loc)

    def _block(self, stmts, names: frozenset[str], top: bool) -> None:
        for stmt in stmts or []:
            self._statement(stmt, names, top)
            if isinstance(stmt, VariableDeclStmt):
                names = names - {stmt.name}


def find_ignored_constructor_writes(contract: ContractNode) -> list[tuple[str, SourceLocation]]:
    """``(message, location)`` of every constructor statement that would be ignored."""
    return _Finder(contract).out
