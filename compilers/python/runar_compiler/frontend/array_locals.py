"""How pass 4 must lower the array locals of one method body. Mirrors
``packages/runar-compiler/src/passes/array-locals.ts``.

A local array (``const k = [a, b]``, only ever read by ``checkMultiSig``) has no
slot of its own: stack lowering keeps the NAMES of its elements and resolves
them where the array is read. Two source shapes break that.

- The array is reassigned in one arm of an ``if`` and read after it. There is no
  slot the arms could merge, so the read saw the array from before. Such an
  array is ``scalar``: pass 4 binds each element as an ordinary local and
  rebuilds the array at every read.
- An element is a local that is reassigned before the array is read. The read
  saw the new value. The element is copied when the array is built
  (``snapshots``).

Every other array keeps the lowering, and the bytes, it always had.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from runar_compiler.frontend.ast_nodes import (
    ArrayLiteralExpr,
    AssignmentStmt,
    Expression,
    ExpressionStmt,
    ForStmt,
    Identifier,
    IfStmt,
    ReturnStmt,
    Statement,
    TernaryExpr,
    VariableDeclStmt,
)


@dataclass
class ArrayLocalPlan:
    #: Source names of the arrays lowered element by element.
    scalar: set[str] = field(default_factory=set)
    #: Array name -> the locals copied when that array is built.
    snapshots: dict[str, set[str]] = field(default_factory=dict)


#: One enclosing block of an event: (id, "loop" | "then" | "else").
_Block = tuple[int, str]


@dataclass
class _Event:
    kind: str  # "read" | "decl" | "assign"
    name: str
    index: int
    path: tuple[_Block, ...]
    value: Expression | None = None


def _may_follow(a: _Event, b: _Event) -> bool:
    """Whether ``b`` can run after ``a``: later in the text, or in a later lap
    of a shared loop."""
    for pa, pb in zip(a.path, b.path):
        if pa == pb:
            if pa[1] == "loop":
                return True
            continue
        if pa[0] == pb[0]:
            return False  # the two arms of one ``if``
        break
    return b.index > a.index


def _collect_events(
    body: list[Statement],
    reads_of: Callable[[Expression | None, set[str]], None],
    ends_with_return: Callable[[list[Statement]], bool],
) -> list[_Event]:
    """Every read, declaration and assignment of a bare local, in source order."""
    events: list[_Event] = []
    next_block = 0

    def add(kind: str, name: str, path: tuple[_Block, ...], value: Expression | None = None) -> None:
        events.append(_Event(kind, name, len(events), path, value))

    def reads(expr: Expression | None, path: tuple[_Block, ...]) -> None:
        names: set[str] = set()
        reads_of(expr, names)
        for name in names:
            add("read", name, path)

    def walk(stmts: list[Statement], path: tuple[_Block, ...]) -> None:
        nonlocal next_block
        for i, stmt in enumerate(stmts):
            if isinstance(stmt, VariableDeclStmt):
                reads(stmt.init, path)
                add("decl", stmt.name, path, stmt.init)
            elif isinstance(stmt, AssignmentStmt):
                reads(stmt.value, path)
                if isinstance(stmt.target, Identifier):
                    add("assign", stmt.target.name, path, stmt.value)
                else:
                    reads(stmt.target, path)
            elif isinstance(stmt, IfStmt):
                reads(stmt.condition, path)
                block = next_block
                next_block += 1
                walk(stmt.then, (*path, (block, "then")))
                # ``lower_statements`` moves the statements after an early
                # return into the else arm.
                if not stmt.else_ and i + 1 < len(stmts) and ends_with_return(stmt.then):
                    walk(stmts[i + 1:], (*path, (block, "else")))
                    return
                walk(stmt.else_ or [], (*path, (block, "else")))
            elif isinstance(stmt, ForStmt):
                if stmt.init is not None:
                    reads(stmt.init.init, path)
                inner = (*path, (next_block, "loop"))
                next_block += 1
                reads(stmt.condition, inner)
                walk(stmt.body, inner)
            elif isinstance(stmt, ReturnStmt):
                reads(stmt.value, path)
            elif isinstance(stmt, ExpressionStmt):
                reads(stmt.expr, path)

    walk(body, ())
    return events


def _array_sources(expr: Expression | None) -> list[Expression]:
    """The array values an expression can evaluate to, looking through ``?:``."""
    if isinstance(expr, TernaryExpr):
        return _array_sources(expr.consequent) + _array_sources(expr.alternate)
    return [expr] if isinstance(expr, (ArrayLiteralExpr, Identifier)) else []


def _grow(into: set[str], step: Callable[[], None]) -> None:
    """Repeat ``step`` until ``into`` stops growing."""
    size = -1
    while size != len(into):
        size = len(into)
        step()


def plan_array_locals(
    body: list[Statement],
    bound_params: list[str],
    reads_of: Callable[[Expression | None, set[str]], None],
    ends_with_return: Callable[[list[Statement]], bool],
) -> ArrayLocalPlan:
    """Plan one body. Names are matched by their source spelling, so a shadowing
    declaration can only add an array to the plan, which costs bytes and never
    correctness.

    ``bound_params`` are the parameters pass 4 binds as locals (those an inlined
    helper reassigns). Any other parameter is read through a fresh copy.
    """
    plan = ArrayLocalPlan()
    events = _collect_events(body, reads_of, ends_with_return)
    decls = [e for e in events if e.kind == "decl"]
    assigns = [e for e in events if e.kind == "assign"]
    reads = [e for e in events if e.kind == "read"]
    sites = [(e, _array_sources(e.value)) for e in decls + assigns]

    # The locals that hold an array.
    arrays: set[str] = set()

    def find_arrays() -> None:
        for e, sources in sites:
            if any(isinstance(v, ArrayLiteralExpr) or v.name in arrays for v in sources):
                arrays.add(e.name)

    _grow(arrays, find_arrays)
    if not arrays:
        return plan

    def declared_outside(name: str, block: _Block) -> bool:
        return any(d.name == name and block not in d.path for d in decls)

    for w in assigns:
        if w.name not in arrays:
            continue
        # ``k = c ? [..] : [..]`` is an assignment in both arms of an ``if``.
        if isinstance(w.value, TernaryExpr):
            plan.scalar.add(w.name)
        # Assigned in an arm, read outside that arm (or by its next lap).
        arm = next((b for b in reversed(w.path) if b[1] != "loop"), None)
        if arm is not None and declared_outside(w.name, arm) and any(
            r.name == w.name and _may_follow(w, r) and (arm not in r.path or r.index < w.index)
            for r in reads
        ):
            plan.scalar.add(w.name)
        # Built in one lap, read in the next before it is built again: the names
        # of its elements already mean the new lap's values.
        if isinstance(w.value, ArrayLiteralExpr) and any(
            b[1] == "loop" and declared_outside(w.name, b)
            and any(r.name == w.name and r.index < w.index and b in r.path for r in reads)
            for b in w.path
        ):
            plan.scalar.add(w.name)

    # The elements of an alias ``k = j`` are only known if ``j`` is scalar too.
    def follow_aliases() -> None:
        for e, sources in sites:
            if e.name in plan.scalar:
                plan.scalar.update(v.name for v in sources if isinstance(v, Identifier) and v.name in arrays)

    _grow(plan.scalar, follow_aliases)

    local_names = {d.name for d in decls} | set(bound_params)
    for e, sources in sites:
        if e.name not in arrays or e.name in plan.scalar:
            continue
        # Every array that may share this one's elements.
        sharing = {e.name}

        def find_sharing() -> None:
            for other, others in sites:
                if any(isinstance(v, Identifier) and v.name in sharing for v in others):
                    sharing.add(other.name)

        _grow(sharing, find_sharing)
        for v in sources:
            if isinstance(v, ArrayLiteralExpr):
                names = [x.name for x in v.elements if isinstance(x, Identifier)]
            else:
                names = [v.name] if v.name in plan.scalar else []
            for name in names:
                if name in local_names and any(
                    w.name == name and _may_follow(e, w)
                    and any(r.name in sharing and _may_follow(w, r) for r in reads)
                    for w in assigns
                ):
                    plan.snapshots.setdefault(e.name, set()).add(name)
    return plan
