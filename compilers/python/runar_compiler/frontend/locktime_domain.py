"""D26: a block-height locktime gate must pin the locktime domain.

Mirrors packages/runar-compiler/src/passes/locktime-domain.ts (same rule and
text in all seven tiers; read that file for the full rationale).

Consensus reads an nLockTime below 500,000,000 as a block height and one at or
above it as a Unix timestamp, so ``extractLocktime(p) >= H`` for a height H is
passed at once by any timestamp-domain locktime.

A GATE is a lower-bound compare on a locktime read (``extractLocktime(...)``,
a local bound to it, or a private helper's parameter a call passes it: a
DIRECT read; ``currentBlockHeight()`` is not one, it asserts its own value
``< 500000000`` at the call, so it is a height by construction), unless the other side is a timestamp-domain
literal (it pins the domain itself) or the vacuous ``>= 0``. A value DERIVED
from a read (arithmetic, bitwise, shift,
unary ``-``/``~``, a ternary arm, a builtin taking a read, or a local some of
whose bindings are not direct reads) is a gate under any lower bound and never
a pin. A PIN is an asserted domain bound on a direct read, the asserted
condition itself or a top-level ``&&`` conjunct.

The rule is PER PATH, with D18's walk shape (continuation_rules.py) and two
bits, gate seen / pin seen: every path through a public method that carries a
gate must also carry a pin. The --ir path re-derives it in
ir/locktime_domain.py.
"""

from __future__ import annotations

import dataclasses

from runar_compiler.frontend.ast_nodes import (
    ArrayLiteralExpr,
    AssignmentStmt,
    BigIntLiteral,
    BinaryExpr,
    ByteStringLiteral,
    CallExpr,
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
    TernaryExpr,
    UnaryExpr,
    VariableDeclStmt,
)


def locktime_domain_message(method: str) -> str:
    """D26: the shared error text."""
    return (
        f"method '{method}' compares extractLocktime against a lower bound without pinning the locktime domain: "
        "consensus reads an nLockTime of 500000000 or more as a Unix timestamp, so on that path any such locktime "
        "passes a block-height gate at once. On every path that compares, assert(extractLocktime(preimage) < "
        "500000000n) for a block-height gate, or assert(extractLocktime(preimage) >= 500000000n) for a timestamp gate"
    )


# The first nLockTime value consensus reads as a Unix timestamp.
LOCKTIME_THRESHOLD = 500000000

# Path-state bits: gate seen / pin seen.
G = 1
P = 2
FRESH = frozenset({0})


def unpinned(states) -> bool:
    return any(x & G and not x & P for x in states)


def or_all(states: frozenset[int], bits: int) -> frozenset[int]:
    return frozenset(x | bits for x in states)


def compose(a: frozenset[int], b: frozenset[int]) -> frozenset[int]:
    return frozenset(x | y for x in a for y in b)


_FLIP = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}


def classify(op: str, other: int | None) -> str:
    """Classify ``lt <op> other`` (the locktime read on the left); ``other`` is
    the literal's value, or None when it is not a bigint literal."""
    if op in (">=", ">"):
        # `>= 0n` is vacuous (every locktime passes it): no gate. Only literal
        # 0: a negative bound is a negation in source but may be a literal in IR.
        if op == ">=" and other == 0:
            return "none"
        ts = other is not None and (
            other >= LOCKTIME_THRESHOLD if op == ">=" else other >= LOCKTIME_THRESHOLD - 1
        )
        return "pin" if ts else "gate"
    if other is None:
        return "none"
    if op == "<":
        height = 0 < other <= LOCKTIME_THRESHOLD
    else:
        height = 0 <= other < LOCKTIME_THRESHOLD
    return "pin" if height else "none"


# Taint level of a value: not a locktime read / a direct read / derived from one.
NONE = 0
DIRECT = 1
DERIVED = 2
# Operators whose result derives from their operands (compares and logic do not).
PROPAGATE = frozenset({"+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>"})
PROPAGATE_UNARY = frozenset({"-", "~"})


def solve_taint(binds, tainted, direct) -> dict[str, int]:
    """Taint of a set of names from their bindings, deterministic and
    order-blind: least fixpoint for the tainted set, then greatest fixpoint
    (within it) for the names all of whose bindings are direct reads."""
    t: set[str] = set()
    changed = True
    while changed:
        changed = False
        for name, b in binds:
            if name not in t and tainted(b, t):
                t.add(name)
                changed = True
    d = set(t)
    changed = True
    while changed:
        changed = False
        for name, b in binds:
            if name in d and not direct(b, d):
                d.discard(name)
                changed = True
    return {n: (DIRECT if n in d else DERIVED) for n in t}


def classify_compare(op, left, right, level, literal) -> str:
    """Each tainted side is read as the left one. A direct read classifies
    against the other side's literal; a derived value is a gate under any
    lower bound and never a pin. A gate on either side wins over a pin."""
    if op not in _FLIP:
        return "none"

    def side(lv: int, o: str, other) -> str:
        if lv == DIRECT:
            return classify(o, literal(other))
        if lv == DERIVED:
            return "gate" if o in (">=", ">") else "none"
        return "none"

    a = side(level(left), op, right)
    b = side(level(right), _FLIP[op], left)
    if a == "gate" or b == "gate":
        return "gate"
    return "pin" if a == "pin" or b == "pin" else "none"


def helper_params(params, arg_levels) -> tuple[dict[str, int], tuple]:
    """A helper's tainted parameters from its call's argument levels, and the
    cache key signature (the level of every parameter)."""
    out: dict[str, int] = {}
    for i, p in enumerate(params):
        lv = arg_levels[i] if i < len(arg_levels) else NONE
        if lv != NONE:
            out[p.name] = lv
    return out, tuple(out.get(p.name, NONE) for p in params)


# ---------------------------------------------------------------------------
# Source path
# ---------------------------------------------------------------------------


def _is_call_to(e, name: str) -> bool:
    return isinstance(e, CallExpr) and isinstance(e.callee, Identifier) and e.callee.name == name


def _is_read(e) -> bool:
    # currentBlockHeight() pins itself (anf_lower.py); mirrors locktime-domain.ts.
    return _is_call_to(e, "extractLocktime")


def contract_reads_locktime(contract) -> bool:
    """Prefilter: does any method call extractLocktime?
    Without a read there is no gate, so the path walk is skipped."""

    def seen(node) -> bool:
        if _is_read(node):
            return True
        for v in vars(node).values():
            if isinstance(v, list):
                if any(hasattr(x, "__dict__") and seen(x) for x in v):
                    return True
            elif hasattr(v, "__dict__") and not isinstance(v, type) and seen(v):
                return True
        return False

    return any(seen(st) for m in contract.methods for st in m.body or [])


def current_block_height_timestamp_message(method: str) -> str:
    """The shared error text for a currentBlockHeight() compare against a
    timestamp-domain bound."""
    return (
        f"method '{method}' compares currentBlockHeight() against a Unix-timestamp bound: currentBlockHeight() asserts "
        "its value is below 500000000 (a block height), so this compare can never pass and an output gated on it "
        "could never be spent. Use extractLocktime(this.txPreimage) for a timestamp gate"
    )


def compares_current_block_height_to_timestamp(method) -> bool:
    """True iff ``method`` contains, anywhere, a lower-bound compare of a
    direct currentBlockHeight() call (or a local every binding of which is
    one) against a timestamp-domain bigint literal
    (``>= N``, N >= 500000000; ``> N``, N >= 499999999; or reversed).
    currentBlockHeight() asserts its value is below 500000000, so such a
    compare can never pass. Mirrors comparesCurrentBlockHeightToTimestamp in
    locktime-domain.ts."""

    def lit(x):
        return x.value if isinstance(x, BigIntLiteral) else None

    # Locals bound only to currentBlockHeight() (every declaration/assignment).
    cbh_only: dict[str, bool] = {}

    def bind(name, value) -> None:
        cbh_only[name] = cbh_only.get(name, True) and _is_call_to(value, "currentBlockHeight")

    def collect(stmts) -> None:
        for st in stmts or []:
            if isinstance(st, VariableDeclStmt):
                bind(st.name, st.init)
            elif isinstance(st, AssignmentStmt) and isinstance(st.target, Identifier):
                bind(st.target.name, st.value)
            elif isinstance(st, IfStmt):
                collect(st.then)
                if st.else_:
                    collect(st.else_)
            elif isinstance(st, ForStmt):
                if st.init is not None:
                    collect([st.init])
                collect(st.body)

    collect(method.body)

    def is_cbh(e) -> bool:
        return _is_call_to(e, "currentBlockHeight") or (isinstance(e, Identifier) and cbh_only.get(e.name, False))

    def hit(e) -> bool:
        if isinstance(e, BinaryExpr) and e.op in _FLIP:
            if is_cbh(e.left) and e.op in (">=", ">") and classify(e.op, lit(e.right)) == "pin":
                return True
            f = _FLIP[e.op]
            if is_cbh(e.right) and f in (">=", ">") and classify(f, lit(e.left)) == "pin":
                return True
        return False

    def seen(node) -> bool:
        if hit(node):
            return True
        for v in vars(node).values():
            if isinstance(v, list):
                if any(hasattr(x, "__dict__") and seen(x) for x in v):
                    return True
            elif hasattr(v, "__dict__") and not isinstance(v, type) and seen(v):
                return True
        return False

    return any(seen(st) for st in method.body or [])


def has_unpinned_locktime_gate(contract, method) -> bool:
    """D26 (source path): some path through public ``method`` carries an
    unpinned gate."""
    return unpinned(_SourceGates(contract).exits(method, {}))


def _expr_level(e, names: dict[str, int], helper_return=None) -> int:
    """Taint level of a source expression, given the taint of the names in
    scope. ``helper_return(name, arg_levels)`` is a private helper's return
    level (None when ``name`` is no private helper)."""
    if e is None:
        return NONE
    if _is_read(e):
        return DIRECT

    def any_(*xs) -> int:
        return DERIVED if any(_expr_level(x, names, helper_return) != NONE for x in xs) else NONE

    if isinstance(e, Identifier):
        return names.get(e.name, NONE)
    if isinstance(e, BinaryExpr):
        return any_(e.left, e.right) if e.op in PROPAGATE else NONE
    if isinstance(e, UnaryExpr):
        return any_(e.operand) if e.op in PROPAGATE_UNARY else NONE
    # F-0177: a `++`/`--` value carries its operand's taint, as `t + 1n` does.
    if isinstance(e, (IncrementExpr, DecrementExpr)):
        return any_(e.operand)
    if isinstance(e, TernaryExpr):
        return any_(e.consequent, e.alternate)
    if isinstance(e, CallExpr):
        # A private helper's return carries the locktime taint into the caller
        # (inlined, ``this.height()`` IS its returned expression). A bare
        # ``h(...)`` naming a private method is that helper too (F-0175), as
        # the ANF lowerer resolves it.
        # The argument levels are computed once for both readings: computing
        # them again for the builtin doubled the work per nesting level (#326).
        levels = [_expr_level(a, names, helper_return) for a in e.args]
        name = _helper_call_name(e)
        if name is not None and helper_return is not None:
            lv = helper_return(name, levels)
            if lv is not None:
                return lv
        # A builtin (identifier callee) derives from its arguments.
        if isinstance(e.callee, Identifier):
            return DERIVED if any(lv != NONE for lv in levels) else NONE
        return NONE
    return NONE


# Bare callees anf_lower.py's _lower_call_expr takes as an intrinsic BEFORE it
# looks the name up among the private methods: a private helper of that name
# called bare is never emitted, the intrinsic is (F-0175). Kept equal to the
# lowerer by conformance/negatives/f0175-bare-helper-locktime-domain-parity.test.ts.
_LOWERER_FIRST = frozenset({
    # F-0175 lowerer-first: begin
    "toByteString",  # only with one byte-string literal argument
    "super",
    "assert",
    "checkPreimage",  # only with at least one argument
    "extractPrevOutputScript",
    "requireOutputP2PKH",
    "continuationAmount",
    "currentBlockHeight",
    "asm",
    # F-0175 lowerer-first: end
})


def _lowers_as_intrinsic(name: str, args) -> bool:
    """True when the lowerer emits the intrinsic for this bare call, not a
    private helper."""
    if name not in _LOWERER_FIRST:
        return False
    if name == "toByteString":
        return len(args) == 1 and isinstance(args[0], ByteStringLiteral)
    if name == "checkPreimage":
        return len(args) >= 1
    return True


def _helper_call_name(e: CallExpr) -> str | None:
    """The private helper a call names, as the ANF lowerer resolves it:
    ``this.h`` / member ``h``, or a bare ``h`` (F-0175) unless the lowerer takes
    that bare call as an intrinsic first; None for any other callee."""
    callee = e.callee
    if isinstance(callee, (PropertyAccessExpr, MemberExpr)):
        return callee.property
    if isinstance(callee, Identifier) and not _lowers_as_intrinsic(callee.name, e.args or []):
        return callee.name
    return None


def _return_expressions(body) -> list:
    """Every ``return`` expression of a method body (if arms and loop bodies
    included)."""
    out = []
    work = [body or []]
    while work:
        for st in work.pop():
            if isinstance(st, ReturnStmt) and st.value is not None:
                out.append(st.value)
            elif isinstance(st, IfStmt):
                work.append(st.then or [])
                if st.else_:
                    work.append(st.else_)
            elif isinstance(st, ForStmt):
                work.append(st.body or [])
    return out


def _seed_params(m, params: dict[str, int]) -> dict[str, int]:
    """F-0178: every parameter of ``m``, at the level its call passes it (NONE
    for a public method's, or an untainted argument). Each is one binding of
    its name, so a parameter that is also assigned a locktime read is DERIVED
    (bound to both), never DIRECT. Mirrors seedParams in locktime-domain.ts."""
    return {p.name: params.get(p.name, NONE) for p in (m.params or [])}


def _scoped_body(m, props=frozenset()) -> list:
    """F-0178: the method body with every shadowing declaration alpha-renamed,
    as the ANF lowerer's declare_local renames it (N-046): a declaration (a
    local or a loop variable) whose name is already in scope (a parameter, a
    local of an enclosing block or declared earlier in this one, a loop
    variable) is bound under the fresh ``<name>@<n>`` for the rest of its
    block, and every use it binds is renamed with it. A declaration that
    collides with nothing keeps its name, as the lowerer keeps it. Without this
    a block-scoped ``y = extract_locktime(p)`` lent its taint to the parameter
    ``y`` it shadows, and an assert on the spender's ``y`` counted as the
    domain pin. A call's identifier callee is a function name, never renamed.
    Mirrors scopedBody in locktime-domain.ts.

    Round 2 (N-016 local_name): a declaration that collides with nothing in
    scope but shares a contract PROPERTY's name is bound as ``<name>@local``,
    as the lowerer binds it, so a bare read of the property outside the
    declaration's block is not mistaken for the local (and its locktime
    taint)."""
    seq = [0]
    scopes: list[dict[str, str]] = [{p.name: p.name for p in (m.params or [])}]

    def lookup(name: str) -> str:
        for sc in reversed(scopes):
            if name in sc:
                return sc[name]
        return name

    def declare(name: str) -> str:
        binding = f"{name}@local" if name in props else name
        if any(name in sc for sc in scopes):
            seq[0] += 1
            binding = f"{name}@{seq[0]}"
        scopes[-1][name] = binding
        return binding

    def expr(e):
        if e is None:
            return None
        if isinstance(e, Identifier):
            return dataclasses.replace(e, name=lookup(e.name))
        if isinstance(e, CallExpr):
            callee = e.callee if isinstance(e.callee, Identifier) else expr(e.callee)
            return dataclasses.replace(e, callee=callee, args=[expr(a) for a in (e.args or [])])
        if isinstance(e, BinaryExpr):
            return dataclasses.replace(e, left=expr(e.left), right=expr(e.right))
        if isinstance(e, (UnaryExpr, IncrementExpr, DecrementExpr)):
            return dataclasses.replace(e, operand=expr(e.operand))
        if isinstance(e, MemberExpr):
            return dataclasses.replace(e, object=expr(e.object))
        if isinstance(e, TernaryExpr):
            return dataclasses.replace(
                e, condition=expr(e.condition), consequent=expr(e.consequent), alternate=expr(e.alternate)
            )
        if isinstance(e, IndexAccessExpr):
            return dataclasses.replace(e, object=expr(e.object), index=expr(e.index))
        if isinstance(e, ArrayLiteralExpr):
            return dataclasses.replace(e, elements=[expr(x) for x in (e.elements or [])])
        return e

    def block(stmts):
        if stmts is None:
            return None
        scopes.append({})
        out = [stmt(x) for x in stmts]
        scopes.pop()
        return out

    def stmt(st):
        if isinstance(st, VariableDeclStmt):
            # The initializer is read before the new name is bound.
            init = expr(st.init)
            return dataclasses.replace(st, init=init, name=declare(st.name))
        if isinstance(st, AssignmentStmt):
            return dataclasses.replace(st, target=expr(st.target), value=expr(st.value))
        if isinstance(st, ExpressionStmt):
            return dataclasses.replace(st, expr=expr(st.expr))
        if isinstance(st, ReturnStmt):
            return dataclasses.replace(st, value=expr(st.value))
        if isinstance(st, IfStmt):
            cond = expr(st.condition)
            return dataclasses.replace(st, condition=cond, then=block(st.then), else_=block(st.else_))
        if isinstance(st, ForStmt):
            # The loop variable is scoped to the loop (header and body).
            scopes.append({})
            init = stmt(st.init) if st.init is not None else None
            cond = expr(st.condition)
            body = block(st.body)
            update = stmt(st.update) if st.update is not None else None
            scopes.pop()
            return dataclasses.replace(st, init=init, condition=cond, body=body, update=update)
        return st

    return [stmt(x) for x in (m.body or [])]


def _collect_locktime_locals(body, params: dict[str, int], helper_return=None) -> dict[str, int]:
    """Taint of the method's locals and parameters, from every binding in the
    body (declaration or assignment, anywhere) plus one binding per parameter
    (F-0178: every parameter, NONE included), run on the alpha-renamed body
    (_scoped_body). Order-blind on purpose within a name, as the ANF names
    every binding the same."""
    binds: list = [(n, lv) for n, lv in params.items()]

    def visit(stmts) -> None:
        for st in stmts or []:
            if isinstance(st, VariableDeclStmt):
                binds.append((st.name, st.init))
            elif isinstance(st, AssignmentStmt) and isinstance(st.target, Identifier):
                binds.append((st.target.name, st.value))
            elif isinstance(st, IfStmt):
                visit(st.then)
                if st.else_:
                    visit(st.else_)
            elif isinstance(st, ForStmt):
                if st.init is not None:
                    visit([st.init])
                visit(st.body)

    visit(body)

    # F-0177: `t++` / `--t` (anywhere, at any depth) is one more binding of the
    # local `t`, derived from it, exactly as `t = t + 1n` is.
    def incs(x) -> None:
        if isinstance(x, (list, tuple)):
            for y in x:
                incs(y)
            return
        if not hasattr(x, "__dict__") or isinstance(x, type):
            return
        if isinstance(x, (IncrementExpr, DecrementExpr)) and isinstance(x.operand, Identifier):
            binds.append((x.operand.name, x))
        for v in vars(x).values():
            incs(v)

    incs(body)

    def tainted(b, t) -> bool:
        if isinstance(b, int):
            return b != NONE
        return _expr_level(b, {n: DIRECT for n in t}, helper_return) != NONE

    def direct(b, d) -> bool:
        if isinstance(b, int):
            return b == DIRECT
        # A builtin call is never DIRECT (_expr_level derives it); a helper
        # call, bare or ``this.``, is DIRECT when its return is.
        if isinstance(b, CallExpr) and not _is_read(b):
            return _expr_level(b, {n: DIRECT for n in d}, helper_return) == DIRECT
        return _is_read(b) or (isinstance(b, Identifier) and b.name in d)

    return solve_taint(binds, tainted, direct)


class _SourceGates:
    def __init__(self, contract) -> None:
        self.privates = {m.name: m for m in contract.methods if m.visibility == "private"}
        # F-0178 round 2: the contract's property names (see _scoped_body).
        self.props = frozenset(p.name for p in (contract.properties or []))
        # Helper exits, by helper name and the taint level of each parameter.
        self.helper_exits: dict[tuple, frozenset[int]] = {}
        self.in_progress: set[str] = set()
        self.locals: dict[str, int] = {}
        # Helper return levels, by helper key (name + argument levels).
        self.return_levels: dict[tuple, int] = {}
        self.return_in_progress: set[tuple] = set()

    def _helper_return(self, name, arg_levels):
        """Level of a private helper's return value: DIRECT when every
        ``return`` expression is a direct read, DERIVED when some is tainted,
        else NONE (the rule a local with several bindings follows). A call
        cycle contributes NONE. Mirrors SourceGates.helperReturn."""
        m = self.privates.get(name)
        if m is None:
            return None
        params, sig = helper_params(m.params, arg_levels)
        key = (m.name, sig)
        if key in self.return_levels:
            return self.return_levels[key]
        if key in self.return_in_progress:
            return NONE
        self.return_in_progress.add(key)
        body = _scoped_body(m, self.props)
        locals_ = _collect_locktime_locals(body, _seed_params(m, params), self._helper_return)
        levels = [_expr_level(r, locals_, self._helper_return) for r in _return_expressions(body)]
        self.return_in_progress.discard(key)
        if all(lv == NONE for lv in levels):
            lv = NONE
        elif all(lv == DIRECT for lv in levels):
            lv = DIRECT
        else:
            lv = DERIVED
        self.return_levels[key] = lv
        return lv

    def exits(self, method, params: dict[str, int]) -> frozenset[int]:
        saved = self.locals
        body = _scoped_body(method, self.props)
        self.locals = _collect_locktime_locals(body, _seed_params(method, params), self._helper_return)
        live, returned = self._stmts(body, FRESH)
        self.locals = saved
        return live | returned

    def _level(self, e) -> int:
        return _expr_level(e, self.locals, self._helper_return)

    def _compare(self, e) -> str:
        if not isinstance(e, BinaryExpr):
            return "none"
        return classify_compare(
            e.op, e.left, e.right, self._level,
            lambda x: x.value if isinstance(x, BigIntLiteral) else None,
        )

    def _asserted_pin(self, e) -> bool:
        if self._compare(e) == "pin":
            return True
        if isinstance(e, BinaryExpr) and e.op == "&&":
            return self._asserted_pin(e.left) or self._asserted_pin(e.right)
        return False

    def _stmts(self, stmts, states):
        live = states
        returned: frozenset[int] = frozenset()
        for st in stmts or []:
            if not live:
                break
            live, r = self._stmt(st, live)
            returned = returned | r
        return live, returned

    def _stmt(self, st, states):
        none: frozenset[int] = frozenset()
        if isinstance(st, AssignmentStmt):
            return self._expr(st.value, self._expr(st.target, states)), none
        if isinstance(st, ExpressionStmt):
            return self._expr(st.expr, states), none
        if isinstance(st, VariableDeclStmt):
            return self._expr(st.init, states), none
        if isinstance(st, ReturnStmt):
            return none, (self._expr(st.value, states) if st.value is not None else states)
        if isinstance(st, IfStmt):
            c = self._expr(st.condition, states)
            tl, tr = self._stmts(st.then, c)
            el, er = self._stmts(st.else_, c) if st.else_ else (c, none)
            return tl | el, tr | er
        if isinstance(st, ForStmt):
            il, ir = self._stmt(st.init, states) if st.init is not None else (states, none)
            c = self._expr(st.condition, il)
            bl, br = self._stmts(st.body, c)
            ul, ur = self._stmt(st.update, bl) if st.update is not None else (bl, none)
            return c | ul, ir | br | ur
        return states, none

    def _expr(self, e, states):
        if e is None:
            return states
        if isinstance(e, CallExpr):
            s = states
            if not isinstance(e.callee, Identifier):
                s = self._expr(e.callee, s)
            for a in e.args:
                s = self._expr(a, s)
            if _is_call_to(e, "assert") and e.args and self._asserted_pin(e.args[0]):
                return or_all(s, P)
            # A bare ``h(...)`` resolves to the private method first, as the ANF
            # lowerer resolves it (F-0175): it is how the Solidity, Move, Java,
            # Go, Rust, Python and Zig surfaces spell a helper call.
            name = _helper_call_name(e)
            helper = self.privates.get(name) if name is not None else None
            if helper is not None:
                return compose(s, self._helper(helper, [self._level(a) for a in e.args]))
            return s
        if isinstance(e, BinaryExpr):
            # The right operand of && / || runs on some paths only: union the
            # paths that skip it with the paths through it, as the ternary case
            # does (F-0175 review B2). Otherwise a pin helper there pinned every path.
            if e.op in ("&&", "||"):
                left = self._expr(e.left, states)
                return left | self._expr(e.right, left)
            s = self._expr(e.right, self._expr(e.left, states))
            return or_all(s, G) if self._compare(e) == "gate" else s
        if isinstance(e, (UnaryExpr, IncrementExpr, DecrementExpr)):
            return self._expr(e.operand, states)
        if isinstance(e, TernaryExpr):
            c = self._expr(e.condition, states)
            return self._expr(e.consequent, c) | self._expr(e.alternate, c)
        if isinstance(e, IndexAccessExpr):
            return self._expr(e.index, self._expr(e.object, states))
        if isinstance(e, MemberExpr):
            return self._expr(e.object, states)
        if isinstance(e, ArrayLiteralExpr):
            s = states
            for el in e.elements:
                s = self._expr(el, s)
            return s
        return states

    def _helper(self, m, arg_levels) -> frozenset[int]:
        params, sig = helper_params(m.params, arg_levels)
        key = (m.name, sig)
        cached = self.helper_exits.get(key)
        if cached is not None:
            return cached
        # Recursion is refused by the validator; a cycle contributes nothing.
        if m.name in self.in_progress:
            return FRESH
        self.in_progress.add(m.name)
        ex = self.exits(m, params)
        self.in_progress.discard(m.name)
        self.helper_exits[key] = ex
        return ex
