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

F-0459: a lower bound also has spellings that are no lower-bound compare
(``!(lt < H)``, ``within``, ``max(lt, H) === lt``, ``-lt <= -H``, ``if (lt < H)
{ assert(false) }``). Each value carries a level (the DIRECT.. bits) saying
whether a boolean's true / false outcome relies on a large locktime, and a
second, stricter-only gate (G2) is charged where that outcome is consumed.
"""

from __future__ import annotations

import dataclasses

from runar_compiler.frontend.ast_nodes import (
    ArrayLiteralExpr,
    AssignmentStmt,
    BigIntLiteral,
    BinaryExpr,
    BoolLiteral,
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
# F-0459: gate by polarity seen / pin in any spelling seen / path cannot
# complete. RET tags a returned state while the two arms of an `if` are walked.
G2 = 4
P2 = 8
DEAD = 16
RET = 32
FRESH = frozenset({0})


def unpinned(states) -> bool:
    return any((x & G and not x & P) or (x & G2 and not x & (P | P2 | DEAD)) for x in states)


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


# ---------------------------------------------------------------------------
# Levels (F-0459): what a value says about the locktime, as a bit set. Mirrors
# the "Levels" section of locktime-domain.ts.
# ---------------------------------------------------------------------------
NONE = 0  # no locktime read
DIRECT = 1  # the read itself
# Derived from it: can grow / can shrink as the locktime grows.
INC = 2
DEC = 4
# Derived so that even an EQUALITY on it can encode an order test.
OPQ = 8
# A boolean whose TRUE / FALSE outcome relies on a large locktime.
BT = 16
BF = 32
# A boolean whose TRUE / FALSE outcome pins the locktime domain.
PT = 64
PF = 128
ANY = INC | DEC | OPQ
BOOL = BT | BF | PT | PF
# A name whose bindings are not solved yet (solve_levels only).
BOT = -1

# Operators whose result derives from their operands (compares and logic do not).
PROPAGATE = frozenset({"+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>"})
PROPAGATE_UNARY = frozenset({"-", "~"})


def _bits(c, bits: int) -> int:
    return bits if c else 0


def _num(lv: int) -> int:
    """The value as a number operand: a direct read grows with itself; a
    boolean is opaque."""
    return ANY if lv & BOOL else _bits(lv & DIRECT, INC) | lv & ANY


def _flip_dir(lv: int) -> int:
    return lv & OPQ | _bits(lv & INC, DEC) | _bits(lv & DEC, INC)


def as_bool(lv: int) -> int:
    """The value as a boolean: an opaque one may be an order test either way round."""
    return lv & BOOL | _bits(lv & OPQ, BT | BF)


def _not_bits(lv: int) -> int:
    b = as_bool(lv)
    return _bits(b & BT, BF) | _bits(b & BF, BT) | _bits(b & PT, PF) | _bits(b & PF, PT)


def is_derived(lv: int) -> bool:
    """A derived number (not the read itself): the operand of a failing operation."""
    return lv > 0 and lv != DIRECT


def join_levels(levels: list[int]) -> int:
    """Level of a name with several bindings (or a helper with several returns)."""
    if len(levels) == 1:
        return levels[0]
    seen = [lv for lv in levels if lv != BOT]
    if not seen:
        return BOT if levels else NONE
    if all(lv == DIRECT for lv in seen):
        return DIRECT
    # Pins do not survive a join: two bindings may pin different domains.
    out = NONE
    for lv in seen:
        out |= _bits(lv & DIRECT, INC) | lv & (ANY | BT | BF)
    return out


def solve_levels(binds, level) -> dict[str, int]:
    """Least solution of the names' levels from their bindings, order-blind;
    ``level(b, env)`` is the level of binding ``b``."""
    of: dict[str, list] = {}
    for name, b in binds:
        of.setdefault(name, []).append(b)
    env = dict.fromkeys(of, BOT)
    changed = True
    while changed:
        changed = False
        for name, bs in of.items():
            lv = join_levels([level(b, env) for b in bs])
            if lv != env[name]:
                env[name] = lv
                changed = True
    # A name bound only to itself has no value: fail closed.
    return {n: ANY if lv == BOT else lv for n, lv in env.items()}


_NEGATE = {"<": ">=", "<=": ">", ">": "<=", ">=": "<"}


def _big(lit) -> int | None:
    return None if isinstance(lit, bool) else lit


def _order_bits(op: str, l: int, r: int, ll, rl, lower_is_gate: bool) -> int:
    """Boolean bits of ``l <op> r``; ``lower_is_gate`` counts what the first
    rule already charges at the compare."""

    def side(lv: int, o: str, other) -> int:
        lower = o in (">=", ">")
        if lv == NONE:
            return 0
        if lv == DIRECT:
            t, f = classify(o, _big(other)), classify(_NEGATE[o], _big(other))
            return (
                _bits(t == "gate" and lower_is_gate, BT) | _bits(t == "pin", PT)
                | _bits(f == "gate", BF) | _bits(f == "pin", PF)
            )
        n = _num(lv)
        if lower:
            return _bits(lower_is_gate, BT) | _bits(n & DEC, BF)
        return _bits(n & DEC, BT) | _bits(n & INC, BF)

    return side(l, op, rl) | side(r, _FLIP[op], ll)


def ternary_level(c: int, t: int, e: int, tl, el) -> int:
    """Level of ``c ? t : e``; a literal arm makes it a boolean value of ``c``
    (``&&`` / ``||`` are two such shapes)."""
    if BOT in (c, t, e):
        return BOT
    out = (t | e) & ANY if (t | e) & BOOL else _num(t) | _num(e)
    out |= (t | e) & (BT | BF)
    if not isinstance(tl, bool) and not isinstance(el, bool):
        return out
    b = as_bool(c)
    if (tl is not False and el is not True and b & BT) or (el is not False and tl is not True and b & BF):
        out |= BT
    if (tl is not True and el is not False and b & BT) or (el is not True and tl is not False and b & BF):
        out |= BF
    # A pin needs the outcome to have ONE way: two ways may pin two domains.
    if (el is False and tl is not False and (b & PT or t & PT)) or (
        tl is False and el is not False and (b & PF or e & PT)
    ):
        out = (out | PT) & ~BT
    if (el is True and tl is not True and (b & PT or t & PF)) or (
        tl is True and el is not True and (b & PF or e & PF)
    ):
        out = (out | PF) & ~BF
    return out


def binary_level(op: str, l: int, r: int, ll=None, rl=None) -> int:
    """Level of a binary operation from its operands' levels and literal values."""
    if BOT in (l, r):
        return BOT
    if op == "&&":
        return ternary_level(l, r, NONE, rl, False)
    if op == "||":
        return ternary_level(l, NONE, r, True, rl)
    if l == NONE and r == NONE:
        return NONE
    if op in _FLIP:
        return _order_bits(op, l, r, ll, rl, False)
    if op in ("===", "!=="):
        same = op == "==="
        if isinstance(rl, bool):
            return as_bool(l) if rl == same else _not_bits(l)
        if isinstance(ll, bool):
            return as_bool(r) if ll == same else _not_bits(r)
        return _bits((l | r) & (OPQ | BT | BF), BT | BF)

    def positive(x) -> bool:
        return _big(x) is not None and x > 0

    if op == "+":
        return _num(l) | _num(r)
    if op == "-":
        return _num(l) | _flip_dir(_num(r))
    if op == "*":
        return _num(l) if positive(rl) else _num(r) if positive(ll) else ANY
    if op == "/":
        return _num(l) | OPQ if positive(rl) else ANY
    return _bits(op in PROPAGATE, ANY)


def unary_level(op: str, lv: int) -> int:
    if lv in (BOT, NONE):
        return lv
    if op == "!":
        return _not_bits(lv)
    return _flip_dir(_num(lv)) if op == "-" else _bits(op in PROPAGATE_UNARY, ANY)


# Builtins that carry their argument exactly (an encoding, a hash, a signature
# check): equality stays exact.
_EXACT_BUILTINS = frozenset({
    "num2bin", "bin2num", "int2str", "pack", "unpack", "cat", "reverseBytes", "toByteString",
    "sha256", "ripemd160", "hash160", "hash256", "sha256Compress", "sha256Finalize", "blake3Compress", "blake3Hash",
    "checkSig", "checkMultiSig",
})


def builtin_level(name: str, args: list[int], lits=()) -> int:
    """Level of a builtin call."""
    if BOT in args:
        return BOT
    if all(a == NONE for a in args):
        return NONE
    if name == "within" and len(args) == 3:
        # within(x, lo, hi) is x >= lo && x < hi.
        bits = _order_bits(">=", args[0], args[1], lits[0], lits[1], True) | _order_bits(
            "<", args[0], args[2], lits[0], lits[2], True
        )
        return INC | DEC | bits & (BF | PT) | _bits(not bits & PT, bits & BT)
    opaque = any(a & (OPQ | BOOL) for a in args)
    if name == "bool":
        return INC | DEC | _bits(opaque, BT | BF)
    if name in ("min", "max"):
        out = OPQ
        for a in args:
            out |= _num(a)
        return out
    if name in _EXACT_BUILTINS or name.startswith("verify"):
        return INC | DEC | _bits(opaque, OPQ)
    return ANY


# Argument positions at which a builtin FAILS the script for a negative (or too
# small) value / for zero.
_FAILS_NEGATIVE = {
    "sqrt": (0,), "log2": (0,), "pow": (1,), "substr": (1, 2), "left": (1,), "right": (1,), "split": (1,),
    "num2bin": (1,), "int2str": (1,),
}
_FAILS_ZERO = {"safediv": 1, "safemod": 1, "divmod": 1, "mulDiv": 2, "ecModReduce": 1}


def call_consumes(name: str, args: list[int]) -> bool:
    """Does this builtin call consume a boolean hazard, or fail for a small locktime?"""
    if any(a & (BT | BF) for a in args):
        return True
    if any(i < len(args) and is_derived(args[i]) for i in _FAILS_NEGATIVE.get(name, ())):
        return True
    i = _FAILS_ZERO.get(name)
    return i is not None and i < len(args) and args[i] & OPQ != 0


def op_fails(op: str, r: int) -> bool:
    """Does this operator fail for a small locktime (zero divisor, negative shift)?"""
    if op in ("/", "%"):
        return r & OPQ != 0
    return op in ("<<", ">>") and is_derived(r)


def assert_states(s: frozenset[int], lv: int, lit) -> frozenset[int]:
    """States after ``assert(v)``."""
    if lit is False:
        return or_all(s, DEAD)
    b = as_bool(lv)
    return or_all(s, _bits(b & BT, G2) | _bits(b & PT, P2))


def branch_states(s: frozenset[int], cond: int, value_only: bool, then, alt) -> frozenset[int]:
    """States through ``if (c) then else alt``. Each arm is charged when the
    condition enters it on a large locktime (not when ``value_only``: the result
    carries it). An arm that cannot complete asserts the other outcome."""
    c = 0 if value_only else as_bool(cond)
    t = then(or_all(s, _bits(c & BT, G2)))
    e = alt(or_all(s, _bits(c & BF, G2)))
    if all(x & DEAD for x in t) and c & PF:
        e = or_all(e, P2)
    elif all(x & DEAD for x in e) and c & PT:
        t = or_all(t, P2)
    return t | e


def classify_compare(op, left, right, level, literal) -> str:
    """Each tainted side is read as the left one. A direct read classifies
    against the other side's literal; a derived value is a gate under any
    lower bound and never a pin. A gate on either side wins over a pin."""
    if op not in _FLIP:
        return "none"

    def side(lv: int, o: str, other) -> str:
        if lv == DIRECT:
            return classify(o, literal(other))
        if lv != NONE:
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


def _source_lit(e):
    """The bigint or boolean literal ``e`` is, or None."""
    return e.value if isinstance(e, (BigIntLiteral, BoolLiteral)) else None


def _expr_level(e, names: dict[str, int], helper_return=None) -> int:
    """Level of a source expression, given the levels of the names in scope.
    ``helper_return(name, arg_levels)`` is a private helper's return level (None
    when ``name`` is no private helper). Each operand is read once (#326)."""
    if e is None:
        return NONE
    if _is_read(e):
        return DIRECT

    def of(x) -> int:
        return _expr_level(x, names, helper_return)

    lit = _source_lit
    if isinstance(e, Identifier):
        return names.get(e.name, NONE)
    if isinstance(e, BinaryExpr):
        return binary_level(e.op, of(e.left), of(e.right), lit(e.left), lit(e.right))
    if isinstance(e, UnaryExpr):
        return unary_level(e.op, of(e.operand))
    # F-0177: a `++`/`--` value carries its operand's taint, as `t + 1n` does.
    if isinstance(e, (IncrementExpr, DecrementExpr)):
        return binary_level("+", of(e.operand), NONE)
    if isinstance(e, TernaryExpr):
        return ternary_level(of(e.condition), of(e.consequent), of(e.alternate), lit(e.consequent), lit(e.alternate))
    if isinstance(e, IndexAccessExpr):
        return builtin_level("", [of(e.object), of(e.index)])
    if isinstance(e, ArrayLiteralExpr):
        return builtin_level("", [of(x) for x in e.elements or []])
    if isinstance(e, CallExpr):
        # A private helper's return carries the locktime taint into the caller
        # (inlined, ``this.height()`` IS its returned expression). A bare
        # ``h(...)`` naming a private method is that helper too (F-0175), as
        # the ANF lowerer resolves it.
        levels = [of(a) for a in e.args]
        if BOT in levels:
            return BOT
        name = _helper_call_name(e)
        if name is not None and helper_return is not None:
            lv = helper_return(name, levels)
            if lv is not None:
                return lv
        # A builtin (identifier callee) derives from its arguments.
        if isinstance(e.callee, Identifier):
            return builtin_level(e.callee.name, levels, [lit(a) for a in e.args])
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
                if st.update is not None:
                    visit([st.update])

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

    return solve_levels(binds, lambda b, env: b if isinstance(b, int) else _expr_level(b, env, helper_return))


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
        """Level of a private helper's return value: its ``return`` expressions
        joined (the rule a local with several bindings follows). A call cycle
        contributes NONE. Mirrors SourceGates.helperReturn."""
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
        lv = join_levels(levels)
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
            s = self._expr(st.value, self._expr(st.target, states))
            # F-0459: a boolean stored in a property leaves the analysis.
            if not isinstance(st.target, Identifier) and self._level(st.value) & (BT | BF):
                s = or_all(s, G2)
            return s, none
        if isinstance(st, ExpressionStmt):
            return self._expr(st.expr, states), none
        if isinstance(st, VariableDeclStmt):
            return self._expr(st.init, states), none
        if isinstance(st, ReturnStmt):
            return none, (self._expr(st.value, states) if st.value is not None else states)
        if isinstance(st, IfStmt):
            c = self._expr(st.condition, states)

            def arm(body):
                def walk(s):
                    live, returned = self._stmts(body, s)
                    return live | or_all(returned, RET)

                return walk

            out = branch_states(c, self._level(st.condition), False, arm(st.then), arm(st.else_))
            return frozenset(x for x in out if not x & RET), frozenset(x & ~RET for x in out if x & RET)
        if isinstance(st, ForStmt):
            il, ir = self._stmt(st.init, states) if st.init is not None else (states, none)
            c = self._expr(st.condition, il)
            if as_bool(self._level(st.condition)) & (BT | BF):
                c = or_all(c, G2)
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
            if (_is_call_to(e, "assert") or _is_call_to(e, "exit")) and e.args:
                s = assert_states(s, self._level(e.args[0]), _source_lit(e.args[0]))
                return or_all(s, P) if _is_call_to(e, "assert") and self._asserted_pin(e.args[0]) else s
            # A bare ``h(...)`` resolves to the private method first, as the ANF
            # lowerer resolves it (F-0175): it is how the Solidity, Move, Java,
            # Go, Rust, Python and Zig surfaces spell a helper call.
            name = _helper_call_name(e)
            helper = self.privates.get(name) if name is not None else None
            levels = [self._level(a) for a in e.args]
            if helper is not None:
                return compose(s, self._helper(helper, levels))
            builtin = e.callee.name if isinstance(e.callee, Identifier) else ""
            return or_all(s, G2) if call_consumes(builtin, levels) else s
        if isinstance(e, BinaryExpr):
            # The right operand of && / || runs on some paths only: union the
            # paths that skip it with the paths through it, as the ternary case
            # does (F-0175 review B2). Otherwise a pin helper there pinned every path.
            if e.op in ("&&", "||"):
                left = self._expr(e.left, states)
                # F-0459: the outcome carries the left operand's polarity, but a
                # private helper on the right can have effects: that is a path.
                c = as_bool(self._level(e.left)) if self._calls_helper(e.right) else 0
                entered = or_all(left, _bits(c & (BT if e.op == "&&" else BF), G2))
                return left | self._expr(e.right, entered)
            s = self._expr(e.right, self._expr(e.left, states))
            if op_fails(e.op, self._level(e.right)):
                return or_all(s, G2)
            return or_all(s, G) if self._compare(e) == "gate" else s
        if isinstance(e, (UnaryExpr, IncrementExpr, DecrementExpr)):
            return self._expr(e.operand, states)
        if isinstance(e, TernaryExpr):
            c = self._expr(e.condition, states)
            literal_arm = isinstance(e.consequent, BoolLiteral) or isinstance(e.alternate, BoolLiteral)
            value_only = literal_arm and not self._calls_helper(e.consequent) and not self._calls_helper(e.alternate)
            return branch_states(
                c, self._level(e.condition), value_only,
                lambda s: self._expr(e.consequent, s), lambda s: self._expr(e.alternate, s),
            )
        if isinstance(e, IndexAccessExpr):
            s = self._expr(e.index, self._expr(e.object, states))
            return or_all(s, G2) if is_derived(self._level(e.index)) else s
        if isinstance(e, MemberExpr):
            return self._expr(e.object, states)
        if isinstance(e, ArrayLiteralExpr):
            s = states
            for el in e.elements:
                s = self._expr(el, s)
            return s
        return states

    def _calls_helper(self, e) -> bool:
        """True iff ``e`` calls a private helper anywhere."""
        if isinstance(e, (list, tuple)):
            return any(self._calls_helper(x) for x in e)
        if not hasattr(e, "__dict__") or isinstance(e, type):
            return False
        if isinstance(e, CallExpr) and _helper_call_name(e) in self.privates:
            return True
        return any(self._calls_helper(v) for v in vars(e).values())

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
