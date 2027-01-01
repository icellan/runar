"""D26 on the --ir path.

``--ir`` skips typecheck, where the source path refuses a lower-bound locktime
gate with no asserted domain pin on its path. Re-derived from the ANF of every
public method (stateless and stateful): a ``bin_op`` gate whose operand
resolves (through ``load_const "@ref:"`` aliases) to a ``call
extractLocktime``, and an ``assert`` whose value resolves to a pin compare, or
to the ``&&`` lowering (a value ``if`` whose ``else`` arm is the constant
``false``) of a chain with a pin conjunct. Mirrors ``assertIrLocktimeDomain``
in packages/runar-compiler/src/passes/locktime-domain.ts; run right after the
D15 preimage rules.
"""

from __future__ import annotations

from runar_compiler.frontend.locktime_domain import (
    BF,
    BOT,
    BT,
    DIRECT,
    FRESH,
    G,
    G2,
    NONE,
    P,
    assert_states,
    binary_level,
    branch_states,
    builtin_level,
    call_consumes,
    classify_compare,
    compose,
    helper_params,
    join_levels,
    locktime_domain_message,
    op_fails,
    or_all,
    solve_levels,
    ternary_level,
    unary_level,
    unpinned,
)
from runar_compiler.ir.preimage_rules import _ref_target
from runar_compiler.ir.types import ANFMethod, ANFProgram, ANFValue


def is_self_pinned_locktime_read(bs, i: int) -> bool:
    """``bs[i]`` is the ANF image of ``currentBlockHeight()`` (anf_lower.py):
    ``call extractLocktime`` followed in the same block by ``load_const
    500000000; bin_op < (bs[i], that const); assert (that compare)``. The
    assert runs on every path through the block before any later use, so the
    read is a height by construction and the --ir path does not count it as a
    locktime read (nothing derived from it is a gate), as the source path does
    not count ``currentBlockHeight()``. Its assert still counts as a pin.
    Matches only that exact four-binding shape. Mirrors
    ``isSelfPinnedLocktimeRead``.
    """
    if bs is None or i + 3 >= len(bs):
        return False
    r, l, c, a = bs[i], bs[i + 1], bs[i + 2], bs[i + 3]
    return (
        r.value.kind == "call" and r.value.func == "extractLocktime"
        and l.value.kind == "load_const" and l.value.const_bool is None
        and l.value.const_big_int is not None and l.value.const_big_int == 500000000
        and c.value.kind == "bin_op" and c.value.op == "<"
        and c.value.left == r.name and c.value.right == l.name
        and a.value.kind == "assert" and a.value.value_ref == c.name
    )


def _reads(bindings) -> bool:
    for i, b in enumerate(bindings or []):
        v = b.value
        if v.kind == "call" and v.func == "extractLocktime" and not is_self_pinned_locktime_read(bindings, i):
            return True
        if v.kind == "if" and (_reads(v.then) or _reads(v.else_)):
            return True
        if v.kind == "loop" and _reads(v.body):
            return True
    return False


def locktime_domain_error(program: ANFProgram) -> str | None:
    """The D26 text for the first public method with an unpinned gate."""
    # Prefilter (as contract_reads_locktime): no extractLocktime call that is
    # not currentBlockHeight()'s self-pinned one, no gate.
    if not any(_reads(m.body) for m in program.methods):
        return None
    privates = {
        m.name: m for m in program.methods if not m.is_public and m.name != "constructor"
    }
    exits_of: dict[tuple, frozenset[int]] = {}
    in_progress: set[str] = set()
    # A helper's RETURN level: the level of its last binding (the value the
    # inlined call yields), given its argument levels. A cycle contributes NONE.
    return_of: dict[tuple, int] = {}
    return_in_progress: set[tuple] = set()

    def helper_return(name: str, arg_levels):
        m = privates.get(name)
        if m is None:
            return None
        params, sig = helper_params(m.params, arg_levels)
        key = (m.name, sig)
        if key in return_of:
            return return_of[key]
        if key in return_in_progress or not m.body:
            return NONE
        return_in_progress.add(key)
        lv = _IrGates(m, params, helper, helper_return).level_of(m.body[-1].name)
        return_in_progress.discard(key)
        return_of[key] = lv
        return lv

    def helper(name: str, levels):
        t = privates.get(name)
        return exits(t, levels) if t is not None else None

    def exits(m: ANFMethod, arg_levels) -> frozenset[int]:
        params, sig = helper_params(m.params, arg_levels)
        key = (m.name, sig)
        cached = exits_of.get(key)
        if cached is not None:
            return cached
        if m.name in in_progress:
            return FRESH
        in_progress.add(m.name)
        ex = _IrGates(m, params, helper, helper_return).run(m.body, FRESH)
        in_progress.discard(m.name)
        exits_of[key] = ex
        return ex

    for m in program.methods:
        if not m.is_public or m.name == "constructor":
            continue
        if unpinned(exits(m, [])):
            return locktime_domain_message(m.name)
    return None


def _is_const_false_arm(arm) -> bool:
    if not arm or len(arm) != 1:
        return False
    v = arm[0].value
    return v.kind == "load_const" and v.const_bool is False


class _IrGates:
    def __init__(self, method: ANFMethod, params: dict[str, int], helper_exits, helper_return=None) -> None:
        self.helper_exits = helper_exits
        self.param_names = {p.name for p in method.params or []}
        # Every binding of the method, by name (a name bound more than once
        # keeps all its values).
        self.defs: dict[str, list[ANFValue]] = {}
        # currentBlockHeight()'s reads (no locktime reads) and their ``bin_op <``
        # compares, whose assert still pins the domain on its path (the pin
        # bounds the transaction's nLockTime, whichever read it is spelled on).
        # By identity.
        self_pinned: set[int] = set()
        self.self_pin_compares: set[int] = set()

        def index(bs) -> None:
            for i, b in enumerate(bs or []):
                if is_self_pinned_locktime_read(bs, i):
                    self_pinned.add(id(b.value))
                    self.self_pin_compares.add(id(bs[i + 2].value))
                v = b.value
                # Nested bindings first: an `if` value is read from its arms' last ones.
                if v.kind == "if":
                    index(v.then)
                    index(v.else_)
                elif v.kind == "loop":
                    index(v.body)
                self.defs.setdefault(b.name, []).append(v)

        index(method.body)
        binds = [(n, v) for n, vs in self.defs.items() for v in vs]

        def level(v: ANFValue, env) -> int:
            def of(name) -> int:
                return env.get(name, NONE)

            r = _ref_target(v)
            if r is not None:
                return of(r)
            if v.kind == "call":
                if v.func == "extractLocktime":
                    return NONE if id(v) in self_pinned else DIRECT
                args = v.args or []
                return builtin_level(v.func, [of(a) for a in args], [self._lit(a) for a in args])
            if v.kind == "load_param":
                # A reassigned parameter is bound under its own name, and read
                # back with load_param all the same (F-0459, X-0024).
                own = params.get(v.name, NONE)
                return join_levels([own, env[v.name]]) if v.name in env else own
            if v.kind == "bin_op":
                return binary_level(v.op, of(v.left), of(v.right), self._lit(v.left), self._lit(v.right))
            if v.kind == "unary_op":
                return unary_level(v.op, of(v.operand))
            if v.kind == "if":
                t, e = (of(arm[-1].name) if arm else NONE for arm in (v.then, v.else_))
                return ternary_level(of(v.cond), t, e, *self._value_arms(v))
            if v.kind == "array_literal":
                return builtin_level("", [of(a) for a in v.elements or []])
            if v.kind == "method_call" and helper_return is not None:
                # The inlined call yields the helper's return value: it
                # carries the helper's locktime taint into the caller.
                levels = [of(a) for a in v.args or []]
                return BOT if BOT in levels else helper_return(v.method, levels) or NONE
            return NONE

        self.taint = solve_levels(binds, level)

    def _value_arms(self, v: ANFValue):
        """The boolean literal each arm of a VALUE ``if`` is (``&&``, ``||``, a
        ternary with a literal arm), or None. An arm that assigns a name the
        method binds elsewhere (or a parameter) is a statement, not a value."""

        def arm(bs):
            if len(bs) != 1 or bs[0].value.kind != "load_const":
                return None
            name = bs[0].name
            return bs[0].value.const_bool if len(self.defs.get(name, ())) == 1 and name not in self.param_names else None

        return (arm(v.then), arm(v.else_)) if v.then and v.else_ else (None, None)

    def _calls_helper(self, bs) -> bool:
        """True iff a method_call sits anywhere in ``bs``."""
        return any(
            b.value.kind == "method_call"
            or (b.value.kind == "if" and (self._calls_helper(b.value.then) or self._calls_helper(b.value.else_)))
            or (b.value.kind == "loop" and self._calls_helper(b.value.body))
            for b in bs or []
        )

    def _level(self, name) -> int:
        return self.taint.get(name, NONE)

    def level_of(self, name) -> int:
        """Taint level of one binding name (a helper's return: its last binding)."""
        return self._level(name)

    def _lit(self, name):
        """The bigint or boolean constant a temp is bound to, or None."""
        seen: set = set()
        while name is not None and name not in seen:
            seen.add(name)
            vs = self.defs.get(name) or []
            if len(vs) != 1 or vs[0].kind != "load_const":
                return None
            v = vs[0]
            if v.const_bool is not None:
                return v.const_bool
            if v.const_big_int is not None:
                return v.const_big_int
            name = _ref_target(v)
        return None

    def _literal(self, name) -> int | None:
        v = self._lit(name)
        return None if isinstance(v, bool) else v

    def _compare(self, v: ANFValue) -> str:
        if v.kind != "bin_op":
            return "none"
        return classify_compare(v.op, v.left, v.right, self._level, self._literal)

    def _asserted_pin(self, name, seen=None) -> bool:
        """Does ``assert(name)`` imply a pin?"""
        seen = set() if seen is None else seen
        if name is None or name in seen:
            return False
        seen.add(name)
        vs = self.defs.get(name) or []
        if len(vs) != 1:
            return False
        v = vs[0]
        if self._compare(v) == "pin" or id(v) in self.self_pin_compares:
            return True
        r = _ref_target(v)
        if r is not None:
            return self._asserted_pin(r, seen)
        # ``a && b`` lowers to ``if a then [..., b] else [false]``.
        if v.kind == "if" and _is_const_false_arm(v.else_) and v.then:
            return self._asserted_pin(v.cond, seen) or self._asserted_pin(v.then[-1].name, seen)
        return False

    def run(self, bs, states: frozenset[int]) -> frozenset[int]:
        s = states
        for b in bs or []:
            v = b.value
            if v.kind == "bin_op":
                if self._compare(v) == "gate":
                    s = or_all(s, G)
                if op_fails(v.op, self._level(v.right)):
                    s = or_all(s, G2)
            elif v.kind == "call":
                levels = [self._level(a) for a in v.args or []]
                if v.func == "exit" and levels:
                    s = assert_states(s, levels[0], self._lit(v.args[0]))
                elif call_consumes(v.func, levels):
                    s = or_all(s, G2)
            elif v.kind == "update_prop":
                if self._level(v.value_ref) & (BT | BF):
                    s = or_all(s, G2)
            elif v.kind == "add_output":
                if any(self._level(a) & (BT | BF) for a in v.state_values or []):
                    s = or_all(s, G2)
            elif v.kind == "assert":
                s = assert_states(s, self._level(v.value_ref), self._lit(v.value_ref))
                if self._asserted_pin(v.value_ref):
                    s = or_all(s, P)
            elif v.kind == "method_call":
                ex = self.helper_exits(v.method, [self._level(a) for a in v.args or []])
                if ex is not None:
                    s = compose(s, ex)
            elif v.kind == "if":
                value_only = (
                    self._value_arms(v) != (None, None)
                    and not self._calls_helper(v.then)
                    and not self._calls_helper(v.else_)
                )
                s = branch_states(
                    s, self._level(v.cond), value_only,
                    lambda x, v=v: self.run(v.then, x), lambda x, v=v: self.run(v.else_, x),
                )
            elif v.kind == "loop":
                s = s | self.run(v.body, s)
        return s
