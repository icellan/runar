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
    BOT,
    DEC,
    DIRECT,
    FRESH,
    G,
    G2,
    INC,
    NONE,
    P,
    PROPAGATE,
    PROPAGATE_UNARY,
    Arm,
    assert_states,
    binary_level,
    branch_states,
    builtin_level,
    call_consumes,
    carries,
    classify_compare,
    compose,
    escapes,
    helper_params,
    join_levels,
    locktime_domain_message,
    never_fails,
    op_fails,
    is_byte_op,
    op_may_fail,
    returns_boolean,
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
    byte_ops = any(_has_byte_op(m.body) for m in program.methods)
    for m in program.methods:
        if not m.is_public or m.name == "constructor":
            continue
        # F-0459: as _SourceGates.tied_props: the walk repeats until it stops growing.
        tied_props: set[str] = set()
        while True:
            before = len(tied_props)
            ex = _Helpers(privates, tied_props, byte_ops).exits(m, [])
            if len(tied_props) == before:
                break
        if unpinned(ex):
            return locktime_domain_message(m.name)
    return None


def _has_byte_op(bs) -> bool:
    for b in bs or []:
        v = b.value
        if v.kind in ("bin_op", "unary_op") and is_byte_op(v.op):
            return True
        if v.kind == "if" and (_has_byte_op(v.then) or _has_byte_op(v.else_)):
            return True
        if v.kind == "loop" and _has_byte_op(v.body):
            return True
    return False


class _Helpers:
    """What an _IrGates asks about the private helpers its method calls (by
    name and argument levels). Mirrors IrHelpers in locktime-domain.ts."""

    def __init__(self, privates: dict[str, ANFMethod], tied_props: set[str], byte_ops: bool) -> None:
        self.privates = privates
        # F-0459: does the program use a byte operator (see op_may_fail)?
        self.byte_ops = byte_ops
        self.tied_props = tied_props
        self.exits_of: dict[tuple, frozenset[int]] = {}
        self.gates_of: dict[tuple, _IrGates | None] = {}
        self.in_progress: set[str] = set()
        self.returns_reached: set[str] = set()
        self.numbers: dict[str, bool] = {}

    def gates(self, m: ANFMethod, arg_levels):
        """The analysis of ``m`` for these argument levels (None inside a call
        cycle) and its cache key."""
        params, sig = helper_params(m.params, arg_levels)
        key = (m.name, sig)
        if key not in self.gates_of:
            self.gates_of[key] = None
            self.gates_of[key] = _IrGates(m, params, self)
        return self.gates_of[key], key

    def exits(self, m: ANFMethod, arg_levels) -> frozenset[int]:
        g, key = self.gates(m, arg_levels)
        cached = self.exits_of.get(key)
        if cached is not None:
            return cached
        if g is None or m.name in self.in_progress:
            return FRESH
        self.in_progress.add(m.name)
        ex = g.run(m.body, FRESH)
        self.in_progress.discard(m.name)
        self.exits_of[key] = ex
        return ex

    def returns(self, name: str, arg_levels) -> int:
        """A helper's RETURN level: the level of its last binding (the value the
        inlined call yields). A cycle contributes NONE."""
        m = self.privates.get(name)
        if m is None or not m.body:
            return NONE
        g, _ = self.gates(m, arg_levels)
        return g.level_of(m.body[-1].name) if g is not None else NONE

    def tied(self, name: str, arg_levels) -> set[int]:
        """F-0459: the helper's parameters, by position, an equality ties."""
        m = self.privates.get(name)
        g = self.gates(m, arg_levels)[0] if m is not None else None
        return g.tied if g is not None else set()

    def reach_return(self, name: str) -> None:
        """F-0459: as _SourceGates._reach_return."""
        m = self.privates.get(name)
        if m is None or name in self.returns_reached:
            return
        self.returns_reached.add(name)
        g, _ = self.gates(m, [])
        if g is not None and m.body:
            g.reach([m.body[-1].name])

    def returns_number(self, name: str) -> bool:
        """F-0459: _IrGates.is_number of the helper's return value."""
        m = self.privates.get(name)
        if m is None or not m.body:
            return False
        if name not in self.numbers:
            self.numbers[name] = False  # a call cycle
            g, _ = self.gates(m, [])
            self.numbers[name] = g is not None and g.is_number(m.body[-1].name, set())
        return self.numbers[name]


def _is_const_false_arm(arm) -> bool:
    if not arm or len(arm) != 1:
        return False
    v = arm[0].value
    return v.kind == "load_const" and v.const_bool is False


class _IrGates:
    def __init__(self, method: ANFMethod, params: dict[str, int], helpers: _Helpers) -> None:
        self.helpers = helpers
        # Parameters not declared boolean.
        self.number_params = {p.name for p in method.params or [] if p.type != "boolean"}
        # The block each name is (last) bound in.
        self.home: dict[str, list] = {}
        # F-0459: values an assert requires to be true (_SourceGates._expr's
        # ``must``), by identity.
        self.must: set[int] = set()
        # F-0459: parameters, by position, an equality ties to the locktime.
        self.tied: set[int] = set()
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
                self.home[b.name] = bs

        index(method.body)
        self._require_asserted(method.body)
        ties: set[str] = set()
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
                if v.name in ties:
                    own = join_levels([own, INC | DEC])
                return join_levels([own, env[v.name]]) if v.name in env else own
            if v.kind == "load_prop":
                return INC | DEC if v.name in helpers.tied_props else NONE
            if v.kind == "bin_op":
                return binary_level(v.op, of(v.left), of(v.right), self._lit(v.left), self._lit(v.right))
            if v.kind == "unary_op":
                return unary_level(v.op, of(v.operand))
            if v.kind == "if":
                t, e = (of(arm[-1].name) if arm else NONE for arm in (v.then, v.else_))
                return ternary_level(of(v.cond), t, e, *self._value_arms(v))
            if v.kind == "array_literal":
                return builtin_level("", [of(a) for a in v.elements or []])
            if v.kind == "method_call":
                # The inlined call yields the helper's return value: it
                # carries the helper's locktime taint into the caller.
                levels = [of(a) for a in v.args or []]
                return BOT if BOT in levels else helpers.returns(v.method, levels)
            return NONE

        names = [p.name for p in method.params or []]
        while True:
            self.taint = solve_levels(binds, level)
            before = len(helpers.tied_props)
            reached = self.reach(self._equated())
            # A parameter's own level, its reassignments aside, as the source path solves it.
            fresh = [
                n for n in names
                if n in reached and n not in ties and join_levels([params.get(n, NONE), self._level(n)]) == NONE
            ]
            ties.update(fresh)
            if not fresh and len(helpers.tied_props) == before:
                break
        self.tied = {i for i, n in enumerate(names) if n in reached}

    def _require_asserted(self, bs) -> None:
        """F-0459: marks the ``if``s an assert of the same block requires to be
        true: the asserted one, and through it what each arm yields and (when the
        else arm is the literal ``false``, the ``&&`` lowering) the condition."""

        def mark(name, block) -> None:
            vs = self.defs.get(name) or []
            if len(vs) != 1 or vs[0].kind != "if" or self.home.get(name) is not block:
                return
            v = vs[0]
            self.must.add(id(v))
            if _is_const_false_arm(v.else_):
                mark(v.cond, block)
            for arm in (v.then, v.else_):
                if arm:
                    mark(arm[-1].name, arm)

        for b in bs or []:
            v = b.value
            if v.kind == "assert":
                mark(v.value_ref, bs)
            elif v.kind == "if":
                self._require_asserted(v.then)
                self._require_asserted(v.else_)
            elif v.kind == "loop":
                self._require_asserted(v.body)

    def _equated(self) -> list:
        """F-0459: as _SourceGates._equated: the names the method equates with a
        locktime-derived value."""
        out: list = []
        for v in [v for vs in self.defs.values() for v in vs]:
            tests: list = []
            if v.kind == "bin_op" and v.op in ("===", "!=="):
                literal = isinstance(self._lit(v.left), bool) or isinstance(self._lit(v.right), bool)
                if literal:
                    tests = [v.left, v.right]
                elif (carries(self._level(v.left)) or carries(self._level(v.right))):
                    out += [v.left, v.right]
            elif v.kind == "method_call":
                args = v.args or []
                tied = self.helpers.tied(v.method, [self._level(a) for a in args])
                out += [a for i, a in enumerate(args) if i in tied]
            elif v.kind == "call" and v.func == "bool" and v.args:
                if carries(self._level(v.args[0])):
                    out.append(v.args[0])
            elif v.kind == "update_prop":
                if v.name in self.helpers.tied_props:
                    out.append(v.value_ref)
            elif v.kind == "if":
                tests = [v.cond]
            elif v.kind == "unary_op" and v.op == "!":
                tests = [v.operand]
            # A number used as a boolean (hand-written IR only) is a compare with zero.
            out += [n for n in tests if self.is_number(n, set()) and carries(self._level(n))]
        return out

    def is_number(self, name, seen: set) -> bool:
        """May this value be a number (or byte string), not a boolean?"""
        if name in seen:
            return False
        seen.add(name)

        def number(v) -> bool:
            r = _ref_target(v)
            if r is not None:
                return self.is_number(r, seen)
            if v.kind == "bin_op":
                return v.op in PROPAGATE
            if v.kind == "unary_op":
                return v.op in PROPAGATE_UNARY
            if v.kind == "call":
                return not returns_boolean(v.func)
            if v.kind == "method_call":
                return self.helpers.returns_number(v.method)
            if v.kind == "if":
                return any(self.is_number(arm[-1].name, seen) for arm in (v.then, v.else_) if arm)
            return v.kind == "load_param" and v.name in self.number_params

        return any(number(v) for v in self.defs.get(name, ()))

    def reach(self, roots) -> set[str]:
        """F-0459: as _SourceGates._reach, over temps; returns the parameters."""
        seen: set = set()
        params: set[str] = set()
        work = list(roots)
        while work:
            n = work.pop()
            if n in seen:
                continue
            seen.add(n)
            for v in self.defs.get(n, ()):
                r = _ref_target(v)
                if r is not None:
                    work.append(r)
                elif v.kind == "load_param":
                    if v.name in self.param_names:
                        params.add(v.name)
                    work.append(v.name)
                elif v.kind == "load_prop":
                    self.helpers.tied_props.add(v.name)
                elif v.kind == "bin_op":
                    work += [v.left, v.right]
                elif v.kind == "unary_op":
                    work.append(v.operand)
                elif v.kind == "call":
                    # The read itself is no name.
                    if v.func != "extractLocktime":
                        work += v.args or []
                elif v.kind == "method_call":
                    self.helpers.reach_return(v.method)
                    work += v.args or []
                elif v.kind == "array_literal":
                    work += v.elements or []
                elif v.kind == "if":
                    work.append(v.cond)
                    work += [arm[-1].name for arm in (v.then, v.else_) if arm]
        return params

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

    def _arm(self, bs, lit) -> Arm:
        """F-0459: as _SourceGates._arm."""
        active = effect = False
        work = list(bs or [])
        while work:
            b = work.pop()
            v = b.value
            if len(self.defs.get(b.name, ())) != 1 or b.name in self.param_names:
                active = effect = True
            if v.kind in ("load_param", "load_prop", "load_const", "array_literal"):
                continue
            if v.kind == "unary_op":
                active = active or op_may_fail(v.op, None, self.helpers.byte_ops)
            elif v.kind == "bin_op":
                active = active or op_may_fail(v.op, self._direct_lit(v.right), self.helpers.byte_ops)
            elif v.kind == "call":
                active = active or self.helpers.byte_ops or not never_fails(v.func)
            elif v.kind == "if":
                work += [*(v.then or []), *(v.else_ or [])]
            elif v.kind in ("assert", "check_preimage", "get_state_script", "deserialize_state"):
                active = True
            else:
                active = effect = True
        return Arm(lit, active, effect)

    def _direct_lit(self, name):
        """The constant a temp is bound to itself (not through a local, as the
        source path reads a literal)."""
        vs = self.defs.get(name) or []
        return self._lit(name) if vs and _ref_target(vs[0]) is None else None

    def _store_escapes(self, prop, value) -> bool:
        """F-0459: does storing ``value`` in property ``prop`` lose sight of the
        locktime? An arm that stores the property's own value back stores
        nothing: a store in one arm of a statement ``if`` is lowered to
        ``prop = if c then value else prop``."""
        vs = self.defs.get(value) or []
        if vs and all(v.kind == "load_prop" and v.name == prop for v in vs):
            return False
        if len(vs) == 1:
            v = vs[0]
            if v.kind == "if" and v.then and v.else_ and self._value_arms(v) == (None, None):
                return any(self._store_escapes(prop, arm[-1].name) for arm in (v.then, v.else_))
        return escapes(self._level(value))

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
                if op_fails(v.op, self._level(v.left), self._level(v.right)):
                    s = or_all(s, G2)
            elif v.kind == "unary_op":
                if op_fails(v.op, self._level(v.operand), NONE):
                    s = or_all(s, G2)
            elif v.kind == "call":
                levels = [self._level(a) for a in v.args or []]
                if v.func == "exit" and levels:
                    s = assert_states(s, levels[0], self._lit(v.args[0]))
                elif call_consumes(v.func, levels):
                    s = or_all(s, G2)
            elif v.kind == "update_prop":
                if self._store_escapes(v.name, v.value_ref):
                    s = or_all(s, G2)
            elif v.kind == "add_output":
                if any(escapes(self._level(a)) for a in [v.satoshis, *(v.state_values or [])]):
                    s = or_all(s, G2)
            elif v.kind in ("add_raw_output", "add_data_output"):
                if any(escapes(self._level(a)) for a in (v.satoshis, v.script_bytes)):
                    s = or_all(s, G2)
            elif v.kind == "assert":
                s = assert_states(s, self._level(v.value_ref), self._lit(v.value_ref))
                if self._asserted_pin(v.value_ref):
                    s = or_all(s, P)
            elif v.kind == "method_call":
                m = self.helpers.privates.get(v.method)
                if m is not None:
                    s = compose(s, self.helpers.exits(m, [self._level(a) for a in v.args or []]))
            elif v.kind == "if":
                tl, el = self._value_arms(v)
                s = branch_states(
                    s, self._level(v.cond), id(v) in self.must, (self._arm(v.then, tl), self._arm(v.else_, el)),
                    lambda x, v=v: self.run(v.then, x), lambda x, v=v: self.run(v.else_, x),
                )
            elif v.kind == "loop":
                s = s | self.run(v.body, s)
        return s
