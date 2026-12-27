"""F-0204 / F-0250: the artifact's ``scriptCodeParams``.

Computed from the final ANF exactly as the TS reference
(packages/runar-ir-schema/src/script-code-params.ts, which documents the rules)
does.
"""

from __future__ import annotations

from runar_compiler.ir.types import ANFBinding, ANFMethod, ANFProgram

#: No OP_CODESEPARATOR ran before the check.
WHOLE = -1
#: Checked against more than one part of the script, whatever path a spend takes.
UNDECIDED = -2
#: In a value's param set: on another path the value holds none of these params.
MAYBE = "?"

_NONE: frozenset[str] = frozenset()


def _const_str(v) -> str | None:
    if v.const_string is not None:
        return v.const_string
    return v.raw_value if isinstance(v.raw_value, str) else None


def _join(a: frozenset[str], b: frozenset[str]) -> frozenset[str]:
    """What a value holds after two paths meet."""
    return a | b if bool(a) == bool(b) else a | b | {MAYBE}


def _last_of(body: list[ANFBinding] | None, env: dict[str, frozenset[str]]) -> frozenset[str]:
    return env.get(body[-1].name, _NONE) if body else _NONE


class _Walk:
    def __init__(self, program: ANFProgram) -> None:
        self.program = program
        self.helpers: dict[str, ANFMethod] = {
            m.name: m for m in program.methods if not m.is_public and m.name != "constructor"
        }
        self.scan_memo: dict[str, bool] = {}
        self.raw_separator = False
        self.emitted = 0  # separators written so far, in script order
        self.prologue = False  # one separator at the start serves every method
        self.sites: dict[str, set[int]] = {}
        self.preimages: list[frozenset[str]] = []
        self.type_of: dict[str, str] = {}
        #: (kind, param or type, separator) of each check every path so far has made.
        self.must: set[tuple[str, str, int]] = set()

    def has_check(self, body: list[ANFBinding] | None) -> bool:
        """Whether a body (helpers included) contains a check_preimage; also
        notes a raw_script that holds the byte 0xab."""
        found = False
        for b in body or []:
            v = b.value
            if v.kind == "check_preimage":
                found = True
            elif v.kind == "raw_script":
                raw = (v.bytes or "").lower()
                if any(raw[i:i + 2] == "ab" for i in range(0, len(raw), 2)):
                    self.raw_separator = True
            elif v.kind == "if":
                then, els = self.has_check(v.then), self.has_check(v.else_)
                found = found or then or els
            elif v.kind == "loop":
                found = self.has_check(v.body) or found
            elif v.kind == "method_call" and v.method in self.helpers:
                if v.method not in self.scan_memo:
                    self.scan_memo[v.method] = False  # recursion is rejected by the validator
                    self.scan_memo[v.method] = self.has_check(self.helpers[v.method].body)
                found = self.scan_memo[v.method] or found
        return found

    def check(self, params: frozenset[str], state: int) -> None:
        for p in params:
            self.sites.setdefault(p, set()).add(state)
        if MAYBE in params or state == UNDECIDED:
            return
        self.must |= {("type", self.type_of[p], state) for p in params}
        if len(params) == 1:
            self.must |= {("param", p, state) for p in params}

    def conflicts(self, kind: str, name: str) -> bool:
        """Whether every path checks this param, or this type, at two parts."""
        return sum(1 for k, n, _ in self.must if (k, n) == (kind, name)) > 1

    def walk(self, body: list[ANFBinding] | None, env: dict[str, frozenset[str]], state: int) -> int:
        """Walks one body; returns the separator in force after it."""
        for b in body or []:
            v = b.value
            out = _NONE
            if v.kind == "load_const":
                s = _const_str(v)
                if s is not None and s.startswith("@ref:"):
                    out = env.get(s[len("@ref:"):], _NONE)
            elif v.kind == "load_param":
                out = env.get(f"param {v.name}", _NONE)
            elif v.kind == "array_literal":
                out = _NONE.union(*(env.get(e, _NONE) for e in v.elements or []))
            elif v.kind == "bin_op":
                out = env.get(v.left, _NONE) | env.get(v.right, _NONE)
            elif v.kind == "unary_op":
                out = env.get(v.operand, _NONE)
            elif v.kind == "call":
                args = v.args or []
                if v.func in ("checkSig", "checkMultiSig"):
                    if args:
                        self.check(env.get(args[0], _NONE), state)
                else:
                    out = _NONE.union(*(env.get(a, _NONE) for a in args))
            elif v.kind == "check_preimage":
                if not self.prologue:
                    state = self.emitted
                    self.emitted += 1
                preimage = env.get(v.preimage, _NONE)
                self.preimages.append(preimage)
                self.check(preimage, state)
            elif v.kind == "method_call" and v.method in self.helpers:
                helper = self.helpers[v.method]
                inner = {
                    f"param {p.name}": env.get(a, _NONE)
                    for p, a in zip(helper.params, v.args or [])
                }
                state = self.walk(helper.body, inner, state)
                out = _last_of(helper.body, inner)
            elif v.kind == "if":
                then_env, else_env = dict(env), dict(env)
                before_must = self.must
                self.must = set(before_must)
                then_state = self.walk(v.then, then_env, state)
                after_then = self.must
                self.must = set(before_must)
                else_state = self.walk(v.else_, else_env, state)
                for k in then_env.keys() | else_env.keys():
                    env[k] = _join(then_env.get(k, _NONE), else_env.get(k, _NONE))
                self.must &= after_then
                out = _join(_last_of(v.then, then_env), _last_of(v.else_, else_env))
                state = then_state if then_state == else_state else UNDECIDED
            elif v.kind == "loop":
                count = v.count or 0
                if self.has_check(v.body):
                    for _ in range(count):
                        state = self.walk(v.body, env, state)
                elif count > 0:
                    # No separator inside: repeat only until the aliases settle.
                    size = -1
                    while True:
                        before = dict(env)
                        self.walk(v.body, env, state)
                        for k, t in before.items():
                            env[k] = _join(env.get(k, _NONE), t)
                        total = sum(len(t) for t in env.values())
                        if total == size:
                            break
                        size = total
            env[b.name] = out
        return state

    def run(self) -> list[dict]:
        self.emitted = 0
        entries: list[dict] = []
        for m in self.program.methods:
            if not m.is_public or m.name == "constructor":
                continue
            self.sites, self.preimages, self.must = {}, [], set()
            self.type_of = {p.name: p.type for p in m.params}
            env = {f"param {p.name}": frozenset([p.name]) for p in m.params}
            self.walk(m.body, env, 0 if self.prologue else WHOLE)
            preimage_params = {p.name for p in m.params if p.type == "SigHashPreimage"}
            if any(len(t) != 1 or not t <= preimage_params for t in self.preimages):
                continue
            parts_of: dict[str, set[int]] = {"Sig": set(), "SigHashPreimage": set()}
            own: list[dict] = []
            branch_dependent = False
            for p in m.params:
                seen = self.sites.get(p.name)
                if not seen or p.type not in parts_of:
                    continue
                separator = next(iter(seen)) if len(seen) == 1 else UNDECIDED
                if UNDECIDED in seen or (len(seen) > 1 and not self.conflicts("param", p.name)):
                    branch_dependent = True
                parts_of[p.type].add(separator)
                own.append({"method": m.name, "param": p.name, "separator": separator})
            if any(len(parts) > 1 and not self.conflicts("type", t) for t, parts in parts_of.items()):
                branch_dependent = True
            if not branch_dependent:
                entries.extend(own)
        return entries


def script_code_params(program: ANFProgram, code_separator_count: int) -> list[dict]:
    """``scriptCodeParams`` for a program whose script holds
    ``code_separator_count`` OP_CODESEPARATORs. Empty = the field is left out."""
    if code_separator_count == 0:
        return []
    w = _Walk(program)
    for m in program.methods:
        w.has_check(m.body)
    if w.raw_separator:
        return []
    stateful = program.parent_class == "StatefulSmartContract"
    entries = w.run()
    if w.emitted != code_separator_count:
        if not stateful or code_separator_count != 1:
            return []
        w.prologue = True
        entries = w.run()
    if stateful:
        names = [m.name for m in program.methods if m.is_public and m.name != "constructor"]

        def legacy(method: str) -> int:
            i = names.index(method)
            return i if i < code_separator_count else 0

        if all(e["separator"] == legacy(e["method"]) for e in entries):
            return []
    return entries
