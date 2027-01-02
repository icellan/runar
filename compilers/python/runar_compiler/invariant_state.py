"""#244: which state properties a public method may change.

Computed from the final ANF exactly as the TS reference
(packages/runar-compiler/src/artifact/invariant-state.ts, which documents the
rules) does.
"""

from __future__ import annotations

from runar_compiler.ir.types import ANFBinding, ANFMethod, ANFProgram, ANFValue

_REF = "@ref:"


def changing_state_props(program: ANFProgram) -> set[str]:
    """The state properties a public method may change. A property not in the
    result keeps its value in every continuation the contract builds."""
    state = [p.name for p in program.properties if not p.readonly]
    methods = {m.name: m for m in program.methods}
    changing: set[str] = set()
    seen: set[str] = set()

    def visit(method: ANFMethod) -> None:
        if method.name in seen:
            return
        seen.add(method.name)

        # None: bound more than once, or not by a binding.
        defs: dict[str, ANFValue | None] = {}
        values: list[ANFValue] = []

        def define(name: str, value: ANFValue | None) -> None:
            defs[name] = None if name in defs else value

        def collect(body: list[ANFBinding] | None) -> None:
            for b in body or []:
                define(b.name, b.value)
                values.append(b.value)
                if b.value.kind == "if":
                    collect(b.value.then)
                    collect(b.value.else_)
                elif b.value.kind == "loop":
                    define(b.value.iter_var or "", None)
                    collect(b.value.body)

        def prop_of(name: str) -> str | None:
            """The property whose value ``name`` holds, if that is certain."""
            for _ in range(len(defs) + 1):
                d = defs.get(name)
                if d is None:
                    return None
                if d.kind == "load_prop":
                    return d.name
                if d.kind != "load_const":
                    return None
                const = d.const_string if d.const_string is not None else d.raw_value
                if not isinstance(const, str) or not const.startswith(_REF):
                    return None
                name = const[len(_REF):]
            return None

        for p in method.params:
            define(p.name, None)
        collect(method.body)

        for v in values:
            if v.kind == "update_prop":
                changing.add(v.name or "")
            elif v.kind == "add_output":
                out = v.state_values or []
                if len(out) != len(state):
                    changing.update(state)
                else:
                    changing.update(n for n, ref in zip(state, out) if prop_of(ref) != n)
            elif v.kind == "method_call":
                callee = methods.get(v.method or "")
                if callee is not None:
                    visit(callee)
                else:
                    changing.update(state)
            elif v.kind == "raw_script":
                changing.update(state)

    for m in program.methods:
        if m.is_public and m.name != "constructor":
            visit(m)
    return changing
