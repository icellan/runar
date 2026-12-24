"""F-0164 (part A) -- ``--ir`` operands must name an earlier binding on their
path, and property names must be unique.

Port of packages/runar-compiler/src/ir/ir-ref-scope.ts (shared rule and
diagnostics, 7 tiers); read its header for the full spec. In short:
S1 no two properties share a name; S2 every operand ref (stack lowering's
``collect_refs`` minus ``load_param.name`` and the ``method_call`` object,
which lowering drops only when a slot of that name exists; an empty
``add_output`` preimage is exempt) names a binding made EARLIER in the same
block or an enclosing one, an enclosing loop's iterVar, or a parameter (always
in scope; F-0164 R2 stays OPEN, see ir-ref-scope.ts). Arm and loop-body
bindings do not escape. S2 runs in the loader after every other IR rule;
S1 runs after stack lowering (compiler._compile_from_program, IR input only).
"""

from __future__ import annotations

from .types import ANFBinding, ANFProgram, ANFValue


def duplicate_property_message(prop: str) -> str:
    return (
        f"IR validation: property '{prop}' is declared more than once; "
        "properties are resolved by name, so one declaration would stand in for the other"
    )


def undefined_ref_message(method: str, binding: str, ref: str) -> str:
    return (
        f"IR validation: method '{method}': binding '{binding}' reads '{ref}', which no earlier binding on its path defines; "
        "an operand must name a binding made before it in the same or an enclosing block (a parameter is read through load_param)"
    )


def _operands(v: ANFValue) -> list:
    k = v.kind
    if k == "load_const":
        s = v.const_string
        return [s[5:]] if isinstance(s, str) and s.startswith("@ref:") else []
    if k == "add_output":
        refs = [v.satoshis, *(v.state_values or [])]
        if v.preimage != "" and v.preimage is not None:
            refs.append(v.preimage)
        return refs
    if k in ("add_raw_output", "add_data_output"):
        return [v.satoshis, v.script_bytes]
    if k == "bin_op":
        return [v.left, v.right]
    if k == "unary_op":
        return [v.operand]
    if k in ("call", "method_call"):
        return list(v.args or [])
    if k == "if":
        return [v.cond]
    if k in ("assert", "update_prop"):
        return [v.value_ref]
    if k in ("check_preimage", "deserialize_state"):
        return [v.preimage]
    if k == "array_literal":
        return list(v.elements or [])
    return []


def _check_block(bindings, outer: set, method: str) -> None:
    scope = set(outer)
    for b in bindings or []:
        for ref in _operands(b.value):
            if not isinstance(ref, str) or ref not in scope:
                raise ValueError(undefined_ref_message(method, b.name, str(ref)))
        if b.value.kind == "if":
            _check_block(b.value.then, scope, method)
            _check_block(b.value.else_, scope, method)
        elif b.value.kind == "loop":
            _check_block(b.value.body, scope | {b.value.iter_var}, method)
        scope.add(b.name)


def assert_ir_unique_property_names(program: ANFProgram) -> None:
    """S1. Run after stack lowering, so a refusal lowering raises (an unknown
    builtin such as bn254MultiPairing3) keeps its own message."""
    seen: set = set()
    for p in program.properties:
        if p.name in seen:
            raise ValueError(duplicate_property_message(p.name))
        seen.add(p.name)


def helper_param_property_message(method: str, param: str) -> str:
    return (
        f"IR validation: method '{method}': parameter '{param}' has the name of a property; "
        f"stack lowering resolves this.{param} by name and would read the argument, "
        f"so the frontends bind it as '{param}@local'"
    )


def _assert_ir_helper_param_names(program: ANFProgram) -> None:
    """S3 (F-0409): a private method's parameter may not share a property's
    name. Inlining pushes the argument under the parameter's name and
    load_prop / load_param resolve by name, so this.<p> inside the helper read
    the argument. Every frontend binds such a parameter as <p>@local (N-016);
    this is that rule on the --ir boundary. The constructor is exempt."""
    props = {p.name for p in program.properties}
    for m in program.methods:
        if m.is_public or m.name == "constructor":
            continue
        for p in m.params or []:
            if p.name in props:
                raise ValueError(helper_param_property_message(m.name, p.name))


def assert_ir_ref_scope(program: ANFProgram) -> None:
    """S3 then S2, methods in program order; the first refusal wins. Run after
    every other IR rule, before stack lowering."""
    _assert_ir_helper_param_names(program)
    for m in program.methods:
        seed = {p.name for p in (m.params or [])}
        _check_block(m.body, seed, m.name)
