"""F-0164 (part A) -- ``--ir`` operands must name an earlier binding on their
path, and property names must be unique.

Port of packages/runar-compiler/src/ir/ir-ref-scope.ts (shared rule and
diagnostics, 7 tiers); read its header for the full spec. In short:
S1 no two properties share a name; S2 every operand ref (stack lowering's
``collect_refs`` minus ``load_param.name`` and the ``method_call`` object,
which S4 covers; an empty ``add_output`` preimage is exempt) names a binding made EARLIER in the same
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


def local_property_message(method: str, what: str, name: str) -> str:
    return (
        f"IR validation: method '{method}': {what} '{name}' has the name of a property; "
        f"stack lowering resolves this.{name} by name and would read the {what}, "
        f"so the frontends bind it as '{name}@local'"
    )


def assert_ir_local_names(program: ANFProgram) -> None:
    """S3 for bindings (F-0987): no binding or loop variable of a method may have a
    property's name. Its slot would answer `load_prop`, and the state continuation,
    in place of the property. Every frontend spells such a local `<p>@local`.
    Runs after stack lowering, so a refusal lowering raises keeps its own message."""
    props = {p.name for p in program.properties}

    def walk(bindings, method: str) -> None:
        for b in bindings or []:
            if b.name in props:
                raise ValueError(local_property_message(method, "binding", b.name))
            v = b.value
            if v.kind == "loop" and v.iter_var in props:
                raise ValueError(local_property_message(method, "loop variable", v.iter_var))
            for nested in (v.then, v.else_, v.body):
                walk(nested, method)

    for m in program.methods:
        if m.name != "constructor":
            walk(m.body, m.name)


def if_results_message(method: str, binding: str, prop: str) -> str:
    return (
        f"IR validation: method '{method}': if '{binding}' has an arm that writes this.{prop}, but its "
        f"results do not list '{prop}'; stack lowering keeps only the listed values, so the write would be lost"
    )


def _called_writes(program: ANFProgram) -> dict[str, dict[str, bool]]:
    """For S5: the properties a call to each method writes, itself or through the methods
    it calls. The value says whether every such write sits in an `if` with results or
    without an else arm: lowering then replaces the property's slot at the end of that
    `if`, so the write is not a slot the calling arm leaves behind."""
    writes: dict[str, dict[str, bool]] = {m.name: {} for m in program.methods}

    def scan(bindings, in_place: bool, into: dict[str, bool]) -> bool:
        # Adds what the bindings write to `into`; True if that changed it.
        changed = False
        for b in bindings or []:
            v = b.value
            found: list[tuple[str, bool]] = []
            if v.kind == "update_prop":
                found = [(v.name, in_place)]
            elif v.kind == "method_call":
                found = [(p, in_place or kept) for p, kept in writes.get(v.method, {}).items()]
            elif v.kind == "loop":
                changed = scan(v.body, in_place, into) or changed
            elif v.kind == "if":
                kept = in_place or not v.else_ or bool(v.results)
                changed = scan(v.then, kept, into) or changed
                changed = scan(v.else_, kept, into) or changed
            for prop, kept in found:
                if prop not in into or (into[prop] and not kept):
                    into[prop] = kept
                    changed = True
        return changed

    while any([scan(m.body, False, writes[m.name]) for m in program.methods]):
        pass
    return writes


def assert_ir_if_results(program: ANFProgram) -> None:
    """S5: the `results` of an `if` must list every property its arms write, nested `if`
    arms, loop bodies and the private methods the arms call included. Stack lowering
    trims each arm to the listed results, so an unlisted write was dropped and the state
    continuation committed to the old value. Without a list, both arms of an `if` with an
    else arm must write the property themselves, not in a nested block or a called method;
    a called method may also write it where lowering replaces the slot (see
    _called_writes), which is how the frontends emit a ternary that calls one. Without an
    else arm lowering keeps the old values by name. The frontends build the list from the
    same walk. The constructor is exempt.
    Runs after stack lowering, so a refusal lowering raises keeps its own message."""
    called = _called_writes(program)

    def writes(bindings, prop: str) -> bool:
        # Whether one of the bindings itself, not one nested in it, writes prop.
        return any(b.value.kind == "update_prop" and b.value.name == prop for b in bindings or [])

    def walk(bindings, method: str) -> list[tuple[str, bool | None]]:
        # Every write the bindings make, in program order: the property, and its
        # _called_writes value when a called method makes it. Also checks each if in them.
        written: list[tuple[str, bool | None]] = []
        for b in bindings or []:
            v = b.value
            if v.kind == "update_prop":
                written.append((v.name, None))
            elif v.kind == "method_call":
                callee = called.get(v.method, {})
                written += [(p.name, callee[p.name]) for p in program.properties if p.name in callee]
            elif v.kind == "loop":
                written += walk(v.body, method)
            elif v.kind == "if":
                in_arms = walk(v.then, method) + walk(v.else_, method)
                for prop, in_place in in_arms:
                    if v.results:
                        kept = prop in v.results
                    elif not v.else_ or in_place:
                        kept = True
                    else:
                        kept = in_place is None and writes(v.then, prop) and writes(v.else_, prop)
                    if not kept:
                        raise ValueError(if_results_message(method, b.name, prop))
                written += in_arms
        return written

    for m in program.methods:
        if m.name != "constructor":
            walk(m.body, m.name)


def method_call_object_message(method: str, binding: str, obj: str) -> str:
    return (
        f"IR validation: method '{method}': method_call '{binding}' has object '{obj}', which is not "
        f"bound to @this only; stack lowering drops the value of that name before the call"
    )


def assert_ir_method_call_objects(program: ANFProgram) -> None:
    """S4 (F-0987): a method_call's object must be bound to `@this`, and to nothing
    else, in its method. The object has no runtime value, so lowering drops the slot
    of that name before it inlines the call. A value of that name was dropped, and a
    later read then found an older one. A private method that does not bind the name
    dropped its caller's value. An object that names nothing in the whole program
    matches no slot and still compiles (F-0159, F-0164), unless it is empty or starts
    with `_`, as unnamed and implicit slots do. The constructor is exempt.
    One value of the name is allowed: a binding in the other arm of an `if` around the
    call, when the call is the first one after an `@this` load in its own block. The
    frontends number both arms from the same temporary, and the drop then takes that load.
    Run again on the optimized program, which has bindings the EC optimizer named."""
    taken = {p.name for p in program.properties}
    offenders: list[tuple[str, str, str]] = []
    for m in program.methods:
        if m.name == "constructor":
            continue
        # Where each value is bound: n / -n for the then / else arm of the n-th `if`.
        values: dict[str, list[tuple[int, ...]]] = {p.name: [()] for p in (m.params or [])}
        ifs = 0
        this_refs: set[str] = set()
        calls: list[tuple[str, str, tuple[int, ...], bool]] = []

        def walk(bindings, arms: tuple[int, ...]) -> None:
            nonlocal ifs
            loads: set[str] = set()  # `@this` loads of this block that no call used yet
            for b in bindings or []:
                v = b.value
                if v.kind == "method_call":
                    obj = v.object or ""
                    calls.append((b.name, obj, arms, obj in loads))
                    loads.discard(obj)
                elif v.kind == "if":
                    ifs += 1
                    arm = ifs
                    for r in v.results or []:
                        values.setdefault(r, []).append(arms)
                    walk(v.then, arms + (arm,))
                    walk(v.else_, arms + (-arm,))
                elif v.kind == "loop":
                    if v.iter_var:
                        values.setdefault(v.iter_var, []).append(arms)
                    walk(v.body, arms)
                if v.kind == "load_const" and v.const_string == "@this":
                    this_refs.add(b.name)
                    loads.add(b.name)
                else:
                    values.setdefault(b.name, []).append(arms)
                    loads.discard(b.name)

        walk(m.body, ())
        taken |= values.keys() | this_refs
        offenders += [
            (m.name, name, obj)
            for name, obj, arms, own_load in calls
            if obj not in this_refs
            or not all(own_load and any(-a in arms for a in at) for at in values.get(obj, []))
        ]
    for method, name, obj in offenders:
        if obj in taken or obj == "" or obj.startswith("_"):
            raise ValueError(method_call_object_message(method, name, obj))


def assert_ir_ref_scope(program: ANFProgram) -> None:
    """S3, S2, then S4, methods in program order; the first refusal wins. Run after
    every other IR rule, before stack lowering."""
    _assert_ir_helper_param_names(program)
    for m in program.methods:
        seed = {p.name for p in (m.params or [])}
        _check_block(m.body, seed, m.name)
    assert_ir_method_call_objects(program)
