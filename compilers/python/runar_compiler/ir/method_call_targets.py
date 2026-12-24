"""F-0173 (CL-BUG-078): a ``method_call`` must name a private method.

Stack lowering used to resolve a ``method_call`` that names no private method
as the BUILTIN of that name, as if the node were a ``call``. Every IR rule
that guards a builtin (F-286 Rabin key provenance, D14 extractors, D26
locktime pin, arity, ``super`` only in the constructor) is keyed on kind
``call``, so the ``method_call`` spelling compiled past all of them to the
same bytes (a spender-supplied Rabin modulus forged any signature). The
lowerer now refuses that fall-through itself (the source path reaches it
through ``this.<publicName>(...)``); this gate refuses it earlier on IR
input, at any depth, in every method, naming the method. No name is exempt:
``this.getStateScript()`` lowers to the ``get_state_script`` kind, never to a
``method_call``. Shared diagnostic, 7 tiers.
"""

from __future__ import annotations

from runar_compiler.ir.types import ANFBinding, ANFProgram


def method_call_target_message(target: str) -> str:
    return (
        f"method_call '{target}' does not name a private method of this contract; "
        f"a builtin is a 'call', where the IR rules that guard it apply"
    )


def method_call_target_error(method: str, target: str) -> str:
    return f"IR validation: method '{method}': {method_call_target_message(target)}"


def _first_bad(bindings: list[ANFBinding] | None, privates: set[str]) -> str | None:
    for b in bindings or []:
        v = b.value
        if v.kind == "method_call" and v.method not in privates:
            return v.method or ""
        for nested in (v.then, v.else_, v.body):
            if nested:
                hit = _first_bad(nested, privates)
                if hit is not None:
                    return hit
    return None


def assert_method_call_targets(program: ANFProgram) -> None:
    privates = {m.name for m in program.methods if not m.is_public and m.name != "constructor"}
    for m in program.methods:
        hit = _first_bad(m.body, privates)
        if hit is not None:
            raise ValueError(method_call_target_error(m.name, hit))
