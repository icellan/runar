"""D18 on the --ir path.

``--ir`` skips typecheck, where the source path refuses a public stateful
method that declares its own outputs and has a path that writes state but
reaches no ``addOutput`` (that write would be dropped and the contract's
satoshis would leave with the spend). Re-derived from the ANF, per path,
through ``if`` arms, loop bodies and ``method_call``s to private methods. Mirrors
``assertIrNoDroppedContinuation`` in
packages/runar-compiler/src/passes/continuation-rules.ts. Run for
StatefulSmartContract programs after the N-101 scaffolding check.

D27 rides the same walk: a path whose last ``add_output`` is followed by an
``update_prop`` is refused with D18's sibling text (D18 wins in a method that
has both). F-0163 is a second walk: a path that reaches an ``add_raw_output`` /
``add_data_output`` and no ``add_output`` is refused, unless the method commits
under a SIGHASH_SINGLE base and no other-mode method can claim its output.
"""

from __future__ import annotations

from runar_compiler.frontend.continuation_rules import (
    add_output,
    aliased_output_message,
    compose,
    dead_state_write_message,
    dropped_continuation_message,
    is_single,
    paths_declare_unbound,
    paths_dropped,
    unbound_output_message,
    verdict,
    write,
)
from runar_compiler.ir.types import ANFBinding, ANFMethod, ANFProgram


def dropped_continuation_error(program: ANFProgram) -> str | None:
    privates = {
        m.name: m for m in program.methods if not m.is_public and m.name != "constructor"
    }
    publics = [m for m in program.methods if m.is_public and m.name != "constructor"]
    # F-0163: frontend.continuation_rules.aliasing_method, read off the IR.
    aliasing = next(
        (
            m.name
            for m in publics
            if not is_single(m.sighash_type) and paths_declare_unbound(_exits(m, privates, True))
        ),
        None,
    )
    for m in publics:
        v = _verdict(m, privates, aliasing)
        if v == "dropped":
            return dropped_continuation_message(m.name)
        if v == "dead-write":
            return dead_state_write_message(m.name)
        if v == "unbound-output":
            return unbound_output_message(m.name)
        if v == "aliased-output":
            return aliased_output_message(m.name, aliasing or "")
    return None


def _verdict(method: ANFMethod, privates: dict[str, ANFMethod], aliasing: str | None) -> str | None:
    """The per-path rule on ANF: update_prop = state write, add_output =
    addOutput, add_raw_output / add_output = a declared output (suppresses the
    auto-continuation). ``if`` unions its arms, a loop body unions with
    skipping it, a method_call to a private method composes with that method's
    exits."""

    def declares(bindings, seen: set[str]) -> bool:
        for b in bindings or []:
            v = b.value
            if v.kind in ("add_output", "add_raw_output"):
                return True
            if v.kind == "method_call":
                t = privates.get(v.method or "")
                if t is not None and t.name not in seen:
                    seen.add(t.name)
                    if declares(t.body, seen):
                        return True
            if any(isinstance(x, list) and declares(x, seen) for x in (v.then, v.else_, v.body)):
                return True
        return False

    if not declares(method.body, set()):
        return None
    found = verdict(_exits(method, privates, False))
    if found is not None:
        return found
    if not paths_dropped(_exits(method, privates, True)):
        return None
    if not is_single(method.sighash_type):
        return "unbound-output"
    return "aliased-output" if aliasing is not None else None


def _exits(method: ANFMethod, privates: dict[str, ANFMethod], unbound: bool) -> frozenset[int]:
    """Exit states of an ANF method body. ``unbound``: see _SourcePaths."""
    exits_of: dict[str, frozenset[int]] = {}
    in_progress: set[str] = set()

    def run(bindings, states: frozenset[int]) -> frozenset[int]:
        s = states
        for b in bindings or []:
            v = b.value
            if v.kind == "update_prop":
                s = s if unbound else write(s)
            elif v.kind in ("add_raw_output", "add_data_output"):
                s = write(s) if unbound else s
            elif v.kind == "add_output":
                s = add_output(s)
            elif v.kind == "method_call":
                t = privates.get(v.method or "")
                if t is not None:
                    ex = exits_of.get(t.name)
                    if ex is None:
                        if t.name in in_progress:
                            ex = frozenset({0})
                        else:
                            in_progress.add(t.name)
                            ex = run(t.body, frozenset({0}))
                            in_progress.discard(t.name)
                            exits_of[t.name] = ex
                    s = compose(s, ex)
            elif isinstance(v.then, list) or isinstance(v.else_, list):
                t_ = run(v.then, s) if isinstance(v.then, list) else s
                e_ = run(v.else_, s) if isinstance(v.else_, list) else s
                s = t_ | e_
            elif isinstance(v.body, list):
                s = s | run(v.body, s)
        return s

    return run(method.body, frozenset({0}))
