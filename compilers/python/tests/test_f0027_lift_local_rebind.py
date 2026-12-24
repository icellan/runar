"""F-0027 — the branch lift must not drop a LOCAL reassigned inside a lifted arm.

``_lift_branch_update_props`` flattens an if/else chain whose arms each end in
a property write, copying every arm's prefix bindings under FRESH temp names.
A local reassigned inside an arm (``k = p + 5n``) is a prefix binding named
``k``; once renamed it no longer rebinds ``k``, and the ``if`` the lift replaces
declared no results, so code after the chain read the pre-branch value on every
path (a guard bypass in ``step``, an unspendable ``step2``).

The fix refuses to lift an arm whose prefix binds anything but a compiler temp,
so the ``if`` survives and merges the local like any other.

What this proves: in this tier's ANF, each method below still carries a binding
NAMED after its reassigned local inside an arm of a surviving ``if`` (before the
fix there was none: the rebind had become an anonymous temp), and a chain with
no such rebind is still lifted.
What it does NOT prove: that the script executes correctly. That is
packages/runar-testing/src/__tests__/f0027-lift-drops-local-rebind-vm.test.ts
for the TS tier, with cross-tier byte identity carrying it here.
"""

from __future__ import annotations

import pytest

from runar_compiler.frontend.anf_lower import lower_to_anf
from runar_compiler.frontend.parser_dispatch import parse_source

LIFT3 = """
class Lift3 extends StatefulSmartContract {
  a: bigint;
  constructor(a: bigint) { super(a); this.a = a; }

  public step(c: bigint, p: bigint, want: bigint) {
    let k = p;
    if (c === 0n) {
      k = p + 5n;
      this.a = 1n;
    } else {
      this.a = 2n;
    }
    assert(k === want);
  }

  public step2(c: bigint) {
    let ok = false;
    if (c === 0n) {
      ok = true;
      this.a = 1n;
    } else {
      ok = true;
      this.a = 2n;
    }
    assert(ok);
  }

  public step3(c: bigint, p: bigint, want: bigint) {
    let k = p;
    if (c === 0n) {
      this.a = 1n;
    } else {
      k = p + 7n;
      if (c === 1n) {
        this.a = 2n;
      } else {
        this.a = 3n;
      }
    }
    assert(k === want);
  }

  public step4(c: bigint, p: bigint, want: bigint) {
    let k = p;
    if (c === 0n) {
      this.a = 1n;
    } else if (c === 1n) {
      k = p + 7n;
      this.a = 2n;
    } else {
      this.a = 3n;
    }
    assert(k === want);
  }

  public pure(c: bigint) {
    if (c === 0n) {
      this.a = 1n;
    } else {
      this.a = 2n;
    }
  }
}
"""


def _body(method_name: str):
    parsed = parse_source(LIFT3, "Lift3.runar.ts")
    assert not parsed.errors, f"parse errors: {parsed.errors}"
    program = lower_to_anf(parsed.contract)
    method = next((m for m in program.methods if m.name == method_name), None)
    assert method is not None, f"method {method_name} not found"
    return method.body


def _arm_binds(bindings, name: str, in_arm: bool) -> bool:
    """Whether any `if` arm in *bindings* (at any depth) holds a binding called *name*."""
    for b in bindings:
        if in_arm and b.name == name:
            return True
        if b.value.kind == "if":
            if _arm_binds(b.value.then or [], name, True) or _arm_binds(b.value.else_ or [], name, True):
                return True
    return False


@pytest.mark.parametrize(
    "method,local",
    [("step", "k"), ("step2", "ok"), ("step3", "k"), ("step4", "k")],
)
def test_lift_keeps_local_reassigned_in_arm(method: str, local: str):
    assert _arm_binds(_body(method), local, False), (
        f"{method}: no `if` arm rebinds local {local!r} — the branch lift renamed the "
        "reassignment to a temp, so code after the chain reads the stale value"
    )


def test_lift_still_fires_without_a_local_rebind():
    """Control: a chain whose arms bind only temps is still flattened."""
    body = _body("pure")
    by_name = {b.name: b.value for b in body}
    lifted = any(
        b.value.kind == "update_prop"
        and by_name.get(b.value.value_ref) is not None
        and by_name[b.value.value_ref].kind == "if"
        for b in body
    )
    assert lifted, "pure: the chain was not lifted (no top-level update_prop fed by an `if`)"
