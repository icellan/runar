"""F-0066 (CL-BUG-243, AG-BUG-028): ``FiatShamirState.emit_check_witness``
must not leave a phantom slot on the ``KBTracker`` name stack.

The final ``raw_block`` of ``emit_check_witness`` emits OP_NUMEQUAL OP_VERIFY,
which consumes ``_fs_pow_check`` and ``_fs_pow_zero`` and pushes nothing.
Python's ``KBTracker.raw_block`` appends ``produce`` whenever it is not None,
so passing ``""`` (Go's "no output" sentinel) recorded an extra slot. Every
later PICK/ROLL on the same tracker was then one deeper than the real stack.

What this proves: after ``emit_check_witness`` on [fs0..fs15, witness] the
tracker holds exactly the 16 sponge names; and two following ``emit_observe``
calls emit the same ops (same ROLL depths) as Go's reference KBTracker for the
same sequence. The Go ops were captured from compilers/go/codegen
(FiatShamirState.EmitCheckWitness(t, 16), then pushInt("x", 7), EmitObserve,
pushInt("y", 8), EmitObserve).

``emit_squeeze`` is deliberately NOT in the Go comparison: this port squeezes
from the front of the rate window while Go squeezes from the back, a separate
open divergence (F-0418) unrelated to this item.

What it does not prove: anything about a compiled contract. This module has
no importer in the Python compiler (the Fiat-Shamir family is Go-only), so
only a direct unit call reaches it. It also does not execute the emitted
script.
"""

from __future__ import annotations

from runar_compiler.codegen.fiat_shamir_kb import FiatShamirState
from runar_compiler.codegen.koalabear import KBTracker

SPONGE = [f"fs{i}" for i in range(16)]


def _summarize(op) -> str:
    if op.op == "push":
        return f"push {op.value.big_int}"
    if op.op in ("pick", "roll"):
        return f"{op.op} {op.depth}"
    if op.op == "opcode":
        return f"opcode {op.code}"
    return op.op


def test_check_witness_leaves_exactly_the_sponge_slots():
    ops: list = []
    t = KBTracker(SPONGE + ["witness"], ops.append)
    FiatShamirState().emit_check_witness(t, 1)
    assert len(t.nm) == 16
    assert sorted(t.nm) == sorted(SPONGE)


def test_observe_after_check_witness_matches_go_roll_depths():
    ops: list = []
    t = KBTracker(SPONGE + ["witness"], ops.append)
    fs = FiatShamirState()
    fs.emit_check_witness(t, 16)
    start = len(ops)
    t.push_int("x", 7)
    fs.emit_observe(t)
    t.push_int("y", 8)
    fs.emit_observe(t)
    # Captured from Go's FiatShamirState / KBTracker for the same sequence.
    assert [_summarize(o) for o in ops[start:]] == [
        "push 7", "push 16", "roll 16", "drop",
        "push 8", "push 16", "roll 16", "drop",
    ]
