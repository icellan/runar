"""Op-shape parity tests for the Python compiler's bounded-loop lowering.

The Python frontend exposes loops via ``for i in range(N):``, which the
ANF lowerer rewrites to a single ``loop`` binding (``kind="loop"``,
``count=N``, ``iter_var=i``). At Stack-IR time the loop is fully unrolled
N times by ``stack.py:_lower_loop`` (lines 1512-1564).

This test pins:
  * The ANF representation: a bounded ``for ... in range(N):`` collapses to
    one ``loop`` binding with the correct count + body shape (no per-iteration
    duplication at ANF time).
  * The Stack-IR representation: the unrolling produces N copies of the body's
    characteristic opcodes plus N loop-counter pushes.
  * The unroll factor: changing ``range(N)`` produces exactly N copies, not
    N-1 or N+1.

Those are structural pins: they count opcodes and say nothing about what the
script computes. ``TestLoopExecution`` (F-0887) runs the unrolled script on
bsv-sdk's ``Spend`` through ``runar.sdk.script_vm`` and compares accept/reject
with the same loop run as plain Python. Its bodies include locals that are
assigned without being read first, the shape F-0032 miscompiled in all seven
compilers. It does not cover nested loops (``test_loop_outer_refs.py``) or
stateful contracts.
"""

from __future__ import annotations

import importlib
import os
import textwrap

import pytest

from runar_compiler.codegen.stack import StackOp, lower_to_stack
from runar_compiler.compiler import compile_from_source
from runar_compiler.frontend.anf_lower import lower_to_anf
from runar_compiler.frontend.parser_dispatch import parse_source
from runar_compiler.frontend.typecheck import type_check
from runar_compiler.frontend.validator import validate


def _lower_to_anf_program(source: str):
    pr = parse_source(source, "Loop.runar.py")
    assert not pr.errors, f"parse errors: {pr.errors}"
    vr = validate(pr.contract)
    assert not vr.errors, f"validation errors: {vr.errors}"
    tr = type_check(pr.contract)
    assert not tr.errors, f"typecheck errors: {tr.errors}"
    return lower_to_anf(pr.contract)


def _lower_full(source: str):
    program = _lower_to_anf_program(source)
    return program, lower_to_stack(program)


def _is_opcode(op: StackOp, code: str) -> bool:
    return op.op == "opcode" and op.code == code


def _is_push_int(op: StackOp, n: int) -> bool:
    return (
        op.op == "push"
        and op.value is not None
        and op.value.kind == "bigint"
        and op.value.big_int == n
    )


def _flatten_ops(ops: list[StackOp]) -> list[StackOp]:
    out: list[StackOp] = []
    for op in ops:
        out.append(op)
        if op.op == "if":
            out.extend(_flatten_ops(op.then))
            out.extend(_flatten_ops(op.else_ops))
    return out


def _make_source(loop_count: int) -> str:
    """Build a minimal contract whose unlock method runs `for i in range(N)`
    and accumulates ``sum_ + start + i``.
    """
    return textwrap.dedent(f"""\
        from runar import SmartContract, Bigint, public, assert_

        class LoopProbe(SmartContract):
            expected_sum: Bigint

            def __init__(self, expected_sum: Bigint):
                super().__init__(expected_sum)
                self.expected_sum = expected_sum

            @public
            def verify(self, start: Bigint):
                sum_: Bigint = 0
                for i in range({loop_count}):
                    sum_ = sum_ + start + i
                assert_(sum_ == self.expected_sum)
        """)


# ---------------------------------------------------------------------------
# ANF representation
# ---------------------------------------------------------------------------

class TestLoopAnfShape:
    def test_for_in_range_lowers_to_single_loop_binding(self):
        program = _lower_to_anf_program(_make_source(5))
        verify = next(m for m in program.methods if m.name == "verify")
        loop_bindings = [b for b in verify.body if b.value.kind == "loop"]
        assert len(loop_bindings) == 1, (
            f"for-in-range must lower to a single 'loop' ANF binding; "
            f"got {len(loop_bindings)}"
        )

    def test_loop_binding_records_correct_count(self):
        program = _lower_to_anf_program(_make_source(5))
        verify = next(m for m in program.methods if m.name == "verify")
        loop = next(b for b in verify.body if b.value.kind == "loop")
        assert loop.value.count == 5, (
            f"loop count must equal range arg; got {loop.value.count}"
        )

    def test_loop_binding_records_iter_var_name(self):
        program = _lower_to_anf_program(_make_source(5))
        verify = next(m for m in program.methods if m.name == "verify")
        loop = next(b for b in verify.body if b.value.kind == "loop")
        assert loop.value.iter_var == "i", (
            f"loop iter_var must be 'i'; got {loop.value.iter_var!r}"
        )

    def test_loop_body_is_a_list_of_anf_bindings(self):
        program = _lower_to_anf_program(_make_source(5))
        verify = next(m for m in program.methods if m.name == "verify")
        loop = next(b for b in verify.body if b.value.kind == "loop")
        assert isinstance(loop.value.body, list)
        # The body sums: sum_ + start + i, then update_prop sum_, so it must
        # contain at least one bin_op for + and one update_local.
        body_kinds = [b.value.kind for b in loop.value.body]
        assert "bin_op" in body_kinds, (
            f"loop body must contain a bin_op for the addition; got {body_kinds}"
        )


# ---------------------------------------------------------------------------
# Stack-IR unrolling
# ---------------------------------------------------------------------------

class TestLoopStackUnroll:
    def test_unroll_emits_iter_index_pushes_for_each_iter(self):
        """The unroll injects push(i) at the start of each iteration. With
        range(5) we expect each of 0..4 to be pushed at least once; the
        higher indices may be pushed more than once because surrounding
        body code (load_const, stack-shuffle pick depth, etc.) can also
        push small ints.
        """
        _, methods = _lower_full(_make_source(5))
        verify = next(m for m in methods if m.name == "verify")
        flat = _flatten_ops(verify.ops)

        for k in range(5):
            pushes = [
                op for op in flat
                if (
                    op.op == "push"
                    and op.value is not None
                    and op.value.kind == "bigint"
                    and op.value.big_int == k
                )
            ]
            assert len(pushes) >= 1, (
                f"iter index push({k}) is missing from unrolled body"
            )

    def test_unroll_factor_5_emits_5_copies_of_body_add(self):
        """The body contains ``sum_ + start + i`` (two additions per iteration).
        With 5 unrolled iterations there must be exactly 10 OP_ADDs from the
        loop, plus 0 from outside the loop.
        """
        _, methods = _lower_full(_make_source(5))
        verify = next(m for m in methods if m.name == "verify")
        flat = _flatten_ops(verify.ops)
        adds = [op for op in flat if _is_opcode(op, "OP_ADD")]
        assert len(adds) == 10, (
            f"5x unrolled body with 2 adds/iter must emit 10 OP_ADDs; got {len(adds)}"
        )

    def test_unroll_factor_3_emits_6_copies_of_body_add(self):
        """Doubling the unroll knob: range(3) -> 3 iters * 2 adds = 6 OP_ADDs."""
        _, methods = _lower_full(_make_source(3))
        verify = next(m for m in methods if m.name == "verify")
        flat = _flatten_ops(verify.ops)
        adds = [op for op in flat if _is_opcode(op, "OP_ADD")]
        assert len(adds) == 6, (
            f"3x unrolled body with 2 adds/iter must emit 6 OP_ADDs; got {len(adds)}"
        )

    def test_unroll_factor_1_emits_2_copies_of_body_add(self):
        """range(1) -> a single inlined iteration = exactly 2 OP_ADDs."""
        _, methods = _lower_full(_make_source(1))
        verify = next(m for m in methods if m.name == "verify")
        flat = _flatten_ops(verify.ops)
        adds = [op for op in flat if _is_opcode(op, "OP_ADD")]
        assert len(adds) == 2, (
            f"1x unrolled body must emit 2 OP_ADDs; got {len(adds)}"
        )

    def test_unroll_factor_scales_linearly(self):
        """The total op-count grows monotonically with the unroll factor;
        a doubling regression would catch off-by-one errors silently.
        """
        _, methods_3 = _lower_full(_make_source(3))
        _, methods_5 = _lower_full(_make_source(5))
        v3 = next(m for m in methods_3 if m.name == "verify")
        v5 = next(m for m in methods_5 if m.name == "verify")
        assert len(_flatten_ops(v5.ops)) > len(_flatten_ops(v3.ops)), (
            "5-iter unroll must produce more ops than 3-iter unroll"
        )


# ---------------------------------------------------------------------------
# End-to-end op-count golden -- pinned baseline
# ---------------------------------------------------------------------------

# Captured from the current Python implementation; cross-checked by re-running.
EXPECTED_VERIFY_OP_COUNT_RANGE_5 = 54


def test_verify_total_op_count_pinned():
    _, methods = _lower_full(_make_source(5))
    verify = next(m for m in methods if m.name == "verify")
    flat = _flatten_ops(verify.ops)
    assert len(flat) == EXPECTED_VERIFY_OP_COUNT_RANGE_5, (
        f"verify op count drift: got {len(flat)} want {EXPECTED_VERIFY_OP_COUNT_RANGE_5}"
    )


# ---------------------------------------------------------------------------
# Execution (F-0887)
# ---------------------------------------------------------------------------

def _push_int(n: int) -> bytes:
    """Minimal push of a Script number."""
    if n == 0:
        return b"\x00"
    if n == -1:
        return b"\x4f"
    if 1 <= n <= 16:
        return bytes([0x50 + n])
    magnitude = abs(n)
    data = bytearray(magnitude.to_bytes((magnitude.bit_length() + 7) // 8, "little"))
    if data[-1] & 0x80:
        data.append(0)
    if n < 0:
        data[-1] |= 0x80
    return bytes([len(data)]) + bytes(data)


def _two_local_source(body: str, loop_count: int) -> str:
    """A contract that runs ``body`` ``loop_count`` times over the locals
    ``acc`` and ``w`` and asserts both final values."""
    lines = "\n".join(" " * 12 + line for line in body.splitlines())
    return f"""\
from runar import SmartContract, Bigint, public, assert_

class LoopLocals(SmartContract):
    def __init__(self):
        super().__init__()

    @public
    def verify(self, step: Bigint, exp_acc: Bigint, exp_w: Bigint):
        acc: Bigint = 0
        w: Bigint = 0
        for i in range({loop_count}):
{lines}
        assert_(acc == exp_acc)
        assert_(w == exp_w)
"""


def _run_natively(body: str, loop_count: int, step: int) -> tuple[int, int]:
    """The reference result: the same body, executed by Python."""
    scope = {"step": step, "acc": 0, "w": 0}
    for i in range(loop_count):
        scope["i"] = i
        exec(body, {}, scope)
    return scope["acc"], scope["w"]


TWO_LOCAL_BODIES = {
    # DYN-19 / F-0032: acc is assigned without being read first, then read.
    "write_then_read": "acc = step + i\nw = w + acc",
    "write_only": "acc = step + i\nw = w + step",
    "write_then_read_twice": "acc = step + i\nw = w + acc\nw = w + acc * i",
    "read_then_write": "w = w + acc\nacc = step + i",
    "write_in_branch": "if i < 1:\n    acc = step + i\nw = w + acc",
}


class TestLoopExecution:
    @pytest.fixture(scope="class")
    def script_vm(self):
        """``runar.sdk.script_vm``. Only the execution tests need it, so a missing
        optional dependency skips those alone, and fails them in CI (N-209)."""
        try:
            importlib.import_module("bsv")
            return importlib.import_module("runar.sdk.script_vm")
        except ImportError as exc:
            message = f"needs bsv-sdk and packages/runar-py on PYTHONPATH: {exc}"
            if os.environ.get("CI"):
                pytest.fail(message, pytrace=False)
            pytest.skip(message)

    @staticmethod
    def _compile(tmp_path, source: str, fold: bool, **constructor_args) -> bytes:
        path = tmp_path / "Loop.runar.py"
        path.write_text(source, encoding="utf-8")
        artifact = compile_from_source(
            str(path),
            disable_constant_folding=not fold,
            constructor_args=constructor_args or None,
        )
        return bytes.fromhex(artifact.script)

    @staticmethod
    def _accepts(script_vm, locking: bytes, *args: int) -> bool:
        unlocking = b"".join(_push_int(a) for a in args)
        result = script_vm.ScriptVM().execute(unlocking, locking)
        # A reject must be a false assertion, not a malformed script.
        assert (
            result.success
            or "VERIFY" in result.error
            or "evaluated to false" in result.error
        ), result.error
        return result.success

    @pytest.mark.parametrize("fold", [False, True], ids=["fold_off", "fold_on"])
    @pytest.mark.parametrize("loop_count", [1, 2, 3, 5])
    @pytest.mark.parametrize("name", TWO_LOCAL_BODIES)
    def test_two_locals_match_native_python(
        self, script_vm, tmp_path, name, loop_count, fold
    ):
        body = TWO_LOCAL_BODIES[name]
        locking = self._compile(tmp_path, _two_local_source(body, loop_count), fold)
        for step in (-3, 1, 20):
            acc, w = _run_natively(body, loop_count, step)
            assert self._accepts(script_vm, locking, step, acc, w)
            # Each assert is load-bearing, and a stale acc (0, the value from
            # before the loop) is refused.
            for wrong in {(acc + 1, w), (acc, w + 1), (0, w)} - {(acc, w)}:
                assert not self._accepts(script_vm, locking, step, *wrong), wrong

    def test_dyn19_witness(self, script_vm, tmp_path):
        """The reported spend: with step=1 the source requires (2, 3). The
        miscompiled script accepted (0, 3) alone."""
        source = _two_local_source(TWO_LOCAL_BODIES["write_then_read"], 2)
        locking = self._compile(tmp_path, source, fold=True)
        accepted = [
            (acc, w)
            for acc in range(4)
            for w in range(6)
            if self._accepts(script_vm, locking, 1, acc, w)
        ]
        assert accepted == [(2, 3)]

    @pytest.mark.parametrize("loop_count", [1, 3, 5])
    def test_accumulator_accepts_only_the_native_sum(
        self, script_vm, tmp_path, loop_count
    ):
        """The contract the structural pins above count opcodes of."""
        start = 7
        expected = sum(start + i for i in range(loop_count))
        locking = self._compile(
            tmp_path, _make_source(loop_count), fold=True, expectedSum=expected
        )
        accepted = [s for s in range(12) if self._accepts(script_vm, locking, s)]
        assert accepted == [start]
