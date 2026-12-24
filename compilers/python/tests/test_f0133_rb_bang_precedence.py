"""F-0133 (AG-BUG-039, item 3): ``!`` precedence and ``x!=y`` lexing in .runar.rb.

Ruby binds ``!`` tighter than ``==`` (``!a == b`` is ``(!a) == b``); only the
keyword ``not`` sits below ``==``; and ``x!=y`` lexes as ``x != y``. This
tier's Ruby-surface parser read ``!a == b`` as ``!(a == b)`` and lexed
``x!=y`` as ``x!`` ``=`` ``y`` (refused).

What this proves: ``parse_ruby`` gives ``(!a) === b``, ``x !== y`` and, for the
keyword, ``!(a === b)``.
What it does NOT prove: the compiled bytes (checked against the .runar.ts twin
in all seven tiers by
conformance/runner/__tests__/f0133-ruby-bang-precedence.test.ts); ``not a && b``,
which Ruby reads as ``not (a && b)`` and this parser does not (separate defect).
"""
from __future__ import annotations

from runar_compiler.frontend.ast_nodes import BinaryExpr, Identifier, UnaryExpr
from runar_compiler.frontend.parser_ruby import parse_ruby


def _assert_arg(body: str):
    source = (
        "class Bang < Runar::SmartContract\n"
        "  prop :k, Bigint\n"
        "  def initialize(k)\n"
        "    super(k)\n"
        "    @k = k\n"
        "  end\n"
        "  runar_public a: Boolean, b: Boolean, x: Bigint, y: Bigint\n"
        "  def check(a, b, x, y)\n"
        f"{body}\n"
        "  end\n"
        "end\n"
    )
    result = parse_ruby(source, "Bang.runar.rb")
    assert not result.errors, f"{body!r}: {result.errors}"
    check = next(m for m in result.contract.methods if m.name == "check")
    return check.body[0].expr.args[0]


def test_bang_binds_tighter_than_eq_f0133():
    e = _assert_arg("    assert !a == b")
    assert isinstance(e, BinaryExpr) and e.op == "===", e
    assert isinstance(e.left, UnaryExpr) and e.left.op == "!", e.left
    assert isinstance(e.left.operand, Identifier) and e.left.operand.name == "a"
    assert isinstance(e.right, Identifier) and e.right.name == "b"


def test_tight_not_equal_lexes_f0133():
    e = _assert_arg("    assert x!=y")
    assert isinstance(e, BinaryExpr) and e.op == "!==", e
    assert e.left.name == "x" and e.right.name == "y"


def test_not_keyword_stays_low_f0133():
    e = _assert_arg("    assert not a == b")
    assert isinstance(e, UnaryExpr) and e.op == "!", e
    assert isinstance(e.operand, BinaryExpr) and e.operand.op == "===", e.operand
