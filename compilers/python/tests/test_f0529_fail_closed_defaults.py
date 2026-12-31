"""F-0529: lowering and push encoding answered what they could not handle with
a silent default.

``encode_push_value`` returned OP_0 for an unknown kind and for a bigint or
bytes push with no value. ANF lowering turned a missing expression into the
number 0, lowered an assignment to anything but a local or a property as a read
(dropping the write), and skipped a statement of an unknown kind. Each now
raises.

Source never gets here: the parsers build no such node and the type checker
refuses a non-lvalue target (F-0034). A caller of the Python API can.

Proves: each shape raises and names itself; the same AST without it lowers, and
a zero, an empty byte string and ``False`` still encode as they did. Does not
prove: anything about ``x++`` on a non-lvalue operand, which still drops the
write here and is refused only by the type checker.
"""

from __future__ import annotations

import pytest

from runar_compiler.codegen.emit import encode_push_value
from runar_compiler.codegen.stack import PushValue
from runar_compiler.frontend.anf_lower import lower_to_anf
from runar_compiler.frontend.ast_nodes import AssignmentStmt, BigIntLiteral, VariableDeclStmt
from runar_compiler.frontend.parser_dispatch import parse_source

SOURCE = """import { SmartContract, assert } from 'runar-lang';
class C extends SmartContract {
  constructor() { super(); }
  public unlock(x: bigint) { assert(x === 7n); }
}"""


@pytest.mark.parametrize("value", [
    PushValue(kind=""),
    PushValue(kind="made_up"),
    PushValue(kind="bigint"),
    PushValue(kind="bytes"),
])
def test_push_without_a_usable_value_is_refused(value: PushValue) -> None:
    with pytest.raises(ValueError, match="refusing to emit a silent OP_0"):
        encode_push_value(value)


def test_real_zero_pushes_still_encode() -> None:
    assert encode_push_value(PushValue(kind="bigint", big_int=0)) == ("00", "OP_0")
    assert encode_push_value(PushValue(kind="bytes", bytes_val=b"")) == ("00", "OP_0")
    assert encode_push_value(PushValue(kind="bool", bool_val=False)) == ("00", "OP_FALSE")


def _lower_with(stmt: object) -> None:
    contract = parse_source(SOURCE, "C.runar.ts").contract
    contract.methods[0].body.insert(0, stmt)
    lower_to_anf(contract)


def test_an_ordinary_statement_lowers() -> None:
    _lower_with(VariableDeclStmt(name="a", init=BigIntLiteral(value=7)))


@pytest.mark.parametrize("stmt, message", [
    (VariableDeclStmt(name="a"), "cannot lower an expression"),
    (AssignmentStmt(target=BigIntLiteral(value=7), value=BigIntLiteral(value=7)), "cannot assign to a target"),
    (BigIntLiteral(value=7), "cannot lower a statement"),
])
def test_lowering_refuses_what_it_cannot_lower(stmt: object, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        _lower_with(stmt)
