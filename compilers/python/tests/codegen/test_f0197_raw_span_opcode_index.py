"""F-0197: the source map's opcode index counted a whole raw byte span (the
checkPreimage binding block, an asm() body) as one opcode, while every
consumer counts script opcodes, so every later mapping pointed too early.

What this proves: the op after a raw span gets the index of the opcode it is
in the script, for pushes of every encoding and for truncated bodies. The
same table is in all seven tiers.
What it does not prove: the other tiers, or the line/column of a mapping.
"""

from __future__ import annotations

import pytest

from runar_compiler.codegen.emit import emit_method
from runar_compiler.codegen.stack import StackMethod, StackOp
from runar_compiler.ir.types import SourceLocation

SPANS = [
    ("51", 1),
    ("515293", 3),
    ("004f75", 3),
    ("0351525375", 2),  # direct push whose data looks like opcodes
    ("4c02515175", 2),
    ("4d0200515175", 2),
    ("4e02000000515175", 2),
    ("055151", 1),  # truncated pushes run to the end of the span
    ("514c", 2),
    ("4d01", 1),
    ("4dffff51", 1),
    ("4e0000", 1),
    ("4effffffff51", 1),
]


@pytest.mark.parametrize("span,count", SPANS)
def test_raw_span_advances_opcode_index_per_opcode(span: str, count: int) -> None:
    result = emit_method(StackMethod(name="m", ops=[
        StackOp(op="raw_bytes", raw_bytes=bytes.fromhex(span),
                source_loc=SourceLocation(file="C.runar.ts", line=1, column=0)),
        StackOp(op="opcode", code="OP_ADD",
                source_loc=SourceLocation(file="C.runar.ts", line=2, column=0)),
    ]))
    assert result.script_hex == span + "93"
    # One mapping for the whole span, at its first opcode.
    assert [(m.opcode_index, m.line) for m in result.source_map] == [(0, 1), (count, 2)]
