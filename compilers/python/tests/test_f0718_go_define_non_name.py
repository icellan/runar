"""F-0718 (CL-BUG-159) -- a .runar.go ``:=`` whose left side is not a name is
refused. This tier read ``c.Count := x`` as a declaration with an empty name, so
the property write and the whole state continuation disappeared.

What this proves: each non-name left side is refused by this tier's parser, and
an ordinary ``y := x`` is not.
What it does NOT prove: other tiers (see
conformance/negatives/f0718-go-define-non-name-parity.test.ts).
"""
from __future__ import annotations

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source


def go_src(body: str) -> str:
    return (
        'package contract\n\nimport runar "github.com/icellan/runar/packages/runar-go"\n\n'
        "type C struct {\n\trunar.StatefulSmartContract\n\tCount runar.Bigint\n}\n\n"
        f"func (c *C) M(x runar.Bigint) {{\n\t{body}\n\trunar.Assert(x > 0)\n}}\n"
    )


def errors(body: str) -> list[str]:
    return [e.message for e in parse_source(go_src(body), "C.runar.go").errors]


@pytest.mark.parametrize(
    "body",
    [
        "c.Count := x",
        "z := x\n\tz[0] := x\n\tc.Count = x",
        "runar.Abs(x) := x\n\tc.Count = x",
        "runar.Abs := x\n\tc.Count = x",
        "runar.Bigint(y) := x\n\tc.Count = x",
        "(y) := x\n\tc.Count = x",
        "x + 1 := x\n\tc.Count = x",
        "1 := x\n\tc.Count = x",
    ],
)
def test_non_name_left_side_is_refused(body: str) -> None:
    got = errors(body)
    assert any("the left side of := must be an identifier" in m for m in got), got


def test_a_name_is_accepted() -> None:
    assert errors("y := x\n\tc.Count = y") == []
