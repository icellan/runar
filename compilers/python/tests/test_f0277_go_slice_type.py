"""F-0277 (CX-BUG-052) -- a .runar.go slice type was typed as its element by
this tier: a readonly ``B []runar.Bigint`` compared with a bigint, or a
parameter ``x []runar.Bigint``, compiled as a plain bigint (Go refuses both;
so did TS, Go, Rust, Zig and Ruby).

What this proves: a slice in a property or parameter type is refused with the
shared sentence. What it does NOT prove: other tiers (see
conformance/negatives/f0277-go-array-length-parity.test.ts).
"""
from __future__ import annotations

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source

WANT = "slice type '[]runar.Bigint' is not supported in .runar.go source; use a fixed-length array [N]T"


def go_src(field: str, sig: str, body: str) -> str:
    return (
        'package contract\n\nimport runar "github.com/icellan/runar/packages/runar-go"\n\n'
        f"type A struct {{\n\trunar.SmartContract\n\t{field} `runar:\"readonly\"`\n}}\n\n"
        f"func (c *A) Unlock({sig}) {{\n\t{body}\n}}\n"
    )


@pytest.mark.parametrize(
    "field,sig,body",
    [
        ("B []runar.Bigint", "x runar.Bigint", "runar.Assert(c.B == x)"),
        ("K runar.Bigint", "x []runar.Bigint", "runar.Assert(x == c.K)"),
    ],
)
def test_slice_type_is_refused(field: str, sig: str, body: str) -> None:
    messages = [e.message for e in parse_source(go_src(field, sig, body), "A.runar.go").errors]
    assert WANT in messages, messages
