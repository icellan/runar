"""F-0749 (CX-BUG-060): a ``.runar.go`` type conversion ``runar.Int``,
``runar.Bigint``, ``runar.BigintBig`` or ``runar.Bool`` with other than one
argument is an error on the call.

Pre-fix this tier replaced a wrong-arity conversion with the literal ``0``
and no diagnostic: ``runar.Assert(runar.Int(x, x) == c.K)`` and
``runar.Assert(runar.Int() == c.K)`` compiled to ``00009c77``, a script that
never reads ``K``, while the other tiers refuse both.

What this proves: zero and two arguments are refused with
"runar.Int() expects exactly 1 argument, got N" at the call (1-based line,
0-based column of ``runar``); ``runar.Int(x)`` parses clean.
What it does not prove: the other tiers
(conformance/negatives/f0749-go-call-args-parity.test.ts).
"""

from __future__ import annotations

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source

FILE = "A.runar.go"


def src(stmt: str) -> str:
    return (
        'package contract\n\nimport runar "github.com/icellan/runar/packages/runar-go"\n\n'
        'type A struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:"readonly"`\n}\n\n'
        "func (c *A) Unlock(x runar.Bigint) {\n\t" + stmt + "\n}\n"
    )


@pytest.mark.parametrize(
    "stmt,want",
    [
        ("runar.Assert(runar.Int(x, x) == c.K)", "runar.Int() expects exactly 1 argument, got 2"),
        ("runar.Assert(runar.Int() == c.K)", "runar.Int() expects exactly 1 argument, got 0"),
        ("runar.Assert(runar.Bigint(x, x) == c.K)", "runar.Bigint() expects exactly 1 argument, got 2"),
    ],
)
def test_wrong_arity_conversion_is_refused(stmt: str, want: str) -> None:
    errs = [e.format_message() for e in parse_source(src(stmt), FILE).errors]
    assert f"{FILE}:11:14: {want}" in errs, errs


def test_one_argument_conversion_is_accepted() -> None:
    assert parse_source(src("runar.Assert(runar.Int(x) == c.K)"), FILE).errors == []
