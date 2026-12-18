"""F-0743 (CX-BUG-042): in ``.runar.go``, an ``else`` that starts on a later
line than the closing ``}`` of its ``if`` block is a syntax error, as in Go
(which inserts a semicolon at the line break).

Pre-fix this tier's if parser skipped that inserted ``;`` and attached the
``else`` to the preceding ``if``, compiling a conditional the Go tier refuses.

What this proves: ``else {`` and ``else if`` on the next line (also after a
trailing line comment) are refused with the shared sentence at the ``else``
(1-based line, 0-based column); ``} else {`` on one line parses clean.
What it does not prove: the other tiers
(conformance/negatives/f0743-go-else-newline-parity.test.ts).
"""

from __future__ import annotations

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source

FILE = "A.runar.go"
MSG = (
    "'else' must directly follow the closing '}' of the if block on the same line in .runar.go source "
    "(Go ends the if statement at a line break or ';')"
)
ELSE_BLOCK = "else {\n\t\ty = x + 1\n\t}"
ELSE_IF = "else if x > 2 {\n\t\ty = x + 1\n\t}"


def src(between: str, tail: str) -> str:
    return (
        'package contract\n\nimport runar "github.com/icellan/runar/packages/runar-go"\n\n'
        'type A struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:"readonly"`\n}\n\n'
        "func (c *A) Unlock(x runar.Bigint) {\n\ty := x\n\tif x > 5 {\n\t\ty = x - 1\n\t}"
        + between + tail + "\n\trunar.Assert(y == c.K)\n}\n"
    )


@pytest.mark.parametrize(
    "between,tail",
    [("\n\t", ELSE_BLOCK), ("\n\t", ELSE_IF), (" // done\n\t", ELSE_BLOCK)],
)
def test_else_on_next_line_is_refused(between: str, tail: str) -> None:
    errs = [e.format_message() for e in parse_source(src(between, tail), FILE).errors]
    assert f"{FILE}:15:1: {MSG}" in errs, errs


def test_else_after_explicit_semicolon_is_refused() -> None:
    """Round 2 (review): `}; else {` on one line. The explicit `;` ends the if
    statement in Go; this tier skipped it with the inserted ones and compiled
    the conditional."""
    errs = [e.format_message() for e in parse_source(src("; ", ELSE_BLOCK), FILE).errors]
    assert f"{FILE}:14:4: {MSG}" in errs, errs


def test_else_on_same_line_is_accepted() -> None:
    assert parse_source(src(" ", ELSE_BLOCK), FILE).errors == []
