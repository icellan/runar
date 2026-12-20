"""F-0749 round 3 (CX-BUG-060): in ``.runar.go`` a general comment that
contains a line break acts like a line break, as in Go: a ``;`` is inserted
after it under the usual rule.

Pre-fix this tier's Go lexer inserted the ``;`` only at a newline character
outside comments, so ``c.add(x, x /* a\\nb */)`` compiled (the hex of
``c.add(x, x)``) while gofmt ("missing ',' before newline in argument
list"), the Go, TS, Rust and Ruby tiers refuse it.

What this proves: that call is refused; the one-line comment and a
multi-line comment after a trailing ``,`` still parse clean.
What it does not prove: the other tiers
(conformance/negatives/f0749-go-call-args-parity.test.ts).
"""

from __future__ import annotations

from runar_compiler.frontend.parser_dispatch import parse_source

FILE = "A.runar.go"


def src(stmt: str) -> str:
    return (
        'package contract\n\nimport runar "github.com/icellan/runar/packages/runar-go"\n\n'
        'type A struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:"readonly"`\n}\n\n'
        "func (c *A) add(a runar.Bigint, b runar.Bigint) runar.Bigint {\n\treturn a + b\n}\n\n"
        "func (c *A) Unlock(x runar.Bigint) {\n\t" + stmt + "\n}\n"
    )


def test_multiline_comment_before_close_paren_is_refused() -> None:
    assert parse_source(src("runar.Assert(c.add(x, x /* a\nb */) == c.K)"), FILE).errors


def test_comments_that_do_not_end_a_line_are_accepted() -> None:
    assert parse_source(src("runar.Assert(c.add(x, x /* a */) == c.K)"), FILE).errors == []
    assert parse_source(src("runar.Assert(c.add(x, x, /* a\nb */) == c.K)"), FILE).errors == []


# Round 4 (review): Go inserts a `;` at a line break (or a comment that
# spans lines) only after an identifier, a literal, break, continue,
# fallthrough, return, ++, --, ), ] or }. The round-3 change also inserted
# one after a multi-line comment that follows a keyword, which refused valid
# Go such as `if /* a\nb */ x > 5 {`. Each of these keyword positions must
# still parse, like the same program without the comment.
KW_BASE = (
    'package contract\n\nimport runar "github.com/icellan/runar/packages/runar-go"\n\n'
    'type A struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:"readonly"`\n}\n\n'
    "func (c *A) Unlock(x runar.Bigint) {\n\ty := x\n"
    "\tif x > 5 {\n\t\ty = x - 1\n\t} else if x > 2 {\n\t\ty = x + 2\n\t} else {\n\t\ty = x + 1\n\t}\n"
    "\tfor i := 0; i < 2; i++ {\n\t\ty = y + 1\n\t}\n"
    "\tvar z runar.Bigint = y\n\trunar.Assert(z == c.K)\n}\n"
)
C = "/* a\nb */"
KW_SHAPES = [
    ("if", "\tif x > 5 {", f"\tif {C} x > 5 {{"),
    ("else {", "\t} else {", f"\t}} else {C} {{"),
    ("else if", "\t} else if", f"\t}} else {C} if"),
    ("for", "\tfor i", f"\tfor {C} i"),
    ("func", "func (c *A)", f"func {C} (c *A)"),
    ("type", "type A struct", f"type {C} A struct"),
    ("struct", "A struct {", f"A struct {C} {{"),
    ("package", "package contract", f"package {C} contract"),
    ("var", "\tvar z", f"\tvar {C} z"),
]


def test_multiline_comment_after_a_keyword_is_not_a_line_break() -> None:
    assert parse_source(KW_BASE, FILE).errors == []
    for name, old, new in KW_SHAPES:
        assert old in KW_BASE, name
        errs = parse_source(KW_BASE.replace(old, new, 1), FILE).errors
        assert errs == [], (name, [e.format_message() for e in errs])
