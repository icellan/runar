"""F-0741 (CX-BUG-040): a ``.runar.go`` block comment left open at end of
file is an error at its opening ``/*``, as in Go ("comment not terminated").

Pre-fix this tier's Go lexer stopped the comment scan at EOF with no
diagnostic, so a complete contract followed by an unclosed ``/*`` compiled
(009c), while the Go and Rust tiers refused it.

What this proves: an unclosed comment after a complete contract (on its own
line, or as the file's last two bytes) is refused with "unterminated block
comment" at the line and 0-based column of ``/*``; a closed comment and a
non-nesting ``/* a /* b */`` parse with no errors.
What it does not prove: the other tiers
(conformance/negatives/f0741-go-unterminated-block-comment-parity.test.ts).
"""

from __future__ import annotations

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source

MSG = "unterminated block comment"
FILE = "A.runar.go"

BASE = """package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\tK runar.Bigint `runar:"readonly"`
}

func (c *A) Unlock(x runar.Bigint) {
\trunar.Assert(x == c.K)
}
"""


@pytest.mark.parametrize(
    "src,at",
    [(BASE + "\n  /* never closed\n", "14:2"), (BASE + "/*", "13:0")],
)
def test_unclosed_go_block_comment_is_refused(src: str, at: str) -> None:
    errs = [e.format_message() for e in parse_source(src, FILE).errors]
    assert errs == [f"{FILE}:{at}: {MSG}"], errs


@pytest.mark.parametrize("tail", ["\n/* closed */\n", "\n/* a /* b */\n"])
def test_closed_go_block_comment_is_accepted(tail: str) -> None:
    assert parse_source(BASE + tail, FILE).errors == []
