"""X-0008 -- VT, FF, NEL (U+0085), U+2028 and U+2029 are refused anywhere in a
source of every format (.runar.py and .runar.go included), by ``parse_source``
and by every per-format entry, before any tokenizer runs, with the diagnostic
every tier shares:

    line separator U+XXXX at line N, column M is not allowed in a source file

Line = 1 + the LFs before it; column = 1 + the UTF-8 bytes since the last LF.
Before the fix, P2PKH with ``<hash160 assert>  // c<SEP><checkSig assert>``
compiled to ``a9008777`` (no signature check) in this tier for every format
and separator.

What this proves: for the nine P2PKH examples x five separators x {after a
comment, after a statement, at EOF, as first char}, ``parse_source`` refuses
with the shared diagnostic at the right position; each direct entry refuses
the comment shape and returns no contract; the first offending character wins
(a lone CR first keeps its X-0007 message; .go/.py still allow a lone CR); the
LF copies still parse.
What it does NOT prove: end-to-end compiles or the other tiers (see
conformance/negatives/x0008-line-separator-parity.test.ts).
"""
from __future__ import annotations

import importlib
import re
from pathlib import Path

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source

SEPS = ["\u2028", "\u2029", "\u0085", "\u000b", "\u000c"]
EXAMPLES = Path(__file__).resolve().parents[3] / "examples"

# (module, function, example, comment marker)
ENTRIES = [
    ("parser_ts", "parse_ts", "ts/p2pkh/P2PKH.runar.ts", "//"),
    ("parser_sol", "parse_sol", "sol/p2pkh/P2PKH.runar.sol", "//"),
    ("parser_move", "parse_move", "move/p2pkh/P2PKH.runar.move", "//"),
    ("parser_rust", "parse_rust", "rust/p2pkh/P2PKH.runar.rs", "//"),
    ("parser_zig", "parse_zig", "zig/p2pkh/P2PKH.runar.zig", "//"),
    ("parser_ruby", "parse_ruby", "ruby/p2pkh/P2PKH.runar.rb", "#"),
    ("parser_java", "parse_java", "java/src/main/java/runar/examples/p2pkh/P2PKH.runar.java", "//"),
    ("parser_go", "parse_go", "go/p2pkh/P2PKH.runar.go", "//"),
    ("parser_python", "parse_python", "python/p2pkh/P2PKH.runar.py", "#"),
]


def msg(cp: int, line: int, col: int) -> str:
    return f"line separator U+{cp:04X} at line {line}, column {col} is not allowed in a source file"


def cr_msg(line: int, col: int) -> str:
    return (
        f"lone carriage return (\\r not followed by \\n) at line {line}, column {col} "
        "is not allowed in a source file; use \\n or \\r\\n line endings"
    )


def shapes(raw: str, cm: str, s: str):
    lines = raw.split("\n")
    hi = next(i for i, l in enumerate(lines) if re.search(r"hash160\(", l, re.I) and re.search(r"assert|require", l, re.I))
    ci = next(i for i, l in enumerate(lines) if i > hi and re.search(r"check_?sig\(", l, re.I))
    assert raw.endswith("\n"), "example layout changed"
    head = "\n".join(lines[: hi + 1])
    tail = "\n".join(lines[ci:])
    hb = len(lines[hi].encode("utf-8"))
    return [
        ("after a comment", f"{head}  {cm} c{s}{tail}", hi + 1, hb + len(f"  {cm} c") + 1),
        ("after a statement", f"{head}{s}{tail}", hi + 1, hb + 1),
        ("at EOF", raw + s, len(lines), 1),
        ("as first char", s + raw, 1, 1),
    ]


@pytest.mark.parametrize("module,func,rel,cm", ENTRIES)
@pytest.mark.parametrize("sep", SEPS)
def test_separator_refused_by_parse_source(module, func, rel, cm, sep):
    raw = (EXAMPLES / rel).read_text(encoding="utf-8")
    name = rel.rsplit("/", 1)[1]
    for shape, src, line, col in shapes(raw, cm, sep):
        r = parse_source(src, name)
        assert r.contract is None, shape
        assert r.error_strings() == [msg(ord(sep), line, col)], shape


@pytest.mark.parametrize(
    "file_name,src,want",
    [
        ("X.runar.sol", "// é\u2028", msg(0x2028, 1, 6)),
        ("X.runar.py", "a\nb\U0001F600\u000c", msg(0x0C, 2, 6)),
        ("X.runar.move", "a\rb\u0085", cr_msg(1, 2)),
        ("X.runar.move", "a\u0085b\r", msg(0x85, 1, 2)),
        ("X.runar.go", "a\rb\u2029", msg(0x2029, 1, 4)),
        ("X.runar.py", "a\rb\u000b", msg(0x0B, 1, 4)),
        (None, "// c\u2028class X {}", msg(0x2028, 1, 5)),
        ("X.RUNAR.GO", "\u000b", msg(0x0B, 1, 1)),
    ],
)
def test_position(file_name, src, want):
    assert parse_source(src, file_name).error_strings() == [want]


@pytest.mark.parametrize("module,func,rel,cm", ENTRIES)
def test_direct_entry_refuses(module, func, rel, cm):
    parse = getattr(importlib.import_module(f"runar_compiler.frontend.{module}"), func)
    raw = (EXAMPLES / rel).read_text(encoding="utf-8")
    name = rel.rsplit("/", 1)[1]
    for sep in SEPS:
        _, src, line, col = shapes(raw, cm, sep)[0]
        r = parse(src, name)
        assert r.contract is None, hex(ord(sep))
        assert r.error_strings() == [msg(ord(sep), line, col)]
    ok = parse(raw, name)
    assert ok.contract is not None and not ok.errors, ok.error_strings()
    assert parse_source(raw, name).errors == []
