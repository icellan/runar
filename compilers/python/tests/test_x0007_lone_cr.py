"""X-0007 -- a lone carriage return (\\r not followed by \\n) is refused on the
.runar.ts/.sol/.move/.rs/.zig/.rb/.java surfaces by ``parse_source``, before
any tokenizer runs, with the diagnostic every tier shares. Line = 1 + the LFs
before the CR; column = 1 + the UTF-8 bytes since the last LF.

What this proves: the guard fires for each of those seven surfaces (and for no
file name, which means .runar.ts), reports the first lone CR at the right
position, and stays silent on CRLF, on .runar.go and .runar.py (out of scope:
N-439/N-440 and X-0006) and on an unknown extension.
The per-format entries (``parse_ts``, ``parse_sol``, ``parse_move``,
``parse_rust``, ``parse_ruby``, ``parse_zig``, ``parse_java``) carry the same
guard, as they carry the size guard (N-136): called directly on each format's
comment-CR P2PKH they refuse and return no contract.
What it does NOT prove: end-to-end compiles or the other tiers (see
conformance/negatives/x0007-lone-cr-parity.test.ts).
"""
from __future__ import annotations

import importlib
import re
from pathlib import Path

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source

EXTS = [".runar.ts", ".runar.sol", ".runar.move", ".runar.rs", ".runar.zig", ".runar.rb", ".runar.java"]


def msg(line: int, col: int) -> str:
    return (
        f"lone carriage return (\\r not followed by \\n) at line {line}, column {col} "
        "is not allowed in a source file; use \\n or \\r\\n line endings"
    )


REFUSED = [
    ("X.runar.sol", "a\r\nbb\rc", 2, 3),
    ("X.runar.move", "// é\r", 1, 6),
    ("X.runar.java", "x\r\r\ny\r", 1, 2),
    (None, "// c\rclass X {}", 1, 5),
    ("", "// c\rclass X {}", 1, 5),
]
for _ext in EXTS:
    REFUSED += [("X" + _ext, "\r", 1, 1), ("X" + _ext, "a // c\rb", 1, 7), ("X" + _ext.upper(), "a\rb", 1, 2)]

SILENT = [("X.runar.go", "a // c\rb"), ("X.runar.py", "a  # c\rb"), ("X.txt", "\r")]
SILENT += [("X" + _ext, "a\r\nb\r\n") for _ext in EXTS]


@pytest.mark.parametrize("file_name,src,line,col", REFUSED)
def test_lone_cr_refused(file_name, src, line, col):
    assert parse_source(src, file_name).error_strings() == [msg(line, col)]


@pytest.mark.parametrize("file_name,src", SILENT)
def test_guard_silent(file_name, src):
    try:
        errors = parse_source(src, file_name).error_strings()
    except Exception as e:  # an unknown extension may raise; the guard must not be why
        errors = [str(e)]
    assert not any("lone carriage return" in e for e in errors), errors


EXAMPLES = Path(__file__).resolve().parents[3] / "examples"
DIRECT = [
    ("parser_ts", "parse_ts", "ts/p2pkh/P2PKH.runar.ts", "//"),
    ("parser_sol", "parse_sol", "sol/p2pkh/P2PKH.runar.sol", "//"),
    ("parser_move", "parse_move", "move/p2pkh/P2PKH.runar.move", "//"),
    ("parser_rust", "parse_rust", "rust/p2pkh/P2PKH.runar.rs", "//"),
    ("parser_zig", "parse_zig", "zig/p2pkh/P2PKH.runar.zig", "//"),
    ("parser_ruby", "parse_ruby", "ruby/p2pkh/P2PKH.runar.rb", "#"),
    ("parser_java", "parse_java", "java/src/main/java/runar/examples/p2pkh/P2PKH.runar.java", "//"),
]


@pytest.mark.parametrize("module,func,rel,cm", DIRECT)
def test_direct_entry_refuses(module, func, rel, cm):
    parse = getattr(importlib.import_module(f"runar_compiler.frontend.{module}"), func)
    raw = (EXAMPLES / rel).read_text(encoding="utf-8")
    lines = raw.split("\n")
    hi = next(i for i, l in enumerate(lines) if re.search(r"hash160\(", l, re.I) and re.search(r"assert|require", l, re.I))
    ci = next(i for i, l in enumerate(lines) if i > hi and re.search(r"check_?sig\(", l, re.I))
    src = "\n".join(lines[: hi + 1]) + f"  {cm} c\r" + "\n".join(lines[ci:])
    want = msg(hi + 1, len(lines[hi].encode("utf-8")) + len(f"  {cm} c") + 1)
    name = rel.rsplit("/", 1)[1]
    r = parse(src, name)
    assert r.contract is None
    assert r.error_strings() == [want]
    ok = parse(raw, name)
    assert ok.contract is not None and not ok.errors, ok.error_strings()
