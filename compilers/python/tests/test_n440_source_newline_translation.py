"""N-440 -- the Python tier reads a source file byte-faithfully, without
universal-newline translation.

Pre-fix ``_read_file`` opened the file in text mode, so a lone CR became LF
before the parser saw it. F-0263 refuses a lone CR in ``.runar.go``, inside a
backtick raw literal too (Go discards it there), and that guard only sees the CR
if the reader keeps it: translated, the CR after a ``//`` comment would end the
comment and compile the hidden text.

What this proves: through the real file-reading entry point, a lone CR (or
several) inside a backtick literal, and one after a comment, are refused with
the shared sentence at the CR's position, and a CRLF-ended copy of a contract
compiles to the same script as its LF-ended copy on every surface tested here.
What it does NOT prove: any other tier (conformance/negatives covers
those), or a lone CR used as a line terminator in surfaces other than the ones listed.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from runar_compiler.compiler import CompilationError, compile_from_source

EXAMPLES = Path(__file__).resolve().parents[3] / "examples"

GO_TEMPLATE = (
    "package contract\n\n"
    'import runar "github.com/icellan/runar/packages/runar-go"\n\n'
    "type Bare struct {\n"
    "\trunar.SmartContract\n"
    '\tExpected runar.ByteString `runar:"readonly"`\n'
    "}\n\n"
    "func (c *Bare) Check() {\n"
    "\tx := runar.HexToBytes(`%s`)\n"
    "\trunar.Assert(x == c.Expected)\n"
    "}\n"
)


def _script(path: Path) -> str:
    return compile_from_source(str(path)).script


@pytest.mark.parametrize(
    "src,line,col",
    [
        (GO_TEMPLATE % "41\r42", 11, 27),
        (GO_TEMPLATE % "4\r1\r\r4\r2", 11, 26),
        (GO_TEMPLATE % "4142" + "// note\rfunc (c *Bare) Free() { runar.Assert(true) }\n", 14, 8),
    ],
)
def test_go_lone_cr_reaches_the_guard(tmp_path: Path, src: str, line: int, col: int) -> None:
    f = tmp_path / "Bare.runar.go"
    f.write_bytes(src.encode("utf-8"))
    with pytest.raises(CompilationError) as e:
        _script(f)
    assert f"lone carriage return (\\r not followed by \\n) at line {line}, column {col} is not allowed" in str(e.value)


@pytest.mark.parametrize("ext", ["ts", "sol", "move", "go", "rs", "py", "zig", "rb", "java"])
def test_crlf_copy_compiles_like_lf_copy(tmp_path: Path, ext: str) -> None:
    src = next(EXAMPLES.glob(f"**/p2pkh/P2PKH.runar.{ext}"))
    raw = src.read_bytes().replace(b"\r\n", b"\n")
    lf = tmp_path / ("lf_" + src.name)
    crlf = tmp_path / ("crlf_" + src.name)
    lf.write_bytes(raw)
    crlf.write_bytes(raw.replace(b"\n", b"\r\n"))
    assert _script(crlf) == _script(lf)
