"""javac decodes a unicode escape before it reads comments; the other lexers do not.
What this proves, for this tier: an escape is refused at its position in the raw
text, and an even run of backslashes and a capital U are left alone. The other
tiers and the emitted script: conformance/negatives/java-unicode-escape-parity.test.ts.
"""
import pytest

from runar_compiler.frontend.parser_java import parse_java


@pytest.mark.parametrize(
    "src, line, col",
    [
        (r"\u0041", 1, 1),
        ("a\n// é\\u000a", 2, 6),
        (r"// \\\u000a", 1, 6),
        (r'"\uu0022"', 1, 2),
        (r"// c:\users", 1, 6),
    ],
)
def test_refused(src, line, col):
    result = parse_java(src, "P.runar.java")
    assert [e.message for e in result.errors] == [
        f"unicode escape (\\u) at line {line}, column {col} is not allowed in a .runar.java "
        "source file; write the character itself"
    ]
    assert result.contract is None


@pytest.mark.parametrize("src", [r"// \\u000a", r"// \\\\u000a", r"// \U000a", r"/* \*/", "\\"])
def test_allowed(src):
    assert not any("unicode escape" in e.message for e in parse_java(src, "P.runar.java").errors)
