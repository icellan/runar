"""F-0916: Python reads `a == b == c` as `a == b and b == c`. A second comparison
operator in one unparenthesised comparison is refused.
All tiers: conformance/negatives/f0916-py-chained-comparison-parity.test.ts.
"""
import pytest

from runar_compiler.frontend.parser_dispatch import parse_source

SRC = {
    "T.runar.py": (
        "from runar import SmartContract, Bigint, public, assert_\n\nclass T(SmartContract):\n    k: Bigint\n\n    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k\n\n    @public\n    def unlock(self, a: bool, b: bool, c: bool, n: Bigint):\n        assert_(n == self.k)\n        assert_(",
        ")\n",
    ),
}


@pytest.mark.parametrize("file,expr,want", [
    ("T.runar.py", "a == b == c", "T.runar.py:13:23: chained comparison: Python reads "),
    ("T.runar.py", "a == n < 3", "T.runar.py:13:23: chained comparison: Python reads "),
    ("T.runar.py", "1 < n == a", "T.runar.py:13:22: chained comparison: Python reads "),
    ("T.runar.py", "1 < n < 3", "T.runar.py:13:22: chained comparison: Python reads "),
    ("T.runar.py", "a == (b == c) == a", "T.runar.py:13:30: chained comparison: Python reads "),
    ("T.runar.py", "(a == b) == c", ""),
    ("T.runar.py", "a == (n < 3)", ""),
    ("T.runar.py", "a == b and b == c or 1 < n", ""),
])
def test_f0916_py_chained_comparison(file, expr, want):
    head, tail = SRC[file]
    got = [e.format_message() for e in parse_source(head + expr + tail, file).errors]
    if not want:
        assert got == []
    else:
        assert len(got) == 1 and got[0].startswith(want), got
