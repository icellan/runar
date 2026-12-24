"""X-0014: ``None`` used as a VALUE in a .runar.py contract is refused.

This tier (like the other six) mapped the name ``None`` to the bigint literal
0, so ``fee = None; assert_(paid >= fee)`` compiled as ``paid >= 0`` (hex
00a2, identical to ``fee = 0``) and ``paid == None`` as ``paid == 0``.

What this proves: the Python-format parser refuses each value-position shape
(assignment, typed local, argument, return, comparison, class-level property
initializer) with the shared text at the line of the ``None``, and still parses
the ``-> None`` return annotation (the one exemption), True and False, and
``None`` inside comments, a docstring, a bytes literal and an identifier.
What it does NOT prove: the other tiers or the emitted bytes
(conformance/negatives/x0014-py-none-value-parity.test.ts).
"""

from __future__ import annotations

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source

WANT = "None is not supported: Rúnar has no null value; initialise with an explicit value"


def py(body: str, helper: str = "", props: str = "", annot: str = "") -> str:
    return (
        "from runar import SmartContract, Bigint, ByteString, public, assert_\n\n"
        "class U(SmartContract):\n"
        "    t: Bigint\n"
        f"{props}\n"
        "    def __init__(self, t: Bigint):\n"
        "        super().__init__(t)\n"
        "        self.t = t\n"
        f"{helper}\n"
        "    @public\n"
        f"    def verify(self, paid: Bigint, b: ByteString){annot}:\n"
        f"{body}\n"
    )


def none_line(src: str) -> int:
    return next(i + 1 for i, l in enumerate(src.split("\n")) if "None" in l)


REFUSED = [
    py("        fee = None\n        assert_(paid >= fee)"),
    py("        fee: Bigint = None\n        assert_(paid >= fee)"),
    py("        assert_(paid >= self.f(None))", "\n    def f(self, x: Bigint) -> Bigint:\n        return x\n"),
    py("        assert_(paid >= self.f())", "\n    def f(self) -> Bigint:\n        return None\n"),
    py("        assert_(paid == None)"),
    py("        assert_(paid >= self.fee)", props="    fee: Bigint = None\n"),
]


@pytest.mark.parametrize("src", REFUSED)
def test_none_value_refused(src: str) -> None:
    res = parse_source(src, "U.runar.py")
    hits = [e for e in res.errors if e.message == WANT]
    assert hits, f"want {WANT!r}, got {[e.message for e in res.errors]}"
    assert hits[0].loc is not None and hits[0].loc.line == none_line(src)


ACCEPTED = [
    py("        assert_(paid >= 0)", annot=" -> None"),
    py("        self.g(paid)\n        assert_(paid >= 0)", "\n    def g(self, a: Bigint) -> None:\n        assert_(a >= 0)\n"),
    py("        assert_(True)\n        assert_(not False)\n        fee = 0\n        assert_(paid >= fee)"),
    py('        """None again"""\n        none_fee = 0  # None\n        assert_(b != b"None")\n        assert_(paid >= none_fee)'),
]


@pytest.mark.parametrize("src", ACCEPTED)
def test_none_controls_accepted(src: str) -> None:
    res = parse_source(src, "U.runar.py")
    assert [e.message for e in res.errors] == []
    assert res.contract is not None
