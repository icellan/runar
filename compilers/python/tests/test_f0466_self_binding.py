"""F-0466: on .runar.py and .runar.rs ``self`` is the receiver, never a local or a
loop variable. This tier took them, and on .runar.rs read ``let`` or ``fn``
followed by any other token as a local or method named ``unknown``.

What this proves, for this tier: each binding of ``self`` is refused by the
parser or the type checker, and the same method with another name is accepted.
What it does not prove: the other tiers and the emitted script
(conformance/negatives/f0466-self-not-receiver-parity.test.ts).
"""

from __future__ import annotations

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source
from runar_compiler.frontend.typecheck import type_check

PY = """\
from runar import StatefulSmartContract, Bigint, public

class P(StatefulSmartContract):
    count: Bigint

    def __init__(self, count: Bigint):
        super().__init__(count)
        self.count = count

    @public
    def go(self, x: Bigint):
        BODY
"""

RS = """\
#[runar::stateful_contract]
pub struct P {
    pub count: Bigint,
}

impl P {
    pub fn go(&mut self, x: Bigint) { BODY }
}
"""


def accepted(src: str, body: str, ext: str) -> bool:
    result = parse_source(src.replace("BODY", body), f"P.runar.{ext}")
    return not result.errors and not type_check(result.contract).errors


@pytest.mark.parametrize(
    "src,ext,refused,twin",
    [
        (PY, "py", "self = x\n        self.count = self + 1", "q = x\n        self.count = q + 1"),
        (PY, "py", "self: Bigint = x\n        self.count = self", "q: Bigint = x\n        self.count = q"),
        (PY, "py", "for self in range(3):\n            self.count = x", "for q in range(3):\n            self.count = x"),
        (RS, "rs", "let self = x; self.count = x;", "let q = x; self.count = q;"),
        (RS, "rs", "let mut self = x; self.count = unknown;", "let mut q = x; q += 1; self.count = q;"),
        (RS, "rs", "for self in 0..3 { self.count = x; }", "for q in 0..3 { self.count = x; }"),
        (RS, "rs", "self.count = x; } fn self(&self, a: Bigint) { assert!(a > 0);", "self.count = x; } fn h(&self, a: Bigint) { assert!(a > 0);"),
        (RS, "rs", "self.count = x; } fn let(&self, a: Bigint) { assert!(a > 0);", "self.count = x; } fn h(&self, a: Bigint) { assert!(a > 0);"),
    ],
)
def test_self_is_not_a_binding(src: str, ext: str, refused: str, twin: str) -> None:
    assert not accepted(src, refused, ext)
    assert accepted(src, twin, ext)
