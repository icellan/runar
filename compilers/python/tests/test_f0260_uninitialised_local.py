"""F-0260 -- a local declaration without an initializer is refused, as the TS
reference refuses it (``Variable 'fee' must have an initializer``,
spec/grammar.md's VariableDeclaration production). This tier used to default
the local to 0 on .runar.ts, .runar.move, .runar.sol, .runar.go and .runar.py,
so ``assert(paid >= fee)`` compiled to ``paid >= 0`` (hex 00a2690000a0): a
guard that accepts any non-negative payment.

What this proves: ``parse_source`` refuses the shape with the shared text and
a source line on .ts (let/var/const/untyped/for-initializer/private helper),
.move (``let x;``, ``let x: T;``, ``let mut x: T;``), .sol (``int x;``,
``bool x;``), .go (``var x runar.Int``) and .py (bare annotation), and still
accepts the same contracts written with an initializer (and a .sol contract
PROPERTY without one).
What it does NOT prove: the other tiers (see
conformance/negatives/f0260-uninitialised-local-parity.test.ts), or that
every legal declaration elsewhere is still accepted.
"""
from __future__ import annotations

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source


def ts(decl: str, extra: str = "") -> str:
    return (
        "import { SmartContract, assert } from 'runar-lang';\n"
        "class U extends SmartContract {\n"
        "  readonly t: bigint;\n"
        "  constructor(t: bigint) { super(t); this.t = t; }\n"
        + extra +
        "  public verify(paid: bigint): void {\n"
        f"    {decl}\n"
        "    assert(paid >= fee);\n"
        "  }\n"
        "}\n"
    )


def move(decl: str) -> str:
    return (
        "module U {\n"
        "    use runar::types::{Int};\n"
        "    struct U { t: Int, }\n"
        "    public fun verify(contract: &U, paid: Int) {\n"
        f"        {decl}\n"
        "        assert!(paid >= fee, 0);\n"
        "    }\n"
        "}\n"
    )


def sol(decl: str, props: str = "") -> str:
    return (
        "pragma runar ^0.1.0;\n"
        "contract U is SmartContract {\n"
        "    int immutable t;\n"
        + props +
        "    constructor(int _t) { t = _t; }\n"
        "    function verify(int paid) public {\n"
        f"        {decl}\n"
        "        require(paid >= fee);\n"
        "    }\n"
        "}\n"
    )


def go(decl: str) -> str:
    return (
        "package contract\n\n"
        'import runar "github.com/icellan/runar/packages/runar-go"\n\n'
        "type U struct {\n"
        "\trunar.SmartContract\n"
        '\tT runar.Int `runar:"readonly"`\n'
        "}\n\n"
        "func (c *U) Verify(paid runar.Int) {\n"
        f"\t{decl}\n"
        "\trunar.Assert(paid >= fee)\n"
        "}\n"
    )


def py(decl: str) -> str:
    return (
        "from runar import SmartContract, Bigint, public, assert_\n\n"
        "class U(SmartContract):\n"
        "    t: Bigint\n\n"
        "    def __init__(self, t: Bigint):\n"
        "        super().__init__(t)\n"
        "        self.t = t\n\n"
        "    @public\n"
        "    def verify(self, paid: Bigint):\n"
        f"        {decl}\n"
        "        assert_(paid >= fee)\n"
    )


REFUSED = [
    ("ts", ts("let fee: bigint;"), "fee"),
    ("ts", ts("let fee;"), "fee"),
    ("ts", ts("var fee: bigint;"), "fee"),
    ("ts", ts("const fee: bigint;"), "fee"),
    ("ts", ts("let fee: bigint;\n    fee = paid;"), "fee"),
    ("ts", ts("for (let i: bigint; i < 2n; i++) { }\n    const fee = 1n;"), "i"),
    ("ts", ts("const fee = 1n;", "  private h(): bigint { let k: bigint; return k; }\n"), "k"),
    ("move", move("let fee: Int;"), "fee"),
    ("move", move("let fee;"), "fee"),
    ("move", move("let mut fee: Int;"), "fee"),
    ("sol", sol("int fee;"), "fee"),
    ("sol", sol("int fee;\n        fee = paid;"), "fee"),
    ("sol", sol("bool ok;\n        int fee = 0;"), "ok"),
    ("go", go("var fee runar.Int"), "fee"),
    ("go", go("var fee runar.Int\n\tfee = paid"), "fee"),
    ("py", py("fee: Bigint"), "fee"),
    ("py", py("fee: Bigint\n        fee = paid"), "fee"),
    ("py", py("fee = paid\n        fee: Bigint"), "fee"),
]


@pytest.mark.parametrize("ext,src,name", REFUSED)
def test_uninitialised_local_refused(ext: str, src: str, name: str) -> None:
    want = f"Variable '{name}' must have an initializer"
    res = parse_source(src, f"U.runar.{ext}")
    hits = [e for e in res.errors if e.message == want]
    assert hits, f"want {want!r}, got {[e.message for e in res.errors]}"
    assert hits[0].loc is not None and hits[0].loc.line > 0, "diagnostic has no source line"


ACCEPTED = [
    ("ts", ts("let fee: bigint = 0n;")),
    ("move", move("let fee: Int = 0;")),
    ("sol", sol("int fee = 0;")),
    ("sol", sol("int fee = 0;", "    int count;\n")),  # a PROPERTY without one stays legal
    ("go", go("var fee runar.Int = 0")),
    ("py", py("fee: Bigint = 0")),
]


@pytest.mark.parametrize("ext,src", ACCEPTED)
def test_initialised_local_accepted(ext: str, src: str) -> None:
    res = parse_source(src, f"U.runar.{ext}")
    assert [e.message for e in res.errors] == []
    assert res.contract is not None
