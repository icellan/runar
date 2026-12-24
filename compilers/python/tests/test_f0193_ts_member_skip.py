"""F-0193 / F-0255 — on .runar.ts, a class member the parser does not use
(get/set accessor, `async` / `override` / generator `*` marker, `x?:` / `x!:`
property, untyped property, `static` property) never takes the members
after it with it, and an accessor is never a contract method.

Before the fix this tier's member skipper ran from an unrecognised member to
the next `;` outside braces. A getter's `;` is inside its braces, so it ran
through every later member: `get k() { ... }` between `release` and `refund`
dropped `refund` from the script (CL-BUG-181).

What this proves: the Python frontend keeps both public methods around each
shape, ignores accessors, refuses a `public` accessor and an untyped property
with the shared texts. What it does NOT prove: the other tiers (their own
suites and conformance/negatives/f0193-ts-class-member-skip-parity.test.ts,
which also compares the scripts), or anything on chain.
"""
from __future__ import annotations

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source

HEAD = (
    "import { SmartContract, assert, checkSig } from 'runar-lang';\n"
    "import type { PubKey, Sig } from 'runar-lang';\n"
    "export class Escrow extends SmartContract {\n"
    "  readonly a: PubKey;\n"
    "  readonly b: PubKey;\n"
    "  constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }\n"
    "  public release(sig: Sig) { assert(checkSig(sig, this.a)); }\n"
)
RELEASE_LINE = "  public release(sig: Sig) { assert(checkSig(sig, this.a)); }\n"
REFUND = "  public refund(sig: Sig) { assert(checkSig(sig, this.b)); }\n"


def _src(extra: str, refund: str = REFUND) -> str:
    return f"{HEAD}{extra}{refund}}}\n"


_KEPT = [
    ("getter", _src("  get parties(): PubKey { return this.a; }\n")),
    ("setter", _src("  set parties(v: PubKey) { }\n")),
    ("getter body with ; and braces", _src("  get k(): bigint { const x = 1n; if (x > 0n) { return x; } return 2n; }\n")),
    ("getter object-type return", _src("  get k(): { x: bigint; y: bigint } { return { x: 1n, y: 2n }; }\n")),
    ("getter without body", _src("  get k(): bigint;\n")),
    ("static getter", _src("  static get k(): bigint { return 1n; }\n")),
    ("async", _src("", REFUND.replace("public ", "public async "))),
    ("override", _src("", REFUND.replace("public ", "public override "))),
    ("generator", _src("", REFUND.replace("public ", "public *"))),
    ("async generator", _src("", REFUND.replace("public ", "public async *"))),
    ("static property, no ;", _src("  static readonly k: bigint = 1n\n")),
]


@pytest.mark.parametrize("label,src", _KEPT, ids=[c[0] for c in _KEPT])
def test_f0193_later_members_survive(label, src):
    res = parse_source(src, "Escrow.runar.ts")
    assert [e.message for e in res.errors] == [], label
    assert [(m.name, m.visibility) for m in res.contract.methods] == [
        ("release", "public"), ("refund", "public")], label


def test_f0193_optional_and_definite_properties_are_properties():
    for marker in ("?", "!"):
        src = _src("").replace("readonly b: PubKey;", f"readonly b{marker}: PubKey;")
        res = parse_source(src, "Escrow.runar.ts")
        assert [e.message for e in res.errors] == []
        assert [p.name for p in res.contract.properties] == ["a", "b"]


_PUBLIC = ("accessor 'open' is declared public: a get/set accessor is not a contract method "
           "and never a spending entry point; declare a public method instead")


@pytest.mark.parametrize("decl", [
    "  public get open() { assert(true); }\n",
    "  public set open(v: bigint) { assert(v > 0n); }\n",
])
def test_f0255_public_accessor_is_refused(decl):
    res = parse_source(_src(decl), "Escrow.runar.ts")
    assert _PUBLIC in [e.message for e in res.errors]
    assert [m.name for m in res.contract.methods] == ["release", "refund"]


@pytest.mark.parametrize("decl", ["  c = 5n;\n", "  c = 5n\n", "  static k = 7n\n"])
def test_f0193_untyped_property_is_refused(decl):
    res = parse_source(_src(decl), "Escrow.runar.ts")
    assert any("must have an explicit type annotation" in e.message for e in res.errors)
    assert [m.name for m in res.contract.methods] == ["release", "refund"]


def test_f0193_unknown_member_is_refused_and_skip_stops_at_its_end():
    res = parse_source(_src("  foo<T>(x: T) { assert(true); }\n"), "Escrow.runar.ts")
    assert "unsupported class member 'foo': expected a property, a method or the constructor" in [
        e.message for e in res.errors]
    assert [m.name for m in res.contract.methods] == ["release", "refund"]


# Review round 2 (findings A, B, C): a body-less accessor without `;`, an
# object type after `keyof` / `is` / `readonly` in an accessor's return type,
# and an empty-bodied member with a non-identifier name. Each used to end
# member parsing silently (`refund`, or `release` when placed first, missing).
_A_B = [
    ("A get no ;", "  get k(): bigint\n"),
    ("A set no ;", "  set k(v: bigint): void\n"),
    ("A no type no ;", "  get k()\n"),
    ("A multi-line union", "  get k(): bigint\n    | ByteString\n"),
    ("B keyof", "  get k(): keyof { a: bigint } { }\n"),
    ("B this is", "  get k(): this is { a: PubKey } { }\n"),
    ("B readonly array", "  get k(): readonly { a: bigint }[] { }\n"),
]


@pytest.mark.parametrize("label,member", _A_B, ids=[c[0] for c in _A_B])
@pytest.mark.parametrize("before", [False, True])
def test_f0193_accessor_never_takes_a_neighbour(label, member, before):
    src = (HEAD.replace(RELEASE_LINE, member + RELEASE_LINE) + REFUND + "}\n") if before else _src(member)
    res = parse_source(src, "Escrow.runar.ts")
    assert [e.message for e in res.errors] == [], label
    assert [m.name for m in res.contract.methods] == ["release", "refund"], label


@pytest.mark.parametrize("member", [
    "  'x'() { }\n", "  ['x']() { }\n", "  0() { }\n", "  1n() { }\n",
    "  *'x'() { }\n", "  private 'x'() { }\n", "  'constructor'() { }\n",
    "  get k(): bigint { return 1n; } { }\n", "  get k(): bigint public\n",
])
def test_f0193_unnamed_member_is_refused(member):
    res = parse_source(_src(member), "Escrow.runar.ts")
    assert res.errors, member


# Review round 3 (finding X1): a `public` member typed inside an accessor's
# brackets was skipped with them, silently losing `refund`. TS refuses it.
_X1 = [
    ("  get k(): bigint { return 1n;\n", "  }\n"),
    ("  set k(v: bigint) {\n", "  }\n"),
    ("  private get k(): bigint {\n", "  }\n"),
    ("  get k(\n", "  ) { }\n"),
    ("  get k(): {\n", "  } { }\n"),
    ("  get k(): [\n", "  ] { }\n"),
]


@pytest.mark.parametrize("open_,close", _X1)
def test_f0193_member_inside_accessor_brackets_is_refused(open_, close):
    res = parse_source(HEAD + open_ + REFUND + close + "}\n", "Escrow.runar.ts")
    assert ("'public' inside a get/set accessor starts a class member; "
            "close the accessor's brackets before it") in [e.message for e in res.errors]


def test_f0193_public_as_a_property_key_in_an_accessor_is_kept():
    res = parse_source(_src("  get k(): bigint { const o = { public: 1n }; return o.public; }\n"), "Escrow.runar.ts")
    assert [e.message for e in res.errors] == []
    assert [m.name for m in res.contract.methods] == ["release", "refund"]
