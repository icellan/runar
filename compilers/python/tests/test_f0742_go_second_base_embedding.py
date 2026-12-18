"""F-0742 (CX-BUG-041): a ``.runar.go`` struct that embeds a second Rúnar
base is refused at that embedding, in every tier with one sentence.

Pre-fix this tier took the last recognized base, while TS and Ruby kept
StatefulSmartContract once seen, so ``runar.StatefulSmartContract`` then
``runar.SmartContract`` compiled stateless here and stateful there.

What this proves: each two-base order (the same base twice included) is
refused with the shared sentence at the second embedding (1-based line,
0-based column); a single base parses clean.
What it does not prove: the other tiers
(conformance/negatives/f0742-go-second-base-embedding-parity.test.ts), or
anything about pointer embeddings or named base fields (F-0273).
"""

from __future__ import annotations

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source

FILE = "A.runar.go"


def src(*bases: str) -> str:
    body = "".join(f"\trunar.{b}\n" for b in bases)
    return (
        'package contract\n\nimport runar "github.com/icellan/runar/packages/runar-go"\n\n'
        "type A struct {\n" + body + '\tK runar.Bigint `runar:"readonly"`\n}\n\n'
        "func (c *A) Unlock(x runar.Bigint) {\n\trunar.Assert(x == c.K)\n}\n"
    )


@pytest.mark.parametrize(
    "a,b",
    [
        ("SmartContract", "StatefulSmartContract"),
        ("StatefulSmartContract", "SmartContract"),
        ("SmartContract", "UnsafeSmartContract"),
        ("SmartContract", "SmartContract"),
    ],
)
def test_second_base_embedding_is_refused(a: str, b: str) -> None:
    want = (
        f"{FILE}:7:1: a second Rúnar base embedding 'runar.{b}' (after 'runar.{a}'); "
        "a contract struct embeds exactly one of runar.SmartContract, runar.StatefulSmartContract "
        "or runar.UnsafeSmartContract"
    )
    errs = [e.format_message() for e in parse_source(src(a, b), FILE).errors]
    assert want in errs, errs


def test_single_base_is_accepted() -> None:
    assert parse_source(src("StatefulSmartContract"), FILE).errors == []
