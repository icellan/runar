"""Shapes a parser must refuse instead of dropping, Python tier.

The rows are the cross-tier ones in
conformance/negatives/parser-refusal-cases.json.

Proves: this tier's parser refuses every ``refuse`` row with the shared text
and parses every ``accept`` row without an error.
Does not prove: the other tiers, or the emitted bytes
(conformance/negatives/parser-refusal-parity.test.ts).
"""

import json
from pathlib import Path

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source

_CORPUS = json.loads(
    (Path(__file__).resolve().parents[3] / "conformance/negatives/parser-refusal-cases.json").read_text(encoding="utf-8")
)


def _id(row):
    return f"{row['item']} {row['name']}"


@pytest.mark.parametrize("row", _CORPUS["refuse"], ids=_id)
def test_refused(row):
    got = "; ".join(e.message for e in parse_source(row["src"], row["file"]).errors)
    assert got
    assert (row["want"] or "") in got


@pytest.mark.parametrize("row", _CORPUS["accept"], ids=_id)
def test_accepted(row):
    result = parse_source(row["src"], row["file"])
    assert [e.message for e in result.errors] == []
    assert result.contract is not None
