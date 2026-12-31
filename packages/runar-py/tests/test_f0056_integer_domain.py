"""F-0056: an integer outside -(2^53-1)..2^53-1 is refused on the envelope wire,
by canonical_json when it writes and by verify_envelope when it reads.

Test proves: this SDK gives the answer in the shared vectors. Every envelope in
the file is validly signed, so a missing check shows as ok.
Test does not prove: the other six SDKs (each replays the same file).
"""

import json
import pathlib

import pytest

from runar.sdk.envelope import SignedEnvelope, canonical_json, verify_envelope

_VECTORS = json.loads(
    (
        pathlib.Path(__file__).resolve().parents[3]
        / "conformance"
        / "sdk-envelope"
        / "integer-domain-vectors.json"
    ).read_text()
)


@pytest.mark.parametrize("v", _VECTORS["canonical_json"], ids=lambda v: v["_vector_id"])
def test_canonical_json(v: dict) -> None:
    value = json.loads(v["input_text"])
    if v.get("expect_refused"):
        with pytest.raises(ValueError, match=r"2\^53"):
            canonical_json(value)
    else:
        assert canonical_json(value) == v["expected"]


def test_canonical_json_refuses_a_very_large_int() -> None:
    # str() of an int with more than 4300 digits raises on its own; it must
    # still be a ValueError.
    for n in (10**21, -(10**30), 10**5000):
        with pytest.raises(ValueError):
            canonical_json({"n": n})


@pytest.mark.parametrize("v", _VECTORS["verify"], ids=lambda v: v["_vector_id"])
def test_verify_envelope(v: dict) -> None:
    r = verify_envelope(SignedEnvelope(**v["envelope"]), now_ms=_VECTORS["verify_now_ms"])
    assert r.ok is v["expect_ok"], r.reason
    assert (r.reason.value if r.reason else None) == v.get("reason")
