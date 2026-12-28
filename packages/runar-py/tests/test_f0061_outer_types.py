"""F-0061: an outer envelope field with a wrong type is refused.

Test proves: from_dict followed by verify_envelope gives the answer in the
shared vectors and never raises, and so does an envelope built without
from_dict. Every signature is valid for the value a converting SDK would read,
so a conversion shows as ok.
Test does not prove: the other SDKs (each replays the same file, except Zig).
"""

import json
import pathlib

import pytest

from runar.sdk.envelope import SignedEnvelope, VerifyEnvelopeReason, verify_envelope

_VECTORS = json.loads(
    (
        pathlib.Path(__file__).resolve().parents[3]
        / "conformance"
        / "sdk-envelope"
        / "outer-type-vectors.json"
    ).read_text()
)


@pytest.mark.parametrize("v", _VECTORS["vectors"], ids=lambda v: v["_vector_id"])
def test_outer_types(v: dict) -> None:
    env = SignedEnvelope.from_dict(json.loads(v["wire_text"]))
    r = verify_envelope(env, now_ms=_VECTORS["verify_now_ms"])
    assert r.ok is v["expect_ok"], r.reason
    assert (r.reason.value if r.reason else None) == v.get("reason")


@pytest.mark.parametrize("n", [float("nan"), float("inf"), 10**400, "1700000000000", True, None])
def test_direct_envelope_with_a_bad_nonce(n: object) -> None:
    good = json.loads(_VECTORS["vectors"][0]["wire_text"])
    r = verify_envelope(SignedEnvelope(**{**good, "nonce": n}), now_ms=_VECTORS["verify_now_ms"])
    assert r.reason is VerifyEnvelopeReason.MISSING_FIELDS
