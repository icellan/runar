"""F-242 (CL-BUG-160): strict DER (BIP66) for ECDSA signature verification.

``_parse_der_signature`` used to accept bytes left over inside the SEQUENCE,
an INTEGER whose top bit is set without the 0x00 sign pad, and superfluous
leading 0x00 bytes, so several byte strings verified as one signature.
``conformance/sdk-der/vectors.json`` holds the cross-tier vectors: every
ok=False entry re-encodes a valid signature's (r, s), so only the encoding can
make it fail.

Proves: ``_parse_der_signature`` returns None for every malformed encoding and
the canonical (r, s) for every control, and ``ecdsa_verify`` (the path behind
``check_sig``, the ANF interpreter's real-crypto verify and ``verify_envelope``)
reaches the fixture verdict. Does not prove anything about the curve arithmetic.
"""

import json
import pathlib

import pytest

from runar.builtins import check_multi_sig, check_sig
from runar.ecdsa import TEST_MESSAGE_DIGEST, _parse_der_signature, ecdsa_verify

VECTORS_PATH = pathlib.Path(__file__).resolve().parents[3] / "conformance" / "sdk-der" / "vectors.json"
FIXTURE = json.loads(VECTORS_PATH.read_text())


def test_fixture_has_controls_and_refusals() -> None:
    oks = {v["ok"] for v in FIXTURE["vectors"]}
    assert oks == {True, False}


@pytest.mark.parametrize("v", FIXTURE["vectors"], ids=lambda v: v["id"])
def test_strict_der_vector(v: dict) -> None:
    sig = bytes.fromhex(v["sig"])
    parsed = _parse_der_signature(sig)
    if v["ok"]:
        assert parsed is not None
        assert parsed == _parse_der_signature(bytes.fromhex(v["canonical_sig"]))
    else:
        assert parsed is None, f"{v['id']}: parsed to {parsed}"
    got = ecdsa_verify(sig, bytes.fromhex(FIXTURE["pubkey"]), bytes.fromhex(v["digest"]))
    assert got is v["ok"]


# F-0137: ``check_sig`` / ``check_multi_sig`` refuse a high S, as OP_CHECKSIG
# does. Every vector solves the ECDSA equation, so only the low-S rule can
# refuse one. ``low_s=False`` (the signed envelope) still accepts all four.
LOW_S = json.loads((VECTORS_PATH.parent / "low-s-vectors.json").read_text())["vectors"]


@pytest.mark.parametrize("v", LOW_S, ids=lambda v: v["id"])
def test_low_s_vector(v: dict) -> None:
    sig, pk = bytes.fromhex(v["sig"]), bytes.fromhex(v["pubkey"])
    assert check_sig(sig, pk) is v["ok"]
    assert check_sig(sig + b"\x41", pk) is v["ok"]
    assert check_multi_sig([sig], [pk]) is v["ok"]
    assert ecdsa_verify(sig, pk, TEST_MESSAGE_DIGEST, low_s=False) is True
