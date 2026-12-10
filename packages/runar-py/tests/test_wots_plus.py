"""RFC 8391 WOTS+ against bytes emitted by the RFC reference implementation
(xmss-reference 171ccbd): tests/vectors/wots-rfc8391/."""

import json
from pathlib import Path

from runar import verify_wots_plus
from runar.wots_plus import wots_plus_keygen, wots_plus_pk_gen, wots_plus_sign

VECTORS = json.loads(
    (Path(__file__).resolve().parents[3] / "tests/vectors/wots-rfc8391/xmss-reference-vectors.json").read_text()
)


def test_five_reference_vectors():
    assert len(VECTORS) == 5


def test_matches_reference_byte_for_byte():
    for v in VECTORS:
        sk, ps, msg = bytes.fromhex(v["skSeed"]), bytes.fromhex(v["pubSeed"]), bytes.fromhex(v["msg"])
        ots, lt = bytes.fromhex(v["otsAddr"])[:20], bytes.fromhex(v["ltreeAddr"])[:20]
        assert wots_plus_pk_gen(sk, ps, ots).hex() == v["pk"], v["name"]
        kp = wots_plus_keygen(sk, ps, ots, lt)
        assert kp.pub_key[72:].hex() == v["leaf"], v["name"]
        assert wots_plus_sign(msg, kp).hex() == v["sig"], v["name"]
        assert verify_wots_plus(msg, bytes.fromhex(v["sig"]), kp.pub_key), v["name"]


def test_rejects_tamper_and_wrong_lengths():
    kp = wots_plus_keygen(bytes([7]) * 32, bytes([9]) * 32, bytes(20), bytes(20))
    msg = bytes([0x42]) * 32
    sig = wots_plus_sign(msg, kp)
    assert verify_wots_plus(msg, sig, kp.pub_key)
    bad = bytearray(sig)
    bad[100] ^= 1
    assert not verify_wots_plus(msg, bytes(bad), kp.pub_key)
    assert not verify_wots_plus(bytes([0x43]) * 32, sig, kp.pub_key)
    assert not verify_wots_plus(msg + b"\x00", sig, kp.pub_key)
    assert not verify_wots_plus(msg[:31], sig, kp.pub_key)
    assert not verify_wots_plus(msg, sig + b"\x00", kp.pub_key)
    assert not verify_wots_plus(msg, sig, kp.pub_key[:103])


RANDOM = json.loads(
    (Path(__file__).resolve().parents[3] / "tests/vectors/wots-rfc8391/xmss-reference-random-vectors.json").read_text()
)


def test_matches_random_reference_vectors():
    assert len(RANDOM) == 24
    for v in RANDOM:
        sk, ps, msg = bytes.fromhex(v["skSeed"]), bytes.fromhex(v["pubSeed"]), bytes.fromhex(v["msg"])
        ots, lt = bytes.fromhex(v["otsAddr"])[:20], bytes.fromhex(v["ltreeAddr"])[:20]
        assert wots_plus_pk_gen(sk, ps, ots).hex() == v["pk"], v["name"]
        kp = wots_plus_keygen(sk, ps, ots, lt)
        assert kp.pub_key[72:].hex() == v["leaf"], v["name"]
        assert wots_plus_sign(msg, kp).hex() == v["sig"], v["name"]
        assert verify_wots_plus(msg, bytes.fromhex(v["sig"]), kp.pub_key), v["name"]
