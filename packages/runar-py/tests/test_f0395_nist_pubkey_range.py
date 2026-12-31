"""F-0395: ``verify_ecdsa_p256`` / ``verify_ecdsa_p384`` accepted a public key whose
x coordinate is >= p, because all later arithmetic is mod p. The compiled script
requires x < p and is false for such a key.

``x + p`` fits the key width only for a very small x, whose private key is
unknown. So the signature is built for a chosen digest instead: R = a*G + b*Q,
r = R.x mod n, s = r / b, digest = a * s. ``hashlib.sha256`` is replaced to give
that digest. The same signature must verify under the canonical key."""

import hashlib

import pytest

from runar import verify_ecdsa_p256, verify_ecdsa_p384

CURVES = [
    (
        verify_ecdsa_p256, 32,
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    ),
    (
        verify_ecdsa_p384, 48,
        2**384 - 2**128 - 2**96 + 2**32 - 1,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
        0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
    ),
]


def _add(p, P, Q):
    if P is None or Q is None:
        return P or Q
    if P[0] == Q[0]:
        if P[1] != Q[1]:
            return None
        lam = (3 * P[0] * P[0] - 3) * pow(2 * P[1], -1, p) % p
    else:
        lam = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
    x = (lam * lam - P[0] - Q[0]) % p
    return x, (lam * (P[0] - x) - P[1]) % p


def _mul(p, P, k):
    out = None
    while k:
        if k & 1:
            out = _add(p, out, P)
        P, k = _add(p, P, P), k >> 1
    return out


@pytest.mark.parametrize("verify,size,p,n,b,gx,gy", CURVES, ids=["p256", "p384"])
def test_a_key_with_x_at_or_above_p_is_refused(monkeypatch, verify, size, p, n, b, gx, gy):
    for x in range(100):
        y2 = (x**3 - 3 * x + b) % p
        y = pow(y2, (p + 1) // 4, p)
        if y * y % p == y2:
            break
    u1, u2 = 12345, 67890
    R = _add(p, _mul(p, (gx, gy), u1), _mul(p, (x, y), u2))
    r = R[0] % n
    s = r * pow(u2, -1, n) % n
    z = u1 * s % n

    class Digest:
        def digest(self):
            return z.to_bytes(size, "big")

    monkeypatch.setattr(hashlib, "sha256", lambda _data: Digest())
    sig = r.to_bytes(size, "big") + s.to_bytes(size, "big")
    prefix = bytes([2 + (y & 1)])
    assert verify(b"m", sig, prefix + x.to_bytes(size, "big")) is True
    assert verify(b"m", sig, prefix + (x + p).to_bytes(size, "big")) is False
