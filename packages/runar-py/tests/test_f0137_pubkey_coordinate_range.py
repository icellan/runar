"""F-0137 (AG-BUG-041, SDK half): the off-chain secp256k1 ECDSA verifier must
refuse a compressed public key whose 32-byte x coordinate is >= p.

Before the fix ``_decompress_pubkey`` read x as a 256-bit integer and did all
its arithmetic mod p, so the encoding ``02 || (x + p)`` was silently reduced to
the point with abscissa x, and a signature valid under that point verified
under a byte string that is not a valid SEC1 key. A node's libsecp256k1
(``secp256k1_fe_set_b32`` overflow) refuses that key, as do the Rust (k256),
Zig (std.crypto) and Java (BouncyCastle) tiers.

How the vector is built. ``x + p`` only fits in 32 bytes when
``x < 2**256 - p`` (about 4.3e9), so no ordinary key will do. x = 1 is on the
curve (1 + 7 = 8 is a square mod p). Its discrete log is unknown, so instead of
signing we forge a signature for a chosen digest, which is all ECDSA
verification needs: pick a, b; R = a*G + b*Q; r = R.x mod n;
s = r * b^-1 mod n; z = a * s mod n. Then (r, s) verifies over z under Q
(u1 = z/s = a, u2 = r/s = b). The digest is therefore fixed by the vector, which
is why this test calls ``ecdsa_verify`` directly and not the envelope or the
``check_sig`` builtin (both hash a fixed message).

What this proves: ``ecdsa_verify`` refuses ``02 || (x + p)`` while the SAME
signature verifies under the canonical ``02 || x`` (so the refusal is about the
key encoding, not a broken vector), with and without a trailing sighash byte,
and ``_decompress_pubkey`` raises ValueError for it.

What it does not prove: anything about 65-byte keys (this verifier refuses
every uncompressed key today, a separate cross-tier divergence), about low-S
(a tier-disagreement policy question, left unchanged), or about the TS / Go
tiers, which still accept the reduced key.
"""

import pytest

from runar.ec import EC_P, EC_N, EC_G_X, EC_G_Y, _point_add, _point_mul, _modinv
from runar.ecdsa import _decompress_pubkey, _encode_der_signature, ecdsa_verify


def _vector():
    x = 1
    y_sq = (x ** 3 + 7) % EC_P
    y = pow(y_sq, (EC_P + 1) // 4, EC_P)
    if y % 2:
        y = EC_P - y
    a, b = 12345, 67890
    rx, _ = _point_add(*_point_mul(EC_G_X, EC_G_Y, a), *_point_mul(x, y, b))
    r = rx % EC_N
    s = r * _modinv(b, EC_N) % EC_N
    z = a * s % EC_N
    # (r, s) and (r, n - s) verify over the same z, so normalise to low-S.
    s = min(s, EC_N - s)
    sig = _encode_der_signature(r, s)
    digest = z.to_bytes(32, 'big')
    canonical = bytes([0x02]) + x.to_bytes(32, 'big')
    non_canonical = bytes([0x02]) + (x + EC_P).to_bytes(32, 'big')
    return sig, digest, canonical, non_canonical


def test_control_signature_verifies_under_canonical_key():
    sig, digest, canonical, _ = _vector()
    assert ecdsa_verify(sig, canonical, digest, sighash_byte=False)
    assert ecdsa_verify(sig + b'\x41', canonical, digest)


def test_compressed_key_with_x_plus_p_is_refused():
    sig, digest, _, non_canonical = _vector()
    assert non_canonical.hex() == '02' + 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30'
    assert not ecdsa_verify(sig, non_canonical, digest, sighash_byte=False)
    assert not ecdsa_verify(sig + b'\x41', non_canonical, digest)


def test_decompress_refuses_x_at_or_above_p():
    _, _, _, non_canonical = _vector()
    with pytest.raises(ValueError):
        _decompress_pubkey(non_canonical)
    # x == p exactly (reduces to x = 0, which is not on the curve either way).
    with pytest.raises(ValueError):
        _decompress_pubkey(bytes([0x02]) + EC_P.to_bytes(32, 'big'))
