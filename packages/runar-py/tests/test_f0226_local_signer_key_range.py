"""F-0226 (AG-BUG-053): LocalSigner must refuse a private key outside [1, n-1].

Before the fix the pure-Python fallback backend (used when ``bsv-sdk`` is not
installed) checked only the hex length. It accepted the key 0, deriving the
point at infinity and printing it as the "public key" ``02 00..00``; it
accepted ``n`` the same way; and it accepted every key in ``[n, 2^256)`` by
silently reducing it mod n, so ``ff..ff`` signed as a different key than the
caller supplied. The bsv-sdk backend already refused these ("invalid secret
key").

What this proves: with the fallback backend forced (``_BSV_SDK_AVAILABLE =
False``, as test_local_signer_fallback.py does) LocalSigner refuses 0, n,
n+1, 2^256-1 and non-hex input with a ValueError naming the valid range,
and still accepts 1 and n-1 with the expected public keys. The same keys
run against the bsv-sdk backend when it is importable (it must refuse them
too, with its own ValueError), so both backends refuse the same keys.

What it does not prove: the bsv-sdk >= 2.5.0 floor half of the item. That
half was executed and not reproduced: bsv-sdk 2.4.0 and 2.5.0 LocalSigner
signatures over stateful (code OP_RETURN state) subscripts are byte-identical
to the fallback's, because LocalSigner hands bsv-sdk raw script bytes and
py-sdk#247 is in Script.from_chunks, which Spend uses and LocalSigner does
not. See the F-0226 report.
"""

from __future__ import annotations

import pytest

import runar.sdk.local_signer as ls_module
from runar.sdk.local_signer import LocalSigner

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# Compressed public keys of 1*G and (n-1)*G = -G.
G_COMPRESSED = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
NEG_G_COMPRESSED = '0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'

BAD_KEYS = [
    '00' * 32,                       # 0: point at infinity
    f'{N:064x}',                     # n: point at infinity
    f'{N + 1:064x}',                 # n+1: would sign as key 1
    'ff' * 32,                       # 2^256-1: would sign as a reduced key
    'zz' * 32,                       # not hex
    '0x' + '00' * 30 + '01',         # int(x, 16) would take the 0x prefix
    ' ' + '00' * 31 + '1',           # ... and surrounding whitespace
    '0_' + '00' * 30 + '01',         # ... and underscores
]

BACKENDS = ['fallback'] + (['bsv'] if ls_module._BSV_SDK_AVAILABLE else [])


@pytest.fixture(params=BACKENDS)
def backend(request, monkeypatch):
    if request.param == 'fallback':
        monkeypatch.setattr(ls_module, '_BSV_SDK_AVAILABLE', False)
    return request.param


@pytest.mark.parametrize('key_hex', BAD_KEYS)
def test_out_of_range_private_key_is_refused(backend, key_hex):
    # The bsv-sdk backend refuses with its own message ("invalid secret key",
    # "non-hexadecimal number ..."); the fallback with LocalSigner's.
    match = r'private key must be an integer in \[1, n-1\]' if backend == 'fallback' else None
    with pytest.raises(ValueError, match=match):
        LocalSigner(key_hex)


def test_range_endpoints_are_accepted(backend):
    assert LocalSigner('00' * 31 + '01').get_public_key() == G_COMPRESSED
    assert LocalSigner(f'{N - 1:064x}').get_public_key() == NEG_G_COMPRESSED
