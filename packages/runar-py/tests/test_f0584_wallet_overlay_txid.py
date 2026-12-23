"""F-0584: WalletProvider cached and returned whatever the overlay service sent
for /api/tx/<txid>/hex, and get_transaction labelled it with the requested txid.
A wrong or hostile overlay could answer with another well-formed transaction,
and from_txid adopted that transaction's script and satoshis. get_transaction
also swallowed every error and returned an empty transaction, and reported each
input's txid in wire order instead of display order.

Proves: a different, well-formed transaction is refused on the overlay path (and
not cached), on a cache hit and in from_txid; the matching transaction is still
returned with its input txids in display order; malformed bodies, a dead overlay
and an HTTP error each raise an error that says what happened. Does not prove:
anything about a live overlay (urlopen is patched), or about the txid a wallet
reports from create_action. Vectors are the Ruby F-0150 ones (cross-checked
there with @bsv/sdk).
"""

import io
from unittest.mock import patch
from urllib.error import HTTPError, URLError

import pytest

from runar.sdk import Abi, AbiMethod, MockSigner, RunarArtifact, RunarContract
from runar.sdk.wallet import WalletProvider

# 2-in/2-out, output 0 = 10000 sat "51".
VICTIM_HEX = (
    '0200000002000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
    '000000000151ffffffff404142434445464748494a4b4c4d4e4f505152535455565758595a5b'
    '5c5d5e5f0300000000feffffff021027000000000000015122020000000000001976a914abab'
    'abababababababababababababababababab88ace8030000'
)
VICTIM_TXID = 'e2800c48c8673f5053d85747c22f4666612ab306fb91a9738b38103913f8c0f7'
# A different, well-formed tx: output 0 = 10000 sat "52".
ATTACKER_HEX = (
    '01000000011111111111111111111111111111111111111111111111111111111111111111'
    '010000000100ffffffff011027000000000000015200000000'
)
ATTACKER_TXID = '3245bc4ac6de07fcecb8ad314026e75439e4dbdbd4f8bfa4bf7c8c1ee3883d54'

MISMATCH = f'txid mismatch.*{ATTACKER_TXID}'


def _provider(overlay_url='http://overlay.invalid'):
    return WalletProvider(None, MockSigner(), basket='b', overlay_url=overlay_url)


def _overlay(body: str):
    return patch('runar.sdk.wallet.urlopen', side_effect=lambda *a, **k: io.BytesIO(body.encode()))


def test_overlay_answer_for_another_tx_is_refused_and_not_cached():
    p = _provider()
    artifact = RunarArtifact(
        contract_name='One', script='51',
        abi=Abi(constructor_params=[], methods=[AbiMethod(name='unlock', params=[], is_public=True)]),
    )
    with _overlay(ATTACKER_HEX):
        with pytest.raises(RuntimeError, match=MISMATCH):
            p.get_raw_transaction(VICTIM_TXID)
        assert p._tx_cache == {}
        with pytest.raises(RuntimeError, match=MISMATCH):
            p.get_transaction(VICTIM_TXID)
        with pytest.raises(RuntimeError, match='txid mismatch'):
            RunarContract.from_txid(artifact, VICTIM_TXID, 0, p)


def test_cache_hit_for_another_tx_is_refused():
    p = _provider(overlay_url=None)
    p.cache_tx(VICTIM_TXID, ATTACKER_HEX)
    with pytest.raises(RuntimeError, match=MISMATCH):
        p.get_raw_transaction(VICTIM_TXID)
    with pytest.raises(RuntimeError, match=MISMATCH):
        p.get_transaction(VICTIM_TXID)


@pytest.mark.parametrize('txid', [VICTIM_TXID, VICTIM_TXID.upper()])
def test_matching_overlay_answer_is_returned_and_cached(txid):
    p = _provider()
    with _overlay(VICTIM_HEX + '\n'):
        assert p.get_raw_transaction(txid) == VICTIM_HEX
    assert p._tx_cache[txid] == VICTIM_HEX
    tx = p.get_transaction(txid)
    assert (tx.outputs[0].satoshis, tx.outputs[0].script) == (10_000, '51')


def test_input_txids_are_in_display_order():
    p = _provider(overlay_url=None)
    p.cache_tx(VICTIM_TXID, VICTIM_HEX)
    assert [i.txid for i in p.get_transaction(VICTIM_TXID).inputs] == [
        '1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100',
        '5f5e5d5c5b5a595857565554535251504f4e4d4c4b4a49484746454443424140',
    ]


@pytest.mark.parametrize('body', ['', '0100000', 'zz' * 40, '0100', VICTIM_HEX[:20] + ' ' + VICTIM_HEX[20:]])
def test_malformed_overlay_body_is_refused(body):
    p = _provider()
    with _overlay(body):
        with pytest.raises(RuntimeError, match='WalletProvider'):
            p.get_raw_transaction(VICTIM_TXID)
        with pytest.raises(RuntimeError, match='WalletProvider'):
            p.get_transaction(VICTIM_TXID)
    assert p._tx_cache == {}


@pytest.mark.parametrize('error, says', [
    (HTTPError('http://overlay.invalid', 503, 'Service Unavailable', {}, None), '503'),
    (URLError('connection refused'), 'connection refused'),
])
def test_overlay_failure_is_reported(error, says):
    p = _provider()
    with patch('runar.sdk.wallet.urlopen', side_effect=error):
        with pytest.raises(RuntimeError, match=says):
            p.get_raw_transaction(VICTIM_TXID)
        with pytest.raises(RuntimeError, match=says):
            p.get_transaction(VICTIM_TXID)
