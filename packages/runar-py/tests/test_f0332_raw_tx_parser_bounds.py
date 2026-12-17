"""F-0332 (CL-GAP-032, AG-BUG-079): ``oppushtx._parse_raw_tx`` and its
near-identical copy ``wallet._parse_raw_tx`` read with an unchecked
``data[offset:offset + n]``, which returns a SHORT slice instead of failing, and
never checked that every byte was consumed. ``local_signer._parse_raw_tx`` was
a third copy (bounded, but also accepting trailing bytes).

Consequences: ``MockProvider.broadcast`` (whose always-on structural layer is
``oppushtx._parse_raw_tx``) accepted a valid transaction with garbage appended,
and ``wallet._parse_raw_tx_to_data`` decoded such a payload too. A script whose
declared length ran past the end was read as a shorter script.

Proves: the one shared parser refuses trailing bytes and a script length past
the end with ValueError; MockProvider.broadcast refuses ``valid + "00"`` at the
structural layer (the message names the parse failure, so it is not the
non-vacuity or script layer firing); the wallet decoder and LocalSigner's
fallback use the same parser; a well-formed tx still parses and broadcasts.
Does not prove: anything about gorillapool._decode_raw_tx (already bounded,
left alone) or contract._read_varint / calling._read_varint_hex (not changed).
"""

import pytest

from runar.sdk import local_signer, oppushtx, wallet
from runar.sdk.errors import BroadcastRejected
from runar.sdk.provider import MockProvider
from runar.sdk.types import Utxo


def _tx(prev_txid: str, out_script: str = '51') -> str:
    return (
        '01000000' '01' + bytes.fromhex(prev_txid)[::-1].hex() + '00000000' '00' 'ffffffff'
        '01' + (9_000).to_bytes(8, 'little').hex()
        + f'{len(out_script) // 2:02x}' + out_script + '00000000'
    )


def test_shared_parser_refuses_trailing_bytes_and_overlong_script():
    good = bytes.fromhex(_tx('aa' * 32))
    assert oppushtx._parse_raw_tx(good)['locktime'] == 0
    with pytest.raises(ValueError, match='trailing'):
        oppushtx._parse_raw_tx(good + b'\x00')
    # Output script length 0x10 with only 1 script byte (+ locktime) left.
    overlong = bytes.fromhex(_tx('aa' * 32).replace('0151' + '00000000', '1051' + '00000000'))
    with pytest.raises(ValueError, match='too short'):
        oppushtx._parse_raw_tx(overlong)


def test_one_parser_everywhere():
    assert wallet._parse_raw_tx is oppushtx._parse_raw_tx
    assert local_signer._parse_raw_tx is oppushtx._parse_raw_tx


def test_wallet_decoder_refuses_trailing_bytes():
    with pytest.raises(ValueError, match='trailing'):
        wallet._parse_raw_tx_to_data('00' * 32, _tx('aa' * 32) + '00')


def test_mock_provider_refuses_valid_tx_with_trailing_byte():
    p = MockProvider()
    p.add_utxo('addr', Utxo(txid='bb' * 32, output_index=0, satoshis=10_000, script='51'))
    with pytest.raises(BroadcastRejected, match='not a parseable Bitcoin transaction.*trailing'):
        p.broadcast(_tx('bb' * 32) + '00')
    # Control: the same tx without the trailing byte is accepted.
    assert len(p.broadcast(_tx('bb' * 32))) == 64
