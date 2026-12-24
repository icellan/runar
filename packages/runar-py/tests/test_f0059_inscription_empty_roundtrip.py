"""F-0059: an inscription envelope with empty data or an empty content type
must parse back.

build_inscription_envelope emits OP_0 (0x00) for an empty field; the reader
only understood 0x01..0x4e, so parse_inscription_envelope returned None and
strip_inscription_envelope left the envelope in the script.

Proves: empty data, empty content type, both empty, and data lengths at each
push-opcode boundary (1, 75, 76, 255, 256, 65535, 65536 bytes) are found,
parsed back and stripped, also when embedded between other opcodes.
Does not prove: 1-byte payloads 0x01..0x10 / 0x81 (F-0060, a separate item);
the 1-byte case here uses 0xff / 0xab. Builder bytes are unchanged.
"""

import pytest

from runar.sdk.ordinals import (
    build_inscription_envelope,
    parse_inscription_envelope,
    strip_inscription_envelope,
)


def _round_trip(content_type: str, data: str) -> None:
    envelope = build_inscription_envelope(content_type, data)
    for script in (envelope, '51' + envelope + '52'):
        got = parse_inscription_envelope(script)
        assert got is not None, (content_type, len(data) // 2)
        assert got.content_type == content_type
        assert got.data == data
    assert strip_inscription_envelope('51' + envelope + '52') == '5152'


def test_empty_data():
    assert build_inscription_envelope('text/plain', '') == '0063036f7264510a746578742f706c61696e000068'
    _round_trip('text/plain', '')


def test_empty_content_type():
    assert build_inscription_envelope('', '0a0b') == '0063036f726451000002' + '0a0b68'
    _round_trip('', '0a0b')


def test_both_empty():
    assert build_inscription_envelope('', '') == '0063036f72645100000068'
    _round_trip('', '')


@pytest.mark.parametrize('n', [1, 75, 76, 255, 256, 65535, 65536])
def test_push_boundaries(n):
    _round_trip('application/octet-stream', 'ff' * n)
    _round_trip('', 'ab' * n)


# F-0059 negative: a push opcode that is not two hex digits is not OP_0.
# int(' 0', 16) and int('+0', 16) are 0; int('zz', 16) and int('0z', 16)
# raise ValueError.
# Proves: an envelope whose content-type or data push byte is non-hex is not
# found or parsed (None) and strip returns the input unchanged, rather than
# parsing as empty fields or raising. Does not prove: non-hex bytes in
# PUSHDATA length fields inside an otherwise valid envelope are rejected.
@pytest.mark.parametrize('script', [
    '0063036f726451zz00zz68',
    '0063036f7264510z000068',
    '0063036f726451 0000068',
    '0063036f726451+0000068',
])
def test_non_hex_push_opcode_does_not_parse(script):
    assert parse_inscription_envelope(script) is None
    assert strip_inscription_envelope(script) == script
