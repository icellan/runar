"""F-0060: a 1-byte inscription field is built as `01 <byte>` in all seven SDKs
and read back in that form and as OP_1..OP_16 / OP_1NEGATE.

The Go, Java and Zig builders used to write a 1-byte value in
{0x01..0x10, 0x81} with the MINIMALDATA opcode (0x51..0x60 / 0x4f). Envelopes
with that form stay readable.

Proves: for each of the 17 values, an envelope whose data field or content
type field is the OP_N opcode parses to exactly what the direct-push form
parses to and is stripped cleanly; OP_RESERVED (0x50) and OP_NOP (0x61) are
still not pushes; every 1-byte value 0x00..0xff this tier builds round-trips;
the builder writes `01 <byte>` for each of the 17 values. Does not prove: the
other six SDKs (each asserts the same bytes). from_utxo is not exercised here (it
keeps the chain script verbatim and calls the same parser; the TS and Go tests
cover that path).
"""

import pytest

from runar.sdk.ordinals import (
    build_inscription_envelope,
    parse_inscription_envelope,
    strip_inscription_envelope,
)

HEAD = '0063036f726451'  # OP_FALSE OP_IF PUSH3 "ord" OP_1
CT = '0a746578742f706c61696e'  # PUSH10 "text/plain"
DATA = '026869'  # PUSH2 "hi"

OPN = [(f'{0x50 + n:02x}', f'{n:02x}') for n in range(1, 17)] + [('4f', '81')]


@pytest.mark.parametrize('op,b', OPN)
def test_opn_data_field(op, b):
    opn = HEAD + CT + '00' + op + '68'
    direct = HEAD + CT + '00' + '01' + b + '68'
    for s in (direct, opn):
        got = parse_inscription_envelope(s)
        assert got is not None, s
        assert (got.content_type, got.data) == ('text/plain', b)
    assert strip_inscription_envelope('51' + opn + '52') == '5152'


@pytest.mark.parametrize('op,b', OPN)
def test_opn_content_type_field(op, b):
    opn = HEAD + op + '00' + DATA + '68'
    assert strip_inscription_envelope('51' + opn + '52') == '5152'
    if b == '81':
        # A lone 0x81 is not UTF-8. parse_inscription_envelope raises
        # UnicodeDecodeError for the direct-push form too (pre-existing,
        # outside F-0060); the OP_1NEGATE form must behave the same.
        for s in (HEAD + '01' + b + '00' + DATA + '68', opn):
            with pytest.raises(UnicodeDecodeError):
                parse_inscription_envelope(s)
        return
    want = parse_inscription_envelope(HEAD + '01' + b + '00' + DATA + '68')
    assert want is not None
    assert parse_inscription_envelope(opn) == want


@pytest.mark.parametrize('op', ['50', '61'])
def test_neighbours_are_not_pushes(op):
    for s in (HEAD + CT + '00' + op + '68', HEAD + op + '00' + DATA + '68'):
        assert parse_inscription_envelope(s) is None
        assert strip_inscription_envelope(s) == s


def test_every_one_byte_value_round_trips():
    for i in range(256):
        b = f'{i:02x}'
        got = parse_inscription_envelope(build_inscription_envelope('text/plain', b))
        assert got is not None, b
        assert (got.content_type, got.data) == ('text/plain', b)


@pytest.mark.parametrize('b', [b for _, b in OPN])
def test_builder_pushes_the_byte(b):
    assert build_inscription_envelope('text/plain', b) == HEAD + CT + '00' + '01' + b + '68'
    if b != '81':  # 0x81 is not a UTF-8 string, so not a content type
        assert build_inscription_envelope(chr(int(b, 16)), '6869') == HEAD + '01' + b + '00' + DATA + '68'
