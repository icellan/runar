"""F-1420: ``data[i]`` on a ByteString in a contract method is the unsigned value
of one byte, and raises where the script fails.

Python's ``bytes`` index already is an unsigned int, but ``data[-1]`` is the last
byte in Python and a failed OP_SPLIT on chain. The SDK's ANF interpreter, where
the same read used to evaluate to None, is held to the same vectors.

Does not prove: the compiled script, see
conformance/negatives/f1420-bytestring-index-parity.test.ts.
"""

import pytest

from runar.sdk.anf_interpreter import _eval_call
from runar import Bigint, ByteString, FixedArray, SmartContract, StatefulSmartContract, assert_, public


class Bytes(StatefulSmartContract):
    cells: FixedArray[Bigint, 2]

    def __init__(self, cells):
        super().__init__(cells)
        self.cells = cells

    def at(self, data: ByteString, i: Bigint) -> Bigint:
        return data[i]

    def at_raw(self, data: ByteString) -> Bigint:
        return data[1 >> 1]

    def nested(self, data: ByteString) -> Bigint:
        return data[self.cells[0]]

    @public
    def store(self, i: Bigint, v: Bigint):
        self.cells[i] = v
        self.cells[i] += 1


class Guard(SmartContract):
    @public
    def verify(self, data: ByteString):
        assert_(data[0] < 100)


DATA = bytes.fromhex('007f80ff')


def test_the_byte_is_unsigned():
    c = Bytes([1, 3])
    assert [c.at(DATA, i) for i in range(4)] == [0, 127, 128, 255]
    assert c.nested(DATA) == 127


@pytest.mark.parametrize('data,i', [(DATA, 4), (DATA, 5), (DATA, -1), (DATA, 2**32), (b'', 0)])
def test_an_index_without_a_byte_raises(data, i):
    with pytest.raises(ValueError, match=f'index {i} is outside a ByteString of {len(data)} bytes'):
        Bytes([1, 3]).at(data, i)
    with pytest.raises(ValueError, match=f'index {i} is outside a ByteString of {len(data)} bytes'):
        _eval_call('__array_access', [data.hex(), i])


def test_the_interpreter_reads_the_byte_unsigned():
    assert [_eval_call('__array_access', [DATA.hex(), i]) for i in range(4)] == [0, 127, 128, 255]


def test_a_raw_number_is_no_index():
    with pytest.raises(ValueError, match='non-minimally encoded script number'):
        Bytes([1, 3]).at_raw(DATA)


def test_a_guard_on_a_high_byte_fails():
    Guard().verify(b'\x63')
    with pytest.raises(AssertionError):
        Guard().verify(b'\xc8')


def test_a_fixed_array_keeps_its_elements():
    c = Bytes([1, 3])
    c.store(1, 5)
    assert c.cells == [1, 6]
