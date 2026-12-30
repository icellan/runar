"""F-0199: native operators in a contract method follow Script, not Python.

The table packages/runar-zig/src/fixtures/f0199-native-operators-onchain.json
was derived on @bsv/sdk Spend and cross-checked on go-sdk.

Proves: for every row, chained ones included, a contract method that spells the
operators natively gets the script's value or raises where the script fails;
the same holds for literal operands, augmented assignment and byte strings; a
contract whose source Python cannot read is refused when it uses them.
Does not prove: operands outside the table, or operators in code that is not a
method of a Runar contract class (test code keeps Python's operators).
"""

import json
import re
from pathlib import Path

import pytest

import runar
from runar import (
    SmartContract, StatefulSmartContract, Bigint, ByteString, public,
    num2bin, safediv, safemod, divmod_,
)

ROWS = json.loads(
    (Path(__file__).parents[2] / 'runar-zig/src/fixtures/f0199-native-operators-onchain.json')
    .read_text())['rows']

INT = re.compile(r'-?[0-9]+$')


class Ops(SmartContract):
    @public
    def shl(self, a: Bigint, b: Bigint): return a << b
    @public
    def shr(self, a: Bigint, b: Bigint): return a >> b
    def and_(self, a: Bigint, b: Bigint): return a & b
    def or_(self, a: Bigint, b: Bigint): return a | b
    def xor(self, a: Bigint, b: Bigint): return a ^ b
    def not_(self, a: Bigint): return ~a
    def neg(self, a: Bigint): return -a
    def add(self, a: Bigint, b: Bigint): return a + b
    def sub(self, a: Bigint, b: Bigint): return a - b
    def mul(self, a: Bigint, b: Bigint): return a * b
    def div(self, a: Bigint, b: Bigint): return a // b
    def mod(self, a: Bigint, b: Bigint): return a % b
    def eq(self, a: Bigint, b: Bigint): return a == b
    def ne(self, a: Bigint, b: Bigint): return a != b
    def lt(self, a: Bigint, b: Bigint): return a < b
    def le(self, a: Bigint, b: Bigint): return a <= b
    def gt(self, a: Bigint, b: Bigint): return a > b
    def ge(self, a: Bigint, b: Bigint): return a >= b
    def abs(self, a: Bigint): return runar.abs(a)
    def safediv(self, a: Bigint, b: Bigint): return safediv(a, b)
    def safemod(self, a: Bigint, b: Bigint): return safemod(a, b)
    def divmod(self, a: Bigint, b: Bigint): return divmod_(a, b)
    def num2bin(self, a: Bigint, b: Bigint): return num2bin(a, b)

    def slash(self, a: Bigint, b: Bigint): return a / b
    def power(self, a: Bigint, b: Bigint): return a ** b
    def literals(self): return 5 & 256
    def literal_floor(self): return -7 // 2

    def augmented(self, a: Bigint, b: Bigint):
        a <<= b
        a >>= b
        a >>= b
        a |= 256
        return a

    def augmented_floor(self, a: Bigint, b: Bigint):
        q, r = a, a
        q //= b
        r %= b
        return q, r

    def nested(self, a: Bigint):
        def inner(x): return x >> 1
        return inner(a)

    def mask_byte(self, data: ByteString, i: Bigint): return data[i] & 0x0f
    def index_shifted(self, data: ByteString, i: Bigint): return data[i >> 1]


UNARY = {'not', 'neg', 'abs'}
METHOD = {'and': 'and_', 'or': 'or_', 'not': 'not_'}


def _run(rpn):
    c, stack = Ops(), []
    for t in rpn:
        if INT.match(t):
            stack.append(int(t))
            continue
        n = 1 if t in UNARY else 2
        args = stack[-n:]
        del stack[-n:]
        stack.append(getattr(c, METHOD.get(t, t))(*args))
    return stack.pop()


def _abort(f):
    try:
        return f()
    except (ValueError, ZeroDivisionError):
        return 'abort'


@pytest.mark.parametrize('row', ROWS, ids=lambda r: ' '.join(r['rpn']))
def test_row_matches_the_script(row):
    got = _abort(lambda: _run(row['rpn']))
    if row['bytes'] == 'abort':
        assert got == 'abort'
    elif 'num' not in row:
        assert got.hex() == row['bytes']
    else:
        # A value the script cannot read as a number must not compare or
        # convert here either.
        num = _abort(lambda: str(int(got + 0)))
        assert num == row['num']
        if num == 'abort':
            assert got.script_bytes.hex() == row['bytes']
            for read in (lambda: got == 0, lambda: got < 1, lambda: bool(got),
                         lambda: int(got), lambda: b'ab'[got], lambda: 5 - got):
                with pytest.raises(ValueError, match='non-minimally encoded'):
                    read()


def test_slash_and_power_follow_the_parser_mapping():
    assert Ops().slash(-7, 2) == -3
    assert Ops().power(2, 10) == 1024
    with pytest.raises(ValueError):
        Ops().power(1, 33)


def test_literal_operands_are_not_folded_by_python():
    with pytest.raises(ValueError, match='OP_AND'):
        Ops().literals()
    assert Ops().literal_floor() == -3


def test_augmented_assignment_and_nested_functions():
    # ff00 -> fe00 -> 7f00 -> 3f80, a number again; the second >>= read a
    # raw value. 3f80 | 0001 = 3f81.
    assert Ops().augmented(255, 1) == -0x13f
    assert Ops().augmented_floor(-7, 2) == (-3, -1)
    with pytest.raises(ValueError, match='non-minimally encoded'):
        Ops().nested(1) + 0
    with pytest.raises(TypeError):
        Ops().nested(1) & True


def test_byte_strings():
    assert Ops().mask_byte(b'\x7f', 0) == 0x0f
    with pytest.raises(ValueError, match='non-minimally encoded'):
        Ops().index_shifted(b'\x01\x02', 1)

    class BytesOps(SmartContract):
        def both(self, a: ByteString, b: ByteString):
            return a & b, a | b, a ^ b, ~a

    assert BytesOps().both(b'\x0f\x01', b'\x3c\x00') == (
        b'\x0c\x00', b'\x3f\x01', b'\x33\x01', b'\xf0\xfe')
    with pytest.raises(ValueError, match='same length'):
        BytesOps().both(b'\x0f', b'\x3c\x00')


def test_state_keeps_the_raw_bytes_between_operators():
    class Counter(StatefulSmartContract):
        count: Bigint

        def __init__(self, count: Bigint):
            super().__init__(count)
            self.count = count

        @public
        def halve(self): self.count >>= 1

        @public
        def restore(self): self.count = self.count | 5

    c = Counter(1)
    c.halve()
    assert num2bin(c.count, 8) == bytes(8)  # what the state continuation writes
    c.restore()
    assert c.count == 5


def test_test_code_keeps_python_operators():
    assert (255 << 1, 5 & 256, -7 // 2) == (510, 0, -4)


def test_a_contract_without_readable_source_is_refused():
    src = ('from runar import SmartContract\n'
           'class Hidden(SmartContract):\n'
           '    def f(self, a): return a {} 1\n')
    exec(compile(src.format('+'), '<no-such-file>', 'exec'), {})
    with pytest.raises(RuntimeError, match='source'):
        exec(compile(src.format('>>'), '<no-such-file>', 'exec'), {})
