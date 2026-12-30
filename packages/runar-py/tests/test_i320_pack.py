"""#320: pack(n) is the MINIMAL script-number encoding (OP_BIN2NUM OP_SIZE OP_NUM2BIN)
and unpack is OP_BIN2NUM. Expected bytes are hand-written; the compiled script is
run against the same ones in conformance/negatives/i320-pack-minimal-encoding-parity.test.ts.
The `<<` case hands pack a NON-minimal stack value (2 << 8 leaves [0x00]), which
OP_BIN2NUM accepts, so the interpreter's minimal-operand gate must not refuse it.
"""
import json

import pytest

from runar import pack, unpack
from runar.sdk.anf_interpreter import compute_new_state

PACK = json.loads('''{"contractName": "Pack320", "properties": [{"name": "r", "type": "ByteString", "readonly": false}], "methods": [{"name": "m", "isPublic": true, "params": [{"name": "a", "type": "bigint"}, {"name": "b", "type": "bigint"}], "body": [{"name": "x", "value": {"kind": "load_param", "name": "a"}}, {"name": "v", "value": {"kind": "call", "func": "pack", "args": ["x"]}}, {"name": "u", "value": {"kind": "update_prop", "name": "r", "value": "v"}}]}]}''')
SHIFT = json.loads('''{"contractName": "Pack320", "properties": [{"name": "r", "type": "ByteString", "readonly": false}], "methods": [{"name": "m", "isPublic": true, "params": [{"name": "a", "type": "bigint"}, {"name": "b", "type": "bigint"}], "body": [{"name": "x", "value": {"kind": "load_param", "name": "a"}}, {"name": "y", "value": {"kind": "load_param", "name": "b"}}, {"name": "s", "value": {"kind": "bin_op", "op": "<<", "left": "x", "right": "y"}}, {"name": "v", "value": {"kind": "call", "func": "pack", "args": ["s"]}}, {"name": "u", "value": {"kind": "update_prop", "name": "r", "value": "v"}}]}]}''')
UNPACK = json.loads('''{"contractName": "Pack320", "properties": [{"name": "r", "type": "bigint", "readonly": false}], "methods": [{"name": "m", "isPublic": true, "params": [{"name": "a", "type": "ByteString"}, {"name": "b", "type": "bigint"}], "body": [{"name": "x", "value": {"kind": "load_param", "name": "a"}}, {"name": "v", "value": {"kind": "call", "func": "unpack", "args": ["x"]}}, {"name": "u", "value": {"kind": "update_prop", "name": "r", "value": "v"}}]}]}''')


@pytest.mark.parametrize("n,want", [(0, ""), (5, "05"), (-1, "81"), (127, "7f"), (128, "8000"), (-127, "ff"), (-128, "8080"), (255, "ff00"), (256, "0001"), (-32768, "008080"), (1 << 64, "000000000000000001")])
def test_pack_is_the_minimal_encoding(n, want):
    assert pack(n).hex() == want
    assert unpack(pack(n)) == n
    assert compute_new_state(PACK, "m", {"r": "aa"}, {"a": n, "b": 0})["r"] == want
    assert compute_new_state(UNPACK, "m", {"r": 99}, {"a": want, "b": 0})["r"] == n


def test_pack_accepts_a_non_minimal_shift_result():
    assert compute_new_state(SHIFT, "m", {"r": "aa"}, {"a": 2, "b": 8})["r"] == ""
