"""F-1770: a stack lowerer keeps several hand-written copies of the fixed-width
table: the state reader, the pinned state-section length, the two state
writers, and the constructor-slot growth. If one drifts, a contract deploys and
its funds lock. This compiles one contract per fixed-width type and reads the
width each copy put in the script, so a drift in any copy fails here.

Byte patterns, where <n> is the minimal push of n, and rest is the state after `v`:
  reader        OP_SIZE <w+rest> OP_SUB OP_SPLIT OP_NIP <w> OP_SPLIT
  state length  OP_SIZE <1+w+rest> OP_NUMEQUALVERIFY
  writer        <w> OP_NUM2BIN (numeric), or OP_SIZE <w> OP_NUMEQUALVERIFY
  slot growth   OP_DUP <4-byte code-part length> OP_BIN2NUM OP_NUMEQUAL
                OP_VERIFY; the length exceeds the template by the push header
                plus w minus the one-byte placeholder

Does not prove: that the script runs on chain, that other tiers agree (the
conformance suite does that), or anything about the push-data framed types
(ByteString, Sig, SigHashPreimage), which have no fixed width.
"""

from __future__ import annotations

import re

import pytest

from runar_compiler.compiler import compile_from_source_str_with_result

STATE = """import { StatefulSmartContract } from 'runar-lang';
class WidthTie extends StatefulSmartContract {
  v: @T;
  tail: bigint;
  constructor(v: @T, tail: bigint) { super(v, tail); this.v = v; this.tail = tail; }
  public update(next: @T) { this.v = next;@O }
}
"""
SLOT = """import { StatefulSmartContract, assert } from 'runar-lang';
class WidthTieSlot extends StatefulSmartContract {
  readonly k: @T;
  note: ByteString;
  constructor(k: @T, note: ByteString) { super(k, note); this.k = k; this.note = note; }
  public update(next: @T, note: ByteString) { assert(this.k === next); this.note = note; }
}
"""
ADD_OUTPUT = " this.addOutput(1000n, next, this.tail);"

# (type, declared width, is a raw byte type; else a script number)
WIDTHS = [
    ("bigint", 8, False),
    ("RabinSig", 8, False),
    ("RabinPubKey", 8, False),
    ("boolean", 1, False),
    ("PubKey", 33, True),
    ("Addr", 20, True),
    ("Ripemd160", 20, True),
    ("Sha256", 32, True),
    ("Point", 64, True),
    ("P256Point", 64, True),
    ("P384Point", 96, True),
]


def _hex(source: str, typ: str, extra: str = "") -> str:
    r = compile_from_source_str_with_result(
        source.replace("@T", typ).replace("@O", extra), "WidthTie.runar.ts")
    assert r.success, [d.message for d in r.diagnostics]
    return r.artifact.script


def _push(n: int) -> str:
    if n <= 16:
        return f"{0x50 + n:02x}"
    return f"01{n:02x}" if n <= 127 else f"02{n:02x}00"


@pytest.mark.parametrize("extra", ["", ADD_OUTPUT], ids=["continuation", "add-output"])
@pytest.mark.parametrize("typ,width,raw", WIDTHS)
def test_state_reader_length_and_writer_widths(typ: str, width: int, raw: bool, extra: str) -> None:
    # The state after `v` is `tail` and, in the mutate-only contract, the 32-byte _spentOutpointHash.
    rest = 8 if extra else 8 + 32
    script = _hex(STATE, typ, extra)
    w = _push(width)
    # The control has every other occurrence of these patterns and none for `v`.
    # (OP_SIZE 40 .. 32 OP_SPLIT also slices hashOutputs out of the preimage, so a
    # plain `at least one` would miss a drifted Sha256 reader.)
    control = _hex(STATE, "Addr" if typ == "PubKey" else "PubKey", extra)

    def added(needle: str) -> int:
        return script.count(needle) - control.count(needle)

    assert added(f"82{_push(width + rest)}947f77{w}7f") == 1, "reader"
    assert script.count(f"82{_push(1 + width + rest)}9d") == 1, "state length"
    if raw:
        # One check at method entry, one in the writer.
        assert added(f"82{w}9d") == 2, "writer"
    else:
        assert added(f"{w}80") == 1, "writer"


@pytest.mark.parametrize("typ,width,raw", WIDTHS)
def test_constructor_slot_growth(typ: str, width: int, raw: bool) -> None:
    script = _hex(SLOT, typ)
    pin = re.search("7604(.{8})819c69", script)
    assert pin is not None
    growth = int.from_bytes(bytes.fromhex(pin.group(1)), "little") - len(script) // 2
    assert growth == ((1 if width <= 75 else 2) + width - 1 if raw else 0)
