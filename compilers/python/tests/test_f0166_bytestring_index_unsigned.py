"""F-0166 (CL-BUG-038): ByteString indexing ``data[i]`` must read the byte
UNSIGNED (0..255) on chain, the way the source and TestContract read it.

A bare OP_BIN2NUM decodes the one-byte string sign-magnitude, so 0x80 read as
-0 and 0x81..0xff as -1..-127: ``assert(data[0n] < 100n)`` ACCEPTED data = ff.
The fix pads ``<00> OP_CAT`` before OP_BIN2NUM.

What this proves: the Python tier's compiled bytes, executed on the bsv-sdk
``Spend`` interpreter, reject the high-bit bytes the source rejects, read 0xff
as 255 (not -127) at a non-zero index, and keep the low-byte controls; and the
locking script is byte-identical to the TS, Go and Rust pins
(packages/runar-testing/src/__tests__/f0166-bytestring-index-unsigned-vm.test.ts).
What it does not prove: anything about Ruby, Zig or Java (they refuse the
construct), nor an explicit ``bigint`` type for ``data[i]`` in the typechecker.

``bsv`` (bsv-sdk) is imported inside ``_spend``, not ``importorskip``-ed: the
CI ``python-compiler`` job installs it, and a missing engine must FAIL the
execution tests rather than let them vanish, while the hex pin and the rest of
the module still collect on a machine without the optional package.
"""

from __future__ import annotations

import pytest

from runar_compiler.compiler import compile_from_source_str_with_result as _compile

GUARD_SRC = """import { SmartContract, assert, ByteString } from 'runar-lang';

export class ByteIdx extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public check(data: ByteString): void {
    const v: bigint = data[0n];
    assert(v < 100n);
  }
}
"""

EQ_SRC = """import { SmartContract, assert, ByteString } from 'runar-lang';

export class ByteIdxEq extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public check(data: ByteString, want: bigint): void {
    const v: bigint = data[1n];
    assert(v === want);
  }
}
"""

# OP_0 OP_SPLIT OP_NIP OP_1 OP_SPLIT OP_DROP <00> OP_CAT OP_BIN2NUM <100>
# OP_LESSTHAN. Before F-0166: 007f77517f758101649f.
GUARD_HEX = "007f77517f7501007e8101649f"


def _script_hex(src: str) -> str:
    r = _compile(src, "ByteIdx.runar.ts")
    assert r.script_hex, f"compile failed: {r.diagnostics}"
    return r.script_hex


def _push(item: bytes) -> bytes:
    """Minimal push of a short item; the empty item is OP_0."""
    return b"\x00" if not item else bytes([len(item)]) + item


def _spend(lock_hex: str, pushes: list[str]) -> bool:
    from bsv.script.script import Script
    from bsv.script.spend import Spend

    unlock = b"".join(_push(bytes.fromhex(p)) for p in pushes)
    spend = Spend({
        "sourceTXID": "00" * 32,
        "sourceOutputIndex": 0,
        "sourceSatoshis": 0,
        "lockingScript": Script(bytes.fromhex(lock_hex)),
        "transactionVersion": 1,
        "otherInputs": [],
        "outputs": [],
        "inputIndex": 0,
        "unlockingScript": Script(unlock),
        "inputSequence": 0xFFFFFFFF,
        "lockTime": 0,
    })
    try:
        return bool(spend.validate())
    except Exception:  # noqa: BLE001 - any engine error is a rejection
        return False


def test_f0166_pinned_hex_matches_ts_go_rust() -> None:
    assert _script_hex(GUARD_SRC) == GUARD_HEX


@pytest.mark.parametrize(
    "data,accepts",
    [
        ("ff00", False),  # the attack: read -127 < 100 before the fix
        ("c800", False),  # 200
        ("8000", False),  # 128 (read -0 before)
        ("0000", True),
        ("0500", True),
        ("6300", True),  # 99
        ("6400", False),  # 100
        ("7f00", False),  # 127
    ],
)
def test_f0166_guard_reads_byte_unsigned(data: str, accepts: bool) -> None:
    assert _spend(_script_hex(GUARD_SRC), [data]) is accepts


@pytest.mark.parametrize(
    "data,want,accepts",
    [
        ("aaffbb", "ff00", True),  # 255
        ("aaffbb", "ff", False),  # -127, the old decode
        ("aa80bb", "8000", True),  # 128
        ("aa80bb", "", False),  # 0; old: -0 == 0
        ("aac8bb", "c800", True),  # 200
        ("aa7fbb", "7f", True),  # 127
        ("aa00bb", "", True),  # 0
    ],
)
def test_f0166_value_at_nonzero_index(data: str, want: str, accepts: bool) -> None:
    assert _spend(_script_hex(EQ_SRC), [data, want]) is accepts
