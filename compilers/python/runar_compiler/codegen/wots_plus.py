"""verifyWOTSPlus: RFC 8391 WOTS+ (WOTSP-SHA2_256) verification with the
XMSS L-tree, for the Runar Python stack lowerer.

Op-for-op port of the TS reference
``packages/runar-compiler/src/passes/wots-plus-codegen.ts`` -- see that file
for the scheme, the stack layout and the size notes.

Stack on entry: [..., msg(32), sig(2144), pubkey(104)] (pubkey on top),
pubkey = pubSeed(32) || otsAddress(20) || ltreeAddress(20) || leaf(32).
Stack on exit:  [..., bool].
"""

from __future__ import annotations

from typing import Callable

N = 32
LEN = 67
LEN1 = 64
SIG_BYTES = LEN * N  # 2144
ADDRESS_BYTES = 20


def _op(code: str):
    from runar_compiler.codegen.stack import StackOp
    return StackOp(op="opcode", code=code)


def _int(n: int):
    from runar_compiler.codegen.stack import StackOp, big_int_push
    return StackOp(op="push", value=big_int_push(n))


def _bytes(b: bytes):
    from runar_compiler.codegen.stack import StackOp, PushValue
    return StackOp(op="push", value=PushValue(kind="bytes", bytes_val=b))


def _swap():
    from runar_compiler.codegen.stack import StackOp
    return StackOp(op="swap")


def _drop():
    from runar_compiler.codegen.stack import StackOp
    return StackOp(op="drop")


def _be4(x: int) -> bytes:
    return x.to_bytes(4, "big")


def _emit_chain(e: Callable, chain_index: int) -> None:
    """One WOTS+ chain. Entry: Z P sig csum endpts digit; exit: Z P sigRest csum' endpts'."""
    from runar_compiler.codegen.stack import StackOp
    for o in (_op("OP_DUP"), _int(15), _swap(), _op("OP_SUB"), _op("OP_TOALTSTACK"),
              _swap(), _op("OP_TOALTSTACK"),
              _swap(), _op("OP_TOALTSTACK"),
              _swap(), _int(N), _op("OP_SPLIT"), _op("OP_TOALTSTACK"),
              _int(2), _op("OP_PICK"), _bytes(_be4(chain_index)), _op("OP_CAT"), _swap()):
        e(o)
    for step in range(15):
        e(_int(2))
        e(_op("OP_PICK"))
        if step == 0:
            e(_op("OP_NOT"))
        else:
            e(_int(step))
            e(_op("OP_LESSTHANOREQUAL"))
        e(StackOp(op="if", then=[
            _op("OP_OVER"), _bytes(_be4(step) + b"\x00\x00\x00"), _op("OP_CAT"),
            _op("OP_DUP"), _bytes(b"\x00"), _op("OP_CAT"), _op("OP_SHA256"),
            _swap(), _bytes(b"\x01"), _op("OP_CAT"), _op("OP_SHA256"),
            _op("OP_ROT"), _op("OP_XOR"), _op("OP_CAT"),
            _int(4), _op("OP_PICK"), _swap(), _op("OP_CAT"), _op("OP_SHA256"),
        ]))
    e(_op("OP_NIP"))
    e(_op("OP_NIP"))
    for _ in range(4):
        e(_op("OP_FROMALTSTACK"))
    for o in (_op("OP_ROT"), _op("OP_ADD"), _swap(), _int(3), _op("OP_ROLL"), _op("OP_CAT")):
        e(o)


def _emit_ltree(e: Callable) -> None:
    """XMSS L-tree over the 67 chain ends. Entry: PL "" buf; exit: PL "" root."""
    length = LEN
    height = 0
    while length > 1:
        for index in range(length // 2):
            for o in (_int(64), _op("OP_SPLIT"), _op("OP_TOALTSTACK"),
                      _int(2), _op("OP_PICK"), _bytes(_be4(height) + _be4(index) + b"\x00\x00\x00"), _op("OP_CAT"),
                      _op("OP_DUP"), _bytes(b"\x01"), _op("OP_CAT"), _op("OP_SHA256"),
                      _swap(), _op("OP_DUP"), _bytes(b"\x02"), _op("OP_CAT"), _op("OP_SHA256"),
                      _swap(), _bytes(b"\x00"), _op("OP_CAT"), _op("OP_SHA256"),
                      _op("OP_TOALTSTACK"),
                      _op("OP_CAT"), _op("OP_XOR"),
                      _op("OP_FROMALTSTACK"), _swap(), _op("OP_CAT"),
                      _int(0), _int(31), _op("OP_NUM2BIN"), _int(1), _op("OP_CAT"),
                      _swap(), _op("OP_CAT"), _op("OP_SHA256"),
                      _op("OP_CAT"), _op("OP_FROMALTSTACK")):
                e(o)
        e(_op("OP_CAT") if length % 2 == 1 else _drop())
        e(_op("OP_0"))
        e(_swap())
        length = (length + 1) // 2
        height += 1


def emit_verify_wots_plus(e: Callable) -> None:
    """verifyWOTSPlus(msg, sig, pubkey) -> bool."""
    # No pubkey gate: the bytes after offset 72 are the leaf, compared at the
    # end against a 32-byte root, so any other length already fails.
    for o in (_op("OP_ROT"), _op("OP_SIZE"), _int(N), _op("OP_EQUALVERIFY"),
              _op("OP_ROT"), _op("OP_ROT"),
              _int(N), _op("OP_SPLIT"),
              _int(ADDRESS_BYTES), _op("OP_SPLIT"),
              _int(ADDRESS_BYTES), _op("OP_SPLIT"),
              _op("OP_TOALTSTACK"),
              _int(0), _int(32), _op("OP_NUM2BIN"), _int(3), _op("OP_ROLL"),
              _int(0), _int(31), _op("OP_NUM2BIN"), _int(3), _op("OP_CAT"),
              _swap(), _op("OP_CAT"),
              _op("OP_ROT"), _op("OP_OVER"), _swap(), _op("OP_CAT"), _op("OP_TOALTSTACK"),
              _op("OP_ROT"), _op("OP_CAT"),
              _op("OP_2SWAP"),
              _op("OP_SIZE"), _int(SIG_BYTES), _op("OP_EQUALVERIFY"),
              _int(0), _op("OP_0"), _int(3), _op("OP_ROLL")):
        e(o)
    for b in range(N):
        last = b == N - 1
        if not last:
            for o in (_int(1), _op("OP_SPLIT"), _swap()):
                e(o)
        for o in (_int(0), _int(1), _op("OP_NUM2BIN"), _op("OP_CAT"), _op("OP_BIN2NUM"),
                  _op("OP_DUP"), _int(16), _op("OP_DIV"), _swap(), _int(16), _op("OP_MOD")):
            e(o)
        if not last:
            for o in (_op("OP_TOALTSTACK"), _swap(), _op("OP_TOALTSTACK")):
                e(o)
        else:
            e(_op("OP_TOALTSTACK"))
        _emit_chain(e, 2 * b)
        if not last:
            for o in (_op("OP_FROMALTSTACK"), _op("OP_FROMALTSTACK"), _swap(), _op("OP_TOALTSTACK")):
                e(o)
        else:
            e(_op("OP_FROMALTSTACK"))
        _emit_chain(e, 2 * b + 1)
        if not last:
            e(_op("OP_FROMALTSTACK"))

    for o in (_swap(),
              _op("OP_DUP"), _int(16), _op("OP_MOD"), _op("OP_TOALTSTACK"),
              _op("OP_DUP"), _int(16), _op("OP_DIV"), _int(16), _op("OP_MOD"), _op("OP_TOALTSTACK"),
              _int(256), _op("OP_DIV"), _int(16), _op("OP_MOD"), _op("OP_TOALTSTACK")):
        e(o)
    for c in range(3):
        for o in (_op("OP_TOALTSTACK"), _int(0), _op("OP_FROMALTSTACK"), _op("OP_FROMALTSTACK")):
            e(o)
        _emit_chain(e, LEN1 + c)
        e(_swap())
        e(_drop())
    for o in (_swap(), _drop(), _op("OP_ROT"), _op("OP_ROT"), _op("OP_2DROP"),
              _op("OP_FROMALTSTACK"), _swap(), _op("OP_0"), _swap()):
        e(o)
    _emit_ltree(e)
    for o in (_op("OP_FROMALTSTACK"), _op("OP_EQUAL"), _op("OP_NIP"), _op("OP_NIP")):
        e(o)
