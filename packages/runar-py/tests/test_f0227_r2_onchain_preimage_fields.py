"""F-0227 round 2: in on-chain authoritative mode every preimage read must come
from the bound preimage bytes, or the call must be refused.

Round 1 bound a hex / bytes ``txPreimage`` so ``checkPreimage`` could verify
it. The ``extract*`` reads, the state the script deserializes from the
preimage's scriptCode, and the auto-injected hashOutputs check still answered
from mock constants (or were skipped), so three inputs the compiled script
rejects PASSED (review of 612107261):

* ``Multi.split`` (two ``addOutput``) with hashOutputs = 44 x 32: the injected
  ``hash256(outputs) === extractOutputHash(txPreimage)`` was skipped.
* ``Term.close(x)`` with sighash type 0xc3: ``extractSigHashType`` returned
  the mock 0x41, so the injected ``=== 0x41`` pin held.
* ``LockTx`` (``assert(extractLocktime(txPreimage) === 0n)``) with nLocktime
  500000: ``extractLocktime`` returned the mock 0.

A fourth was found while fixing them: ``Term.close(x)`` whose preimage
scriptCode carries a different state than the caller's ``current_state``. The
script reads ``this.count`` from the preimage, the interpreter from
``current_state``.

What this proves: each of those inputs is now refused; the same contracts
pass when the preimage matches what the script checks (``LockTx`` with
nLocktime 0, ``Term.close`` with type 0x41, and the contract's script with the
caller's state as the scriptCode); each ``extract*`` field is read from the bytes at the offsets the
compiled script uses; and a preimage too short for a field aborts, as
``OP_SPLIT`` does.

What it does not prove: a script-VM run of these spends; a valid stateful
continuation (a method whose outputs must hash to hashOutputs) is refused,
not checked, because the interpreter cannot build the continuation's script
bytes; the other six interpreters (not changed here).
"""

from __future__ import annotations

import hashlib
import json

import pytest

import runar_compiler.compiler as compiler
from runar.sdk.anf_interpreter import (
    AssertionFailureError,
    OnChainCryptoContext,
    execute_on_chain_authoritative,
)
from runar.sdk.contract import RunarContract
from runar.sdk.types import RunarArtifact

HEADER = (
    "import { StatefulSmartContract, SmartContract, assert, checkPreimage, extractLocktime, "
    "extractVersion, extractHashPrevouts, extractHashSequence, extractOutpoint, extractInputIndex, "
    "extractScriptCode, extractAmount, extractSequence, extractOutputHash, extractSigHashType, "
    "SigHashPreimage, ByteString } from 'runar-lang';\n"
)

SOURCES = {
    'Multi': """export class Multi extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public split() { this.addOutput(1000n, this.count + 1n); this.addOutput(1000n, this.count + 2n); }
}""",
    'Term': """export class Term extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public bump() { this.count = this.count + 1n; }
  public close(x: bigint) { assert(x === this.count); }
}""",
    'LockTx': """export class LockTx extends SmartContract {
  constructor() { super(); }
  public unlock(txPreimage: SigHashPreimage) {
    assert(checkPreimage(txPreimage));
    assert(extractLocktime(txPreimage) === 0n);
  }
}""",
    'Fields': """export class Fields extends SmartContract {
  constructor() { super(); }
  public unlock(txPreimage: SigHashPreimage, version: bigint, hp: ByteString, hs: ByteString,
                op: ByteString, idx: bigint, sc: ByteString, amount: bigint, seq: bigint,
                ho: ByteString, lt: bigint, sht: bigint) {
    assert(checkPreimage(txPreimage));
    assert(extractVersion(txPreimage) === version);
    assert(extractHashPrevouts(txPreimage) === hp);
    assert(extractHashSequence(txPreimage) === hs);
    assert(extractOutpoint(txPreimage) === op);
    assert(extractInputIndex(txPreimage) === idx);
    assert(extractScriptCode(txPreimage) === sc);
    assert(extractAmount(txPreimage) === amount);
    assert(extractSequence(txPreimage) === seq);
    assert(extractOutputHash(txPreimage) === ho);
    assert(extractLocktime(txPreimage) === lt);
    assert(extractSigHashType(txPreimage) === sht);
  }
}""",
}

_ANF_CACHE: dict = {}


def _anf(name: str) -> dict:
    if name not in _ANF_CACHE:
        result = compiler.compile_from_source_str_with_result(HEADER + SOURCES[name], f'{name}.runar.ts')
        assert result.anf is not None, [d.message for d in result.diagnostics]
        _ANF_CACHE[name] = compiler._serialize_anf_program(result.anf)
    return _ANF_CACHE[name]


def _artifact(name: str) -> RunarArtifact:
    result = compiler.compile_from_source_str_with_result(HEADER + SOURCES[name], f'{name}.runar.ts')
    return RunarArtifact.from_dict(json.loads(compiler.artifact_to_json(result.artifact)))


def _code(name: str, method: str) -> bytes:
    # The code of the contract from after the OP_CODESEPARATOR of the method.
    artifact = _artifact(name)
    contract = RunarContract(artifact, [5] if artifact.state_fields else [])
    index = [m.name for m in artifact.abi.methods if m.is_public].index(method)
    return bytes.fromhex(contract._get_code_part_hex()[(contract._get_code_sep_index(index) + 1) * 2:])


def _state_script(count: int, name: str = 'Term', method: str = 'close') -> bytes:
    # code OP_RETURN <count as the 8-byte LE sign-magnitude state word>
    return _code(name, method) + b'\x6a' + count.to_bytes(8, 'little')


# Term has a default continuation, so its state ends with the hidden field.
TERM_STATE = {'count': 5, '_spentOutpointHash': '00' * 32}


def _compact_size(n: int) -> bytes:
    return bytes([n]) if n < 0xfd else b'\xfd' + n.to_bytes(2, 'little')


def _preimage(*, script: bytes, amount: int = 10_000, sequence: int = 0xFFFFFFFE,
              hash_outputs: bytes = b'\x00' * 32, locktime: int = 0, sighash_type: int = 0x41) -> bytes:
    """A BIP-143 preimage: the layout the compiled extractors split."""
    return (
        (2).to_bytes(4, 'little')                      # nVersion
        + b'\x11' * 32                                 # hashPrevouts
        + b'\x22' * 32                                 # hashSequence
        + b'\x33' * 32 + (3).to_bytes(4, 'little')     # outpoint (txid, vout 3)
        + _compact_size(len(script)) + script          # scriptCode
        + amount.to_bytes(8, 'little')
        + sequence.to_bytes(4, 'little')
        + hash_outputs
        + locktime.to_bytes(4, 'little')
        + sighash_type.to_bytes(4, 'little')
    )


def _run(name: str, method: str, state: dict, args: dict, preimage: bytes, *, sighash_of: bytes | None = None):
    digest_of = preimage if sighash_of is None else sighash_of
    sighash = hashlib.sha256(hashlib.sha256(digest_of).digest()).digest()
    return execute_on_chain_authoritative(
        _anf(name), method, state, dict(args, txPreimage=preimage.hex()), [5] if state else [],
        OnChainCryptoContext(sighash, _artifact(name)),
    )


# --- the review's three wrong passes, plus the state one -------------------

def test_multi_split_with_foreign_hash_outputs_is_refused():
    with pytest.raises(AssertionFailureError):
        _run('Multi', 'split', {'count': 5}, {'_changePKH': '00' * 20, '_changeAmount': 0},
             _preimage(script=_state_script(5, 'Multi', 'split'), hash_outputs=b'\x44' * 32))


def test_term_close_with_sighash_type_c3_is_refused():
    with pytest.raises(AssertionFailureError):
        _run('Term', 'close', TERM_STATE, {'x': 5}, _preimage(script=_state_script(5) + bytes(32), sighash_type=0xC3))


def test_locktx_with_nonzero_locktime_is_refused():
    with pytest.raises(AssertionFailureError):
        _run('LockTx', 'unlock', {}, {}, _preimage(script=_code('LockTx', 'unlock'), locktime=500_000))


def test_term_close_with_state_other_than_the_preimage_is_refused():
    with pytest.raises(AssertionFailureError):
        _run('Term', 'close', TERM_STATE, {'x': 5}, _preimage(script=_state_script(7) + bytes(32)))


# --- the same contracts pass when the preimage agrees with the script ------

def test_locktx_with_zero_locktime_passes():
    assert _run('LockTx', 'unlock', {}, {}, _preimage(script=_code('LockTx', 'unlock'), locktime=0)) == ({}, [], [])


def test_term_close_with_matching_preimage_passes():
    state, _, _ = _run('Term', 'close', TERM_STATE, {'x': 5}, _preimage(script=_state_script(5) + bytes(32)))
    assert state == TERM_STATE


# --- every extractor reads the bytes at the script's offsets ---------------

def test_each_extractor_reads_the_bound_preimage():
    script = _code('Fields', 'unlock')
    pre = _preimage(script=script, amount=123_456, sequence=0xFFFFFFF0, hash_outputs=b'\x66' * 32,
                    locktime=0xFFFFFFFE, sighash_type=0xC1)
    args = {
        'version': 2, 'hp': '11' * 32, 'hs': '22' * 32, 'op': '33' * 32 + '03000000', 'idx': 3,
        'sc': (_compact_size(len(script)) + script).hex(), 'amount': 123_456, 'seq': 0xFFFFFFF0,
        'ho': '66' * 32, 'lt': 0xFFFFFFFE, 'sht': 0xC1,
    }
    assert _run('Fields', 'unlock', {}, args, pre) == ({}, [], [])
    for field, wrong in [('version', 1), ('hp', '00' * 32), ('op', '33' * 36), ('idx', 0),
                         ('sc', '00'), ('amount', 0), ('seq', 0), ('ho', '00' * 32),
                         ('lt', 0), ('sht', 0x41)]:
        with pytest.raises(AssertionFailureError):
            _run('Fields', 'unlock', {}, dict(args, **{field: wrong}), pre)


def test_preimage_too_short_for_a_field_aborts():
    # 7 bytes: checkPreimage holds (sighash = hash256 of these bytes), but
    # extractLocktime's OP_SPLIT at size-8 is out of range and aborts the
    # script; ValueError is this module's opcode-abort signal.
    with pytest.raises(ValueError):
        _run('LockTx', 'unlock', {}, {}, b'\x00' * 7)
