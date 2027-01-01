"""F-0227 (AG-BUG-053): execute_on_chain_authoritative must bind a hex / bytes
``txPreimage`` argument.

Before the fix ``_run_method`` treated ``txPreimage`` as an implicit param and
bound it only when the caller passed an INTEGER (the F-024 input-amount
stand-in). A real preimage, passed as hex or bytes, was skipped, so
``checkPreimage(txPreimage)`` saw ``None`` and on-chain mode refused a call
whose preimage hashes to the supplied sighash: the mode that claims to verify
``hash256(preimage) == sighash`` never looked at the preimage.

The ANF below is the TS compiler's output (``runar compile --ir``, constant
folding off, sourceLoc dropped) for::

    class Pre extends SmartContract {
      constructor() { super(); }
      public unlock(txPreimage: SigHashPreimage) { assert(checkPreimage(txPreimage)); }
    }

What this proves: in on-chain mode a preimage given as hex, bytes or
bytearray passes when ``hash256(preimage)`` equals the sighash and its
scriptCode is the contract's script, and a
different preimage, or none, raises AssertionFailureError; an integer
``txPreimage`` (F-024) still does not satisfy checkPreimage.

What it does not prove: the stateful auto-injected prologue end to end (its
other ``extract*`` reads are still mocked), or the other six interpreters,
which skip a non-integer ``txPreimage`` the same way (see the F-0227 report).
"""

from __future__ import annotations

import hashlib

import pytest

from runar.sdk.anf_interpreter import (
    AssertionFailureError,
    OnChainCryptoContext,
    execute_on_chain_authoritative,
)
from runar.sdk.types import Abi, AbiMethod, AbiParam, RunarArtifact

ANF = {
    'contractName': 'Pre',
    'properties': [],
    'methods': [
        {
            'name': 'constructor',
            'params': [],
            'body': [{'name': 't0', 'value': {'kind': 'call', 'func': 'super', 'args': []}}],
            'isPublic': False,
        },
        {
            'name': 'unlock',
            'params': [{'name': 'txPreimage', 'type': 'SigHashPreimage'}],
            'body': [
                {'name': 't0', 'value': {'kind': 'load_param', 'name': 'txPreimage'}},
                {'name': 't1', 'value': {'kind': 'check_preimage', 'preimage': 't0'}},
                {'name': 't2', 'value': {'kind': 'assert', 'value': 't1'}},
            ],
            'isPublic': True,
        },
    ],
    'parentClass': 'SmartContract',
}

# The interpreter compares the scriptCode with this script, whatever it is.
ARTIFACT = RunarArtifact(
    contract_name='Pre', script='51',
    abi=Abi(constructor_params=[], methods=[
        AbiMethod(name='unlock', params=[AbiParam(name='txPreimage', type='SigHashPreimage')], is_public=True),
    ]),
)
PREIMAGE = bytes(range(104)) + b'\x01\x51' + bytes(48) + b'\x41\x00\x00\x00'
SIGHASH = hashlib.sha256(hashlib.sha256(PREIMAGE).digest()).digest()


def _run(args: dict):
    return execute_on_chain_authoritative(ANF, 'unlock', {}, args, [], OnChainCryptoContext(SIGHASH, ARTIFACT))


@pytest.mark.parametrize('preimage', [PREIMAGE.hex(), PREIMAGE, bytearray(PREIMAGE)],
                         ids=['hex', 'bytes', 'bytearray'])
def test_matching_preimage_passes(preimage):
    assert _run({'txPreimage': preimage}) == ({}, [], [])


@pytest.mark.parametrize('args', [
    {'txPreimage': ('aa' * 40)},
    {'txPreimage': bytes(40)},
    {'txPreimage': PREIMAGE.hex()[:-2]},
    {'txPreimage': 1000},
    {},
], ids=['other-hex', 'other-bytes', 'truncated', 'integer-amount', 'absent'])
def test_non_matching_preimage_is_refused(args):
    with pytest.raises(AssertionFailureError):
        _run(args)
