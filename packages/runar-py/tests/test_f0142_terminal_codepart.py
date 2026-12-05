"""F-0142 (AG-BUG-045, Python half): a TERMINAL stateful method on a
VARIABLE-LENGTH-STATE contract must push ``_codePart`` in its unlocking script
(issue #100: the method's ABI carries ``usesCodePart: true`` because every
mutable-property read is gated on ``_codePart`` when any state field has a
push-data length prefix).

``_prepare_terminal`` built the stateful terminal unlock with
``_build_stateful_prefix('', False)``, so ``PreparedCall.tx_hex`` -- the tx an
external signer or fee planner inspects -- had no ``_codePart`` push and was
~1.5 KB smaller than the tx that is actually broadcast. ``finalize_call``
already rebuilt input 0 with ``prepared.method_uses_code_part``, so the
BROADCAST tx was correct; the prepared tx was not the tx it describes. The TS
SDK (``prepareCall`` terminal path, ``buildStatefulPrefix('', methodUsesCodePart)``)
is the reference.

Vector ``testdata/f0142-varvault-terminal.json`` was produced by the real TS
compiler + runar-sdk (not hand-written), from this contract::

    class VarVault extends StatefulSmartContract {
      data: ByteString;
      readonly owner: PubKey;
      constructor(data: ByteString, owner: PubKey) { super(data, owner); ... }
      public post(d: ByteString, sig: Sig) { assert(checkSig(sig, this.owner)); this.data = d; }
      public burn(sig: Sig) { assert(len(this.data) == 3n); assert(checkSig(sig, this.owner)); }
    }

deployed as ``new RunarContract(artifact, ['aabbcc', pub])`` with key 0x..01,
restored via ``RunarContract.fromUtxo`` at outpoint ``11*32:0`` / 10_000 sats,
then ``prepareCall('burn', [null], {terminalOutputs: [P2PKH(pub) 9_000]})``
(-> ``preparedTxHex``, ``sighash``) and ``call(...)`` on a validating TS
MockProvider (@bsv/sdk ``Spend``), which accepted it (-> ``broadcastTxHex``).

Proves: Python ``prepare_call`` for a terminal var-length-state method yields
the same tx bytes (including the ``_codePart`` push) and the same sighash as the
TS reference. When bsv-sdk >= 2.5.0 is installed it also proves the broadcast tx
matches the TS one and passes the validating MockProvider's script check.

Does not prove: on-chain acceptance by a node. The broadcast comparison is
skipped when bsv-sdk < 2.5.0 (no usable Script VM). Funding-input signing on
the terminal path is covered by test_f0071_terminal_funding_utxos_signed.py.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from runar.sdk.contract import RunarContract
from runar.sdk.deployment import build_p2pkh_script
from runar.sdk.local_signer import LocalSigner
from runar.sdk.provider import MockProvider, _bsv_sdk_version
from runar.sdk.types import CallOptions, RunarArtifact, TerminalOutput, Utxo

VECTOR = json.loads(
    (Path(__file__).parent / 'testdata' / 'f0142-varvault-terminal.json').read_text()
)


def _script_vm_usable() -> bool:
    m = re.match(r'(\d+)\.(\d+)\.(\d+)', _bsv_sdk_version() or '')
    return m is not None and tuple(int(x) for x in m.groups()) >= (2, 5, 0)


def _setup():
    artifact = RunarArtifact.from_dict(VECTOR['artifact'])
    burn = next(m for m in artifact.abi.methods if m.name == 'burn')
    assert burn.uses_code_part is True and burn.is_terminal is True
    signer = LocalSigner('00' * 31 + '01')
    pub = signer.get_public_key()
    assert pub == VECTOR['pub']
    lock = RunarContract(artifact, ['aabbcc', pub]).get_locking_script()
    assert lock == VECTOR['lock']
    utxo = Utxo(txid='11' * 32, output_index=0, satoshis=10_000, script=lock)
    provider = MockProvider('testnet')
    provider.add_contract_utxo('x', utxo)
    contract = RunarContract.from_utxo(artifact, utxo)
    contract.connect(provider, signer)
    opts = CallOptions(terminal_outputs=[
        TerminalOutput(script_hex=build_p2pkh_script(pub), satoshis=9_000),
    ])
    return contract, provider, signer, opts


def test_terminal_prepare_pushes_code_part_like_ts():
    contract, provider, signer, opts = _setup()
    prepared = contract.prepare_call('burn', [None], provider, signer, opts)
    code_part_push_len = len(VECTOR['preparedTxHex']) // 2 - len(prepared.tx_hex) // 2
    assert prepared.tx_hex == VECTOR['preparedTxHex'], (
        f'prepared tx differs from the TS reference ({len(prepared.tx_hex) // 2} vs '
        f'{len(VECTOR["preparedTxHex"]) // 2} bytes, delta {code_part_push_len}): '
        'the terminal unlock is missing the _codePart push'
    )
    assert prepared.sighash == VECTOR['sighash']


@pytest.mark.skipif(not _script_vm_usable(), reason='bsv-sdk >= 2.5.0 required to validate broadcasts')
def test_terminal_broadcast_matches_ts_and_validates():
    contract, provider, signer, opts = _setup()
    contract.call('burn', [None], provider, signer, opts)
    broadcast = provider.get_broadcasted_txs()
    assert broadcast == [VECTOR['broadcastTxHex']]
