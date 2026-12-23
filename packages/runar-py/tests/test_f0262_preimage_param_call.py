"""F-0262: a method of a contract WITHOUT mutable state whose ABI carries a
SigHashPreimage param. The SDK, not the caller, fills it, and pushes the method
selector after it.

Vector: ``conformance/sdk-call/preimage-param-call.json``, shared by all seven
SDKs and stamped by the TS SDK, whose MockProvider ran the scripts.

Proves: Python builds the same prepared and broadcast bytes as TS, through
call() and through prepare_call() + finalize_call(), and clears the tracked
UTXO. Does not prove: acceptance by a node.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from runar.sdk.contract import RunarContract
from runar.sdk.local_signer import LocalSigner
from runar.sdk.provider import MockProvider
from runar.sdk.types import CallOptions, RunarArtifact, TerminalOutput, Utxo

VECTOR = json.loads(
    (Path(__file__).parents[3] / 'conformance' / 'sdk-call' / 'preimage-param-call.json').read_text()
)


def _utxo(u):
    return Utxo(txid=u['txid'], output_index=u['outputIndex'], satoshis=u['satoshis'], script=u['script'])


def _setup(case):
    entry = VECTOR['contracts'][case['contract']]
    signer = LocalSigner(VECTOR['privKeyHex'])
    utxo = _utxo(entry['contractUtxo'])
    provider = MockProvider('testnet')
    provider.add_contract_utxo('x', utxo)
    if case['funded']:
        provider.add_utxo(signer.get_address(), _utxo(VECTOR['fundingUtxo']))
    contract = RunarContract.from_utxo(RunarArtifact.from_dict(entry['artifact']), utxo)
    sent: list[str] = []
    # Capture the tx rather than run its scripts: script validity follows from
    # byte equality with the TS vector, so bsv-sdk is not needed here.
    provider.broadcast = lambda tx: sent.append(tx) or 'ab' * 32
    options = None
    if 'terminalOutputs' in case:
        options = CallOptions(terminal_outputs=[
            TerminalOutput(script_hex=o['scriptHex'], satoshis=o['satoshis']) for o in case['terminalOutputs']
        ])
    return contract, provider, signer, options, sent


def test_the_vector_holds_three_cases():
    assert list(VECTOR['cases']) == ['covenantSpend', 'claim', 'claimWith']


@pytest.mark.parametrize('name', list(VECTOR['cases']))
def test_call_matches_the_shared_vector(name):
    want = VECTOR['cases'][name]
    contract, provider, signer, options, sent = _setup(want)
    contract.call(want['method'], want['args'], provider, signer, options)
    assert sent == [want['broadcastTxHex']]
    assert contract.get_utxo() is None


@pytest.mark.parametrize('name', list(VECTOR['cases']))
def test_prepare_and_finalize_match_the_shared_vector(name):
    want = VECTOR['cases'][name]
    contract, provider, signer, options, sent = _setup(want)
    prepared = contract.prepare_call(want['method'], want['args'], provider, signer, options)
    assert prepared.tx_hex == want['preparedTxHex']
    # covenantSpend: `sighash` is not the digest CovenantVault checks, see the
    # vector's notes.
    if name != 'covenantSpend':
        assert prepared.sighash == want['sighash']
    contract.finalize_call(prepared, {0: want['signature']}, provider)
    assert sent == [want['broadcastTxHex']]
    assert contract.get_utxo() is None
