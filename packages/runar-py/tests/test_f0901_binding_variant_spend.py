"""F-0901: the spend of an ``@bindingVariant all`` method is built with nVersion
2, every other spend with nVersion 1.

Vector: ``conformance/sdk-call/binding-variant-spend.json``, shared by all seven
SDKs and stamped by the TS SDK; @bsv/sdk Spend accepts every input.

Proves: Python builds the same prepared tx and broadcast tx as TS, through
call() and through prepare_call() + finalize_call(). Does not prove: acceptance by a node.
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
    (Path(__file__).parents[3] / 'conformance' / 'sdk-call' / 'binding-variant-spend.json').read_text()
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


def test_the_vector_holds_9_cases():
    assert len(VECTOR['cases']) == 9


@pytest.mark.parametrize('name', VECTOR['cases'])
def test_call_and_finalize_match_the_shared_vector(name):
    want = VECTOR['cases'][name]
    contract, provider, signer, options, sent = _setup(want)
    contract.call(want['method'], want['args'], provider, signer, options)
    assert sent == [want['broadcastTxHex']]

    contract, provider, signer, options, sent = _setup(want)
    prepared = contract.prepare_call(want['method'], want['args'], provider, signer, options)
    assert prepared.tx_hex == want['preparedTxHex']
    _, tx = contract.finalize_call(prepared, {i: want['signature'] for i in prepared.sig_indices}, provider)
    assert sent == [want['broadcastTxHex']]
    # The provider does not know the tx, so the SDK describes it itself.
    assert tx.version == int(want['broadcastTxHex'][:2])
