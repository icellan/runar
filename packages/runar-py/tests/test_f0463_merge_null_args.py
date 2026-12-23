"""F-0463: None in ``additional_contract_input_args``. The SDK signs a Sig slot
for each contract input and takes a None PubKey from the signer, not from
another param.

Vector: ``conformance/sdk-call/merge-null-args.json``, shared by all seven SDKs
and stamped by the TS SDK, whose MockProvider ran the scripts.

Proves: Python builds the same prepared and broadcast bytes as TS, through
call() and through prepare_call() + finalize_call(). Does not prove: acceptance
by a node, nor a None per-input Sig in a slot the primary args set.
"""

from __future__ import annotations

import json
from pathlib import Path

from runar.sdk.contract import RunarContract
from runar.sdk.local_signer import LocalSigner
from runar.sdk.provider import MockProvider
from runar.sdk.types import CallOptions, RunarArtifact, Utxo

VECTOR = json.loads(
    (Path(__file__).parents[3] / 'conformance' / 'sdk-call' / 'merge-null-args.json').read_text()
)


def _utxo(name):
    u = VECTOR[name]
    return Utxo(txid=u['txid'], output_index=u['outputIndex'], satoshis=u['satoshis'], script=u['script'])


def _setup():
    signer = LocalSigner(VECTOR['privKeyHex'])
    provider = MockProvider('testnet')
    provider.add_utxo(signer.get_address(), _utxo('fundingUtxo'))
    provider.add_contract_utxo('primary', _utxo('contractUtxo'))
    provider.add_contract_utxo('extra', _utxo('extraContractUtxo'))
    contract = RunarContract.from_utxo(RunarArtifact.from_dict(VECTOR['artifact']), _utxo('contractUtxo'))
    sent: list[str] = []
    # Capture the tx rather than run its scripts: script validity follows from
    # byte equality with the TS vector, so bsv-sdk is not needed here.
    provider.broadcast = lambda tx: sent.append(tx) or 'ab' * 32
    options = CallOptions(
        additional_contract_inputs=[_utxo('extraContractUtxo')],
        additional_contract_input_args=[VECTOR['extraArgs']],
        new_state=VECTOR['newState'],
    )
    return contract, provider, signer, options, sent


def test_call_matches_the_shared_vector():
    contract, provider, signer, options, sent = _setup()
    contract.call(VECTOR['method'], VECTOR['args'], provider, signer, options)
    assert sent == [VECTOR['broadcastTxHex']]


def test_prepare_and_finalize_match_the_shared_vector():
    contract, provider, signer, options, sent = _setup()
    prepared = contract.prepare_call(VECTOR['method'], VECTOR['args'], provider, signer, options)
    assert prepared.tx_hex == VECTOR['preparedTxHex']
    assert prepared.sighash == VECTOR['sighash']
    contract.finalize_call(prepared, {1: VECTOR['signature']}, provider)
    assert sent == [VECTOR['broadcastTxHex']]
