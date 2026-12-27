"""F-0204 / F-0250: the artifact's ``scriptCodeParams`` says which part of the
locking script each Sig and SigHashPreimage param is checked against.

Vector: ``conformance/sdk-call/script-code-params.json``, shared by all seven
SDKs and stamped by the TS SDK; @bsv/sdk Spend accepts every input.

Proves: Python builds the same prepared tx, sighash and broadcast tx as TS,
through call() and through prepare_call() + finalize_call(); refuses with the
same text, broadcasting nothing, when no single digest covers the params; still
returns the old sighash for an artifact without the field; and behaves as before
the field for a method whose script part depends on the branch taken. With Sigs
on exclusive paths that cover different parts, call() signs each over its own
part and prepare_call() returns the digest from before the field. Does not prove: acceptance by a node.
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
    (Path(__file__).parents[3] / 'conformance' / 'sdk-call' / 'script-code-params.json').read_text()
)


def _utxo(u):
    return Utxo(txid=u['txid'], output_index=u['outputIndex'], satoshis=u['satoshis'], script=u['script'])


def _setup(case, with_field=True):
    entry = VECTOR['contracts'][case['contract']]
    signer = LocalSigner(VECTOR['privKeyHex'])
    utxo = _utxo(entry['contractUtxo'])
    provider = MockProvider('testnet')
    provider.add_contract_utxo('x', utxo)
    if case['funded']:
        provider.add_utxo(signer.get_address(), _utxo(VECTOR['fundingUtxo']))
    artifact = RunarArtifact.from_dict(entry['artifact'])
    if not with_field:
        artifact.script_code_params = None
    contract = RunarContract.from_utxo(artifact, utxo)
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


def _cases(key):
    return [n for n, c in VECTOR['cases'].items() if key(c)]


def test_the_vector_holds_39_cases():
    assert len(VECTOR['cases']) == 39


def _signatures(want, prepared):
    """The vector's signature for each arg the SDK left open."""
    if 'perSig' in want:
        assert prepared.sig_indices == [p['arg'] for p in want['perSig']]
        return {p['arg']: p['signature'] for p in want['perSig']}
    return {i: want['signature'] for i in prepared.sig_indices}


@pytest.mark.parametrize('name', _cases(lambda c: 'refused' not in c and 'accepted' not in c))
def test_call_and_finalize_match_the_shared_vector(name):
    want = VECTOR['cases'][name]
    contract, provider, signer, options, sent = _setup(want)
    contract.call(want['method'], want['args'], provider, signer, options)
    assert sent == [want['broadcastTxHex']]

    contract, provider, signer, options, sent = _setup(want)
    prepared = contract.prepare_call(want['method'], want['args'], provider, signer, options)
    assert prepared.tx_hex == want['preparedTxHex']
    if prepared.sig_indices:
        assert prepared.sighash == want['sighash']
    contract.finalize_call(prepared, _signatures(want, prepared), provider)
    assert sent == [want['broadcastTxHex']]


@pytest.mark.parametrize('name', _cases(lambda c: 'accepted' in c))
def test_a_branch_dependent_method_behaves_as_before(name):
    want = VECTOR['cases'][name]
    contract, provider, signer, options, sent = _setup(want)
    contract.call(want['method'], want['args'], provider, signer, options)
    # call() signs the whole script: right for one arm, refused by the script for the other.
    assert (sent == [want['broadcastTxHex']]) == (want['accepted'] == 'wholeScript')
    assert want['wholeScript']['signature'] in sent[0]

    contract, provider, signer, options, sent = _setup(want)
    prepared = contract.prepare_call(want['method'], want['args'], provider, signer, options)
    assert prepared.tx_hex == want['preparedTxHex']
    assert prepared.sighash == want['afterSeparator']['sighash']
    right = want[want['accepted']]['signature']
    contract.finalize_call(prepared, {i: right for i in prepared.sig_indices}, provider)
    assert sent == [want['broadcastTxHex']]


@pytest.mark.parametrize('name', _cases(lambda c: 'refused' in c))
def test_a_call_no_single_digest_covers_is_refused(name):
    want = VECTOR['cases'][name]
    for via in ('call', 'prepare_call'):
        contract, provider, signer, options, sent = _setup(want)
        with pytest.raises(ValueError) as e:
            getattr(contract, via)(want['method'], want['args'], provider, signer, options)
        assert str(e.value) == want['refused']
        assert sent == []


@pytest.mark.parametrize('name', _cases(lambda c: 'legacySighash' in c))
def test_an_artifact_without_the_field_behaves_as_before(name):
    want = VECTOR['cases'][name]
    contract, provider, signer, options, _ = _setup(want, with_field=False)
    prepared = contract.prepare_call(want['method'], want['args'], provider, signer, options)
    assert prepared.sighash == want['legacySighash']
    if name.startswith('sigFirst'):
        # The spend that worked before the field still goes out as it was.
        contract, provider, signer, options, sent = _setup(want, with_field=False)
        contract.call(want['method'], want['args'], provider, signer, options)
        assert sent == [want['broadcastTxHex']]


def test_signatures_passed_by_the_caller_need_no_single_digest():
    want = VECTOR['cases']['bothSides']
    contract, provider, signer, options, _ = _setup(want)
    sig = '30' + '00' * 71
    assert contract.prepare_call(want['method'], [sig, sig, None], provider, signer, options).sig_indices == []
