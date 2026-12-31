"""F-1345 (CL-DOC-113): a terminal stateful method (ABI ``isTerminal: true``)
called WITHOUT ``terminal_outputs`` must not re-create the contract.

Before the fix the SDK put the unchanged contract script and its whole value
back at output 0, so a ``burn`` reported success and burned nothing. Now no
continuation is built and the contract value returns to the caller as change.

Vector: ``conformance/sdk-call/terminal-call.json``, shared by all seven SDKs
and stamped by the TS SDK.

Proves: Python builds the same prepared and broadcast bytes as TS (whose
MockProvider ran the scripts), clears the tracked UTXO, refuses options that
describe a continuation, refuses a spend whose value cannot pay the fee, and
leaves an artifact without the flag on its old path.

Does not prove: acceptance by a node.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from runar.sdk.contract import RunarContract
from runar.sdk.deployment import build_p2pkh_script
from runar.sdk.local_signer import LocalSigner
from runar.sdk.provider import MockProvider
from runar.sdk.types import CallOptions, OutputSpec, RunarArtifact, TerminalOutput, Utxo

VECTOR = json.loads(
    (Path(__file__).parents[3] / 'conformance' / 'sdk-call' / 'terminal-call.json').read_text()
)
LOCK = VECTOR['contractUtxo']['script']


def _utxo(name, satoshis=None):
    u = VECTOR[name]
    return Utxo(txid=u['txid'], output_index=u['outputIndex'], satoshis=satoshis or u['satoshis'], script=u['script'])


def _setup(satoshis=10_000, funded=True, artifact=None):
    signer = LocalSigner(VECTOR['privKeyHex'])
    utxo = _utxo('contractUtxo', satoshis)
    provider = MockProvider('testnet')
    provider.add_contract_utxo('x', utxo)
    if funded:
        provider.add_utxo(signer.get_address(), _utxo('fundingUtxo'))
    contract = RunarContract.from_utxo(RunarArtifact.from_dict(artifact or VECTOR['artifact']), utxo)
    sent: list[str] = []
    # Capture the tx rather than run its scripts: script validity follows from
    # byte equality with the TS vector, so bsv-sdk is not needed here.
    provider.broadcast = lambda tx: sent.append(tx) or 'ab' * 32
    return contract, provider, signer, sent


@pytest.mark.parametrize('case', ['funded', 'unfunded'])
def test_matches_the_shared_vector_and_clears_the_utxo(case):
    want = VECTOR[case]
    contract, provider, signer, _ = _setup(funded=case == 'funded')
    prepared = contract.prepare_call('burn', [None], provider, signer)
    assert prepared.tx_hex == want['preparedTxHex']
    assert prepared.sighash == want['sighash']

    contract, provider, signer, sent = _setup(funded=case == 'funded')
    contract.call('burn', [None], provider, signer)
    assert sent == [want['broadcastTxHex']]
    assert contract.get_utxo() is None


def test_unfunded_burn_returns_the_contract_value():
    contract, provider, signer, sent = _setup(funded=False)
    contract.call('burn', [None], provider, signer)
    change = '1976a914' + build_p2pkh_script(signer.get_address())[6:46] + '88ac'
    # one output: count, 8-byte value, P2PKH script, locktime
    tail = sent[0][-(2 + 16 + len(change) + 8):]
    assert tail[:2] == '01' and tail[18:-8] == change
    fee = 10_000 - int.from_bytes(bytes.fromhex(tail[2:18]), 'little')
    assert 0 < fee < 1_000
    assert contract.get_utxo() is None


def test_refuses_when_the_value_cannot_pay_the_fee():
    contract, provider, signer, sent = _setup(satoshis=1, funded=False)
    with pytest.raises(ValueError, match='insufficient funds'):
        contract.call('burn', [None], provider, signer)
    assert sent == []
    assert contract.get_utxo() is not None


@pytest.mark.parametrize('name,kwargs', [
    ('outputs', {'outputs': [OutputSpec(satoshis=1, state={'data': 'aabbcc'})]}),
    ('new_state', {'new_state': {'data': 'aabbcc'}}),
    ('satoshis', {'satoshis': 7_000}),
])
@pytest.mark.parametrize('terminal', [False, True])
def test_refuses_options_that_describe_a_continuation(name, kwargs, terminal):
    contract, provider, signer, sent = _setup()
    opts = CallOptions(**kwargs)
    if terminal:
        opts.terminal_outputs = [TerminalOutput(script_hex=build_p2pkh_script(signer.get_address()), satoshis=9_000)]
    with pytest.raises(ValueError, match=rf"'burn' is terminal.*CallOptions\.{name}"):
        contract.call('burn', [None], provider, signer, opts)
    assert sent == []


def test_control_without_the_flag_the_continuation_is_still_built():
    artifact = copy.deepcopy(VECTOR['artifact'])
    del next(m for m in artifact['abi']['methods'] if m['name'] == 'burn')['isTerminal']
    contract, provider, signer, sent = _setup(artifact=artifact)
    contract.call('burn', [None], provider, signer)
    assert (10_000).to_bytes(8, 'little').hex() + 'fd' in sent[0]
    assert contract.get_utxo().script == LOCK
