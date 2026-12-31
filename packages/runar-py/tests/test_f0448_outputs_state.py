"""F-0448 (CL-BUG-292): two defects in calls to a method that emits two
``add_output`` continuations.

* With ``CallOptions.outputs`` the SDK tracked ``outputs[0]`` as the next
  contract UTXO but left the tracked state at its pre-call value.
* Without them it built ONE continuation, which the covenant rejects.

Proves: the state follows ``outputs[0]`` and the next call builds on it; without
``outputs`` both ``call`` and ``prepare_call`` refuse before anything is
broadcast, ``new_state`` included, and the tracked state stays put.
Does NOT prove: that the caller's outputs match what the method emits (the
covenant does that), or anything for an artifact without ANF. MockProvider runs
the scripts only when the optional ``bsv-sdk`` is installed.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

import runar_compiler.compiler as compiler  # conftest puts compilers/python on sys.path
from runar.sdk.contract import RunarContract
from runar.sdk.deployment import build_p2pkh_script
from runar.sdk.local_signer import LocalSigner
from runar.sdk.provider import MockProvider
from runar.sdk.types import CallOptions, DeployOptions, OutputSpec, RunarArtifact, Utxo

SRC = '''class Splitter extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public split() {
    this.addOutput(1000n, this.count + 1n);
    this.addOutput(1000n, this.count + 100n);
  }
  public inc() { this.count = this.count + 1n; }
}
'''


def _deployed():
    result = compiler.compile_from_source_str_with_result(SRC, "Splitter.runar.ts")
    assert result.artifact is not None, result.diagnostics
    artifact = RunarArtifact.from_dict(json.loads(compiler.artifact_to_json(result.artifact)))
    signer = LocalSigner("00" * 31 + "03")
    provider = MockProvider("testnet")
    for txid in ("aa", "bb", "cc"):
        provider.add_utxo(signer.get_address(), Utxo(
            txid=txid * 32, output_index=0, satoshis=500_000,
            script=build_p2pkh_script(signer.get_public_key()),
        ))
    contract = RunarContract(artifact, [5])
    contract.deploy(provider, signer, DeployOptions(satoshis=5000))
    return contract, provider, signer


def test_state_follows_the_first_output():
    contract, provider, signer = _deployed()
    options = CallOptions(outputs=[
        OutputSpec(satoshis=1000, state={"count": 6}),
        {"satoshis": 1000, "state": {"count": 105}},
    ])
    contract.prepare_call("split", [], provider, signer, options)
    assert contract.get_state()["count"] == 5

    contract.call("split", [], provider, signer, options)
    assert contract.get_state()["count"] == 6

    contract.call("inc", [], provider, signer)
    assert contract.get_state()["count"] == 7


@pytest.mark.parametrize("options", [None, CallOptions(new_state={"count": 6})])
@pytest.mark.parametrize("entry", ["call", "prepare_call"])
def test_two_continuations_without_outputs_are_refused(entry, options):
    contract, provider, signer = _deployed()
    with pytest.raises(ValueError, match=r"2 state continuations.*CallOptions\.outputs"):
        getattr(contract, entry)("split", [], provider, signer, options)
    assert len(provider.get_broadcasted_txs()) == 1
    assert contract.get_state()["count"] == 5


@pytest.mark.parametrize("via_prepare", [False, True])
def test_matches_the_shared_vector(via_prepare):
    """conformance/sdk-call/outputs-then-call.json, stamped by the TS SDK: the
    same bytes for a call with ``outputs`` and for the call after it."""
    path = Path(__file__).parents[3] / "conformance" / "sdk-call" / "outputs-then-call.json"
    vector = json.loads(path.read_text())

    def utxo(name):
        u = vector[name]
        return Utxo(txid=u["txid"], output_index=u["outputIndex"], satoshis=u["satoshis"], script=u["script"])

    signer = LocalSigner(vector["privKeyHex"])
    provider = MockProvider("testnet")
    provider.add_contract_utxo("contract", utxo("contractUtxo"))
    sent = []

    def broadcast(raw_hex):
        # A node returns the real txid; MockProvider makes one up, and the second
        # call spends an output of the first. Script validity follows from byte
        # equality with the TS vector, so bsv-sdk is not needed here.
        sent.append(raw_hex)
        return hashlib.sha256(hashlib.sha256(bytes.fromhex(raw_hex)).digest()).digest()[::-1].hex()

    provider.broadcast = broadcast
    contract = RunarContract.from_utxo(RunarArtifact.from_dict(vector["artifact"]), utxo("contractUtxo"))
    outputs = CallOptions(outputs=vector["outputs"])
    assert len(vector["outputs"]) == 2
    for method, options, count in (("split", outputs, 6), ("inc", None, 7)):
        want = vector[method]
        if method == "inc":
            provider.add_utxo(signer.get_address(), utxo("fundingUtxo"))
        if via_prepare:
            prepared = contract.prepare_call(method, [], provider, signer, options)
            assert prepared.tx_hex == want["preparedTxHex"]
            assert prepared.sighash == want["sighash"]
            contract.finalize_call(prepared, {}, provider)
        else:
            contract.call(method, [], provider, signer, options)
        assert sent[-1] == want["broadcastTxHex"]
        assert contract.get_state()["count"] == count
    assert len(sent) == 2
