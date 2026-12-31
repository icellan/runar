"""F-0448 follow-up: the tracked state of a FixedArray field. A call whose state
the interpreter derives left the compiler's scalar names (``grid__0``) in the
tracked state next to the grouped ``grid``, and those won over a grouped value
written later by ``outputs``, ``new_state`` or ``set_state``.

Proves: after each of these the tracked locking script is output 0's (or that of
the value set), and the next call builds on it. Python matches the shared vector
conformance/sdk-call/array-outputs-then-call.json through ``call`` and through
``prepare_call`` + ``finalize_call``; @bsv/sdk Spend accepts every input of it.
Does NOT prove: anything for an artifact without ANF, or acceptance by a node.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from runar.sdk.contract import RunarContract
from runar.sdk.local_signer import LocalSigner
from runar.sdk.provider import MockProvider
from runar.sdk.types import CallOptions, RunarArtifact, Utxo

VECTOR = json.loads(
    (Path(__file__).parents[3] / "conformance" / "sdk-call" / "array-outputs-then-call.json").read_text()
)
STEPS = ("first", "withOutputs", "after")


def _utxo(u):
    return Utxo(txid=u["txid"], output_index=u["outputIndex"], satoshis=u["satoshis"], script=u["script"])


class _Session:
    def __init__(self):
        self.signer = LocalSigner(VECTOR["privKeyHex"])
        self.provider = MockProvider("testnet")
        self.provider.add_contract_utxo("contract", _utxo(VECTOR["contractUtxo"]))
        self.sent = []
        self.provider.broadcast = self._broadcast
        self.artifact = RunarArtifact.from_dict(VECTOR["artifact"])
        self.contract = RunarContract.from_utxo(self.artifact, _utxo(VECTOR["contractUtxo"]))

    def _broadcast(self, raw_hex):
        # The real txid, as a node returns; MockProvider makes one up.
        self.sent.append(raw_hex)
        return hashlib.sha256(hashlib.sha256(bytes.fromhex(raw_hex)).digest()).digest()[::-1].hex()

    def bump(self, i, options, grid, via_prepare=False):
        """Make call number ``i`` and check the tracked state against the chain."""
        self.provider.add_utxo(self.signer.get_address(), _utxo(VECTOR["fundingUtxos"][i]))
        if via_prepare:
            prepared = self.contract.prepare_call("bump", [], self.provider, self.signer, options)
            assert prepared.tx_hex == VECTOR[STEPS[i]]["preparedTxHex"]
            assert prepared.sighash == VECTOR[STEPS[i]]["sighash"]
            self.contract.finalize_call(prepared, {}, self.provider)
        else:
            self.contract.call("bump", [], self.provider, self.signer, options)
        assert self.contract.get_state()["grid"] == grid
        assert self.contract.get_locking_script() == self.contract.get_utxo().script
        assert self.sent[i] == VECTOR[STEPS[i]]["broadcastTxHex"]

    def script_of(self, grid):
        """The script of a contract that never held another grid, for the same spent outpoint."""
        other = RunarContract(self.artifact, [])
        spent = self.contract.get_state()["_spentOutpointHash"]
        other.set_state({"grid": grid, "_spentOutpointHash": spent})
        return other.get_locking_script()


@pytest.mark.parametrize("via_prepare", [False, True])
@pytest.mark.parametrize("options", [
    CallOptions(outputs=VECTOR["outputs"]),
    CallOptions(new_state={"grid": [3, 2]}),
], ids=["outputs", "new_state"])
def test_the_call_after_a_given_array_state_matches_the_vector(options, via_prepare):
    session = _Session()
    session.bump(0, None, [2, 2], via_prepare)
    session.bump(1, options, [3, 2], via_prepare)
    session.bump(2, None, [4, 2], via_prepare)


def test_set_state_replaces_the_array():
    session = _Session()
    session.bump(0, None, [2, 2])
    contract = session.contract
    contract.set_state({"grid": [7, 8]})
    assert contract.get_locking_script() == session.script_of([7, 8])
    contract.set_state({"grid__1": 9})
    assert contract.get_state()["grid"] == [7, 9]
    assert contract.get_locking_script() == session.script_of([7, 9])
    contract.set_state({"grid": [2, 2]})
    session.bump(1, None, [3, 2])
