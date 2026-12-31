"""F-0072: with ``funding_signer`` set, the funding coins are looked up at the
funding signer's address, and the caller must say where the change goes. The SDK
used to look at the method signer's address and pay the change there.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from runar.sdk import (
    CallOptions, DeployOptions, LocalSigner, MockProvider, RunarArtifact, RunarContract, TerminalOutput, Utxo,
    build_p2pkh_script,
)

DIR = Path(__file__).resolve().parents[3] / "conformance" / "sdk-call"
G = json.loads((DIR / "n426-change-address-guard.json").read_text())
V = json.loads((DIR / "stateful-merge-prepared.json").read_text())
METHOD = LocalSigner(V["privKeyHex"])
FUNDER = LocalSigner(G["otherPrivKeyHex"])
# sha256 of the call built from stateful-merge-prepared.json; the same in all seven SDKs.
CALL_TX_SHA256 = "db87197026cc62f302436b450d691ff520e0419d8ffb680c9c1e772f6cf9e3bf"
NO_CHANGE = "funding_signer is set without change_address"
TRIVIAL = {
    "version": "runar-v0.1.0", "compilerVersion": "0.1.0", "contractName": "Trivial", "script": "51", "asm": "",
    "abi": {"constructor": {"params": []}, "methods": [{"name": "spend", "params": [], "isPublic": True}]},
}


class _Provider(MockProvider):
    """Records every lookup. Broadcasts are validated, so bsv-sdk >= 2.5 is needed."""

    def __init__(self):
        super().__init__("testnet")
        self.asked: list[str] = []
        self.add_utxo(G["ownAddress"], _utxo(V["fundingUtxo"]))
        cu = _utxo(V["contractUtxo"])
        self.add_contract_utxo(cu.script, cu)
        self.add_utxo(G["otherAddress"], Utxo(txid="cd" * 32, output_index=1, satoshis=90_000,
                                              script=build_p2pkh_script(G["otherAddress"])))

    def get_utxos(self, address):
        self.asked.append(address)
        return super().get_utxos(address)


def _utxo(d: dict) -> Utxo:
    return Utxo(txid=d["txid"], output_index=d["outputIndex"], satoshis=d["satoshis"], script=d["script"])


def _trivial() -> RunarContract:
    return RunarContract.from_utxo(RunarArtifact.from_dict(TRIVIAL),
                                   Utxo(txid="c3" * 32, output_index=0, satoshis=1_000, script="51"))


def test_f0072_deploy():
    provider = _Provider()
    contract = RunarContract(RunarArtifact.from_dict(TRIVIAL), [])
    with pytest.raises(ValueError, match=NO_CHANGE):
        contract.deploy(provider, METHOD, DeployOptions(satoshis=1_000, funding_signer=FUNDER))
    assert provider.asked == [] and provider.get_broadcasted_txs() == []
    contract.deploy(provider, METHOD, DeployOptions(
        satoshis=1_000, funding_signer=FUNDER, change_address=G["otherAddress"]))
    assert provider.asked == [G["otherAddress"]]
    [tx] = provider.get_broadcasted_txs()
    assert "cd" * 32 in tx and V["fundingUtxo"]["txid"] not in tx
    assert build_p2pkh_script(G["otherAddress"]) in tx


def test_f0072_stateless_call():
    provider = _Provider()
    contract = _trivial()
    with pytest.raises(ValueError, match=NO_CHANGE):
        contract.prepare_call("spend", [], provider, METHOD, CallOptions(funding_signer=FUNDER))
    # terminal_outputs: no change output and no lookup, so no address is needed.
    contract.prepare_call("spend", [], provider, METHOD, CallOptions(
        funding_signer=FUNDER, terminal_outputs=[TerminalOutput(script_hex="51", satoshis=900)]))
    assert provider.asked == []
    tx = contract.prepare_call("spend", [], provider, METHOD, CallOptions(
        funding_signer=FUNDER, change_address=G["otherAddress"])).tx_hex
    assert provider.asked == [G["otherAddress"]]
    assert "cd" * 32 in tx and build_p2pkh_script(G["otherAddress"]) in tx


def test_f0072_stateful_call():
    provider = _Provider()
    contract = RunarContract.from_utxo(RunarArtifact.from_dict(V["artifact"]), _utxo(V["contractUtxo"]))
    for extra, message in (
        ({}, NO_CHANGE),
        ({"change_pub_key": G["otherPubKeyHex"]}, NO_CHANGE),
        ({"change_address": G["otherAddress"], "change_pub_key": V["pubKeyHex"]}, "does not match the change key"),
    ):
        with pytest.raises(ValueError, match=message):
            contract.call(V["method"], [None], provider, METHOD, CallOptions(funding_signer=FUNDER, **extra))
    assert provider.get_broadcasted_txs() == []
    contract.call(V["method"], [None], provider, METHOD, CallOptions(
        funding_signer=FUNDER, change_address=G["otherAddress"]))
    [tx] = provider.get_broadcasted_txs()
    assert hashlib.sha256(bytes.fromhex(tx)).hexdigest() == CALL_TX_SHA256
