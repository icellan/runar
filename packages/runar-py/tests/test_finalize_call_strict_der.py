"""finalize_call takes an empty signature, or strict DER (BIP66) followed by one
sighash-type byte, and refuses everything else. The verdicts are the cross-SDK
vectors in conformance/sdk-der/finalize-vectors.json, which the TypeScript suite
compares with @bsv/sdk Spend.

Proves: the verdict on every vector; a refused signature broadcasts nothing and
leaves the PreparedCall usable. Does not prove anything about the curve
arithmetic, a high S or the sighash type.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from runar.sdk.contract import EMPTY_SIG, RunarContract
from runar.sdk.deployment import build_p2pkh_script
from runar.sdk.local_signer import LocalSigner
from runar.sdk.provider import MockProvider
from runar.sdk.types import DeployOptions, RunarArtifact, Utxo

VECTORS = json.loads(
    (Path(__file__).resolve().parents[3] / "conformance/sdk-der/finalize-vectors.json").read_text()
)["vectors"]
GOOD = VECTORS[0]["sig"]


class AckAnythingProvider(MockProvider):
    """Records a broadcast without running its scripts, like a provider that
    does not validate."""

    def __init__(self):
        super().__init__("testnet")
        self.sent: list[str] = []

    def broadcast(self, tx) -> str:
        self.sent.append(tx if isinstance(tx, str) else tx.hex())
        return f"{len(self.sent):064x}"


def _prepare():
    artifact = RunarArtifact.from_dict({
        "version": "runar-v0.1.0", "contractName": "TwoSigs", "script": "51",
        "abi": {
            "constructor": {"params": []},
            "methods": [{"name": "spend", "isPublic": True, "params": [
                {"name": "a", "type": "Sig"}, {"name": "b", "type": "Sig"},
            ]}],
        },
    })
    signer = LocalSigner("00" * 31 + "0c")
    provider = AckAnythingProvider()
    provider.add_utxo(signer.get_address(), Utxo(
        txid="ab" * 32, output_index=0, satoshis=500_000, script=build_p2pkh_script(signer.get_public_key()),
    ))
    contract = RunarContract(artifact, [])
    contract.deploy(provider, signer, DeployOptions(satoshis=50_000))
    prepared = contract.prepare_call("spend", [None, None], provider, signer)
    provider.sent.clear()
    return contract, provider, prepared


@pytest.mark.parametrize("v", VECTORS, ids=lambda v: v["id"])
def test_vector(v):
    contract, provider, prepared = _prepare()
    if v["ok"]:
        contract.finalize_call(prepared, {0: GOOD, 1: v["sig"]}, provider)
        assert len(provider.sent) == 1
        return
    with pytest.raises(ValueError, match=r"signature for argument 1 .*strict DER"):
        contract.finalize_call(prepared, {0: GOOD, 1: v["sig"]}, provider)
    assert provider.sent == []
    contract.finalize_call(prepared, {0: GOOD, 1: GOOD}, provider)
    assert len(provider.sent) == 1


def test_empty_sig_marker_and_bytes_are_taken():
    contract, provider, prepared = _prepare()
    contract.finalize_call(prepared, {0: bytes.fromhex(GOOD), 1: EMPTY_SIG}, provider)
    assert len(provider.sent) == 1
