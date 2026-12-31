"""
P2PKH integration test -- stateless contract with checkSig.

P2PKH locks funds to a public key hash. Spending requires a valid signature
and the matching public key. The SDK auto-computes Sig params when None is passed.
"""

import pytest

from conftest import (
    assert_node_rejected,
    assert_only_change_rejected,
    compile_contract, create_provider, create_funded_wallet, create_wallet,
)
from runar.sdk import RunarContract, DeployOptions


class TestP2PKH:

    def test_compile_and_deploy(self):
        """Compile and deploy with a valid pubKeyHash."""
        artifact = compile_contract("examples/ts/p2pkh/P2PKH.runar.ts")
        assert artifact
        assert artifact.contract_name == "P2PKH"

        provider = create_provider()
        wallet = create_funded_wallet(provider)

        contract = RunarContract(artifact, [wallet["pubKeyHash"]])

        txid, _ = contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=5000))
        assert txid
        assert isinstance(txid, str)
        assert len(txid) == 64

    def test_deploy_and_spend(self):
        """Deploy and spend with unlock(sig, pubKey) -- Sig auto-computed."""
        artifact = compile_contract("examples/ts/p2pkh/P2PKH.runar.ts")

        provider = create_provider()
        wallet = create_funded_wallet(provider)

        contract = RunarContract(artifact, [wallet["pubKeyHash"]])
        contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=5000))

        # None Sig and PubKey args are auto-computed by the SDK
        call_txid, _ = contract.call(
            "unlock", [None, None], provider, wallet["signer"],
        )
        assert call_txid
        assert len(call_txid) == 64

    def test_deploy_different_pubkey_hash(self):
        """Deploy with a different wallet's pubKeyHash as the lock target."""
        artifact = compile_contract("examples/ts/p2pkh/P2PKH.runar.ts")

        provider = create_provider()
        wallet = create_funded_wallet(provider)
        other = create_wallet()

        contract = RunarContract(artifact, [other["pubKeyHash"]])

        txid, _ = contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=5000))
        assert txid

    def test_wrong_signer_rejected(self):
        """Unlock with wrong signer should be rejected by checkSig, not by the hash160 guard."""
        artifact = compile_contract("examples/ts/p2pkh/P2PKH.runar.ts")

        provider = create_provider()
        wallet_a = create_funded_wallet(provider)
        wallet_b = create_funded_wallet(provider)

        # Lock to wallet_a's pubKeyHash
        contract = RunarContract(artifact, [wallet_a["pubKeyHash"]])
        contract.deploy(provider, wallet_a["signer"], DeployOptions(satoshis=5000))

        # With wallet_b's own pubkey the hash160 guard refuses first; the accepted
        # control below is wallet_a's signature and pubkey over the same spend.
        with assert_node_rejected(provider):
            contract.call("unlock", [None, wallet_b["pubKeyHex"]], provider, wallet_b["signer"])

        # Both spends push wallet_a's pubkey, so the hash160 guard passes and only
        # checkSig can refuse wallet_b's signature.
        def spend(signer):
            contract.call(
                "unlock", [None, wallet_a["pubKeyHex"]], provider, signer,
            )

        assert_only_change_rejected(provider, spend, bad=wallet_b["signer"], good=wallet_a["signer"])
