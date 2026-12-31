"""
Escrow integration test -- stateless contract with dual-signature checkSig.

Escrow locks funds and allows release or refund via two methods, each
requiring signatures from two parties (dual-sig):
  - release(sellerSig, arbiterSig) -- seller + arbiter must both sign
  - refund(buyerSig, arbiterSig) -- buyer + arbiter must both sign

This ensures no party can act alone. The arbiter serves as the trust anchor.

The SDK auto-computes Sig params when None is passed. We use the same key
for both required roles so both auto-computed signatures match.
"""

import pytest

from conftest import (
    assert_only_change_rejected,
    compile_contract, create_provider, create_funded_wallet, create_wallet,
)
from runar.sdk import RunarContract, DeployOptions


class TestEscrow:

    def test_compile(self):
        """Compile the Escrow contract."""
        artifact = compile_contract("examples/ts/escrow/Escrow.runar.ts")
        assert artifact
        assert artifact.contract_name == "Escrow"

    def test_deploy_three_pubkeys(self):
        """Deploy with three distinct pubkeys (buyer, seller, arbiter)."""
        artifact = compile_contract("examples/ts/escrow/Escrow.runar.ts")

        provider = create_provider()
        buyer = create_wallet()
        seller = create_wallet()
        arbiter = create_wallet()
        wallet = create_funded_wallet(provider)

        contract = RunarContract(artifact, [
            buyer["pubKeyHex"],
            seller["pubKeyHex"],
            arbiter["pubKeyHex"],
        ])

        txid, _ = contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=5000))
        assert txid
        assert isinstance(txid, str)
        assert len(txid) == 64

    def test_deploy_same_key_multiple_roles(self):
        """Deploy with the same key as both buyer and arbiter."""
        artifact = compile_contract("examples/ts/escrow/Escrow.runar.ts")

        provider = create_provider()
        buyer_and_arbiter = create_wallet()
        seller = create_wallet()
        wallet = create_funded_wallet(provider)

        contract = RunarContract(artifact, [
            buyer_and_arbiter["pubKeyHex"],
            seller["pubKeyHex"],
            buyer_and_arbiter["pubKeyHex"],
        ])

        txid, _ = contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=5000))
        assert txid

    def test_release(self):
        """Deploy and spend via release(sellerSig, arbiterSig) with auto-computed Sigs.

        Uses the same key for both seller and arbiter roles so both
        auto-computed signatures match.
        """
        artifact = compile_contract("examples/ts/escrow/Escrow.runar.ts")

        provider = create_provider()
        buyer = create_wallet()
        # Signer is both seller and arbiter
        signer_wallet = create_funded_wallet(provider)

        contract = RunarContract(artifact, [
            buyer["pubKeyHex"],
            signer_wallet["pubKeyHex"],
            signer_wallet["pubKeyHex"],
        ])

        contract.deploy(provider, signer_wallet["signer"], DeployOptions(satoshis=5000))

        # release(sellerSig=None, arbiterSig=None) — both auto-computed from signer
        call_txid, _ = contract.call(
            "release", [None, None], provider, signer_wallet["signer"],
        )
        assert call_txid
        assert len(call_txid) == 64

    def test_refund(self):
        """Deploy and spend via refund(buyerSig, arbiterSig) with auto-computed Sigs.

        Uses the same key for both buyer and arbiter roles.
        """
        artifact = compile_contract("examples/ts/escrow/Escrow.runar.ts")

        provider = create_provider()
        seller = create_wallet()
        # Signer is both buyer and arbiter
        signer_wallet = create_funded_wallet(provider)

        contract = RunarContract(artifact, [
            signer_wallet["pubKeyHex"],
            seller["pubKeyHex"],
            signer_wallet["pubKeyHex"],
        ])

        contract.deploy(provider, signer_wallet["signer"], DeployOptions(satoshis=5000))

        # refund(buyerSig=None, arbiterSig=None)
        call_txid, _ = contract.call(
            "refund", [None, None], provider, signer_wallet["signer"],
        )
        assert call_txid
        assert len(call_txid) == 64

    def test_release_wrong_signer_rejected(self):
        """release needs BOTH the seller and the arbiter signature.

        One signer produces both signatures. Making it neither party left both
        checkSig guards failing, so the second was never shown to matter. Each
        half here gets exactly one of the two keys wrong.
        """
        artifact = compile_contract("examples/ts/escrow/Escrow.runar.ts")

        provider = create_provider()
        other = create_wallet()
        signer_wallet = create_funded_wallet(provider)
        stranger = create_wallet()

        # The keys are constructor arguments, so each spend deploys its own contract.
        def deploy(keys):
            first_key, arbiter_key = keys
            contract = RunarContract(artifact, [other["pubKeyHex"], first_key, arbiter_key])
            contract.deploy(provider, signer_wallet["signer"], DeployOptions(satoshis=5000))
            return contract

        def spend(_keys, contract):
            contract.call("release", [None, None], provider, signer_wallet["signer"])

        mine, theirs = signer_wallet["pubKeyHex"], stranger["pubKeyHex"]
        assert_only_change_rejected(provider, spend, bad=(theirs, mine), good=(mine, mine), deploy=deploy)  # seller signature
        assert_only_change_rejected(provider, spend, bad=(mine, theirs), good=(mine, mine), deploy=deploy)  # arbiter signature

    def test_refund_wrong_signer_rejected(self):
        """refund needs BOTH the buyer and the arbiter signature.

        One signer produces both signatures. Making it neither party left both
        checkSig guards failing, so the second was never shown to matter. Each
        half here gets exactly one of the two keys wrong.
        """
        artifact = compile_contract("examples/ts/escrow/Escrow.runar.ts")

        provider = create_provider()
        other = create_wallet()
        signer_wallet = create_funded_wallet(provider)
        stranger = create_wallet()

        # The keys are constructor arguments, so each spend deploys its own contract.
        def deploy(keys):
            first_key, arbiter_key = keys
            contract = RunarContract(artifact, [first_key, other["pubKeyHex"], arbiter_key])
            contract.deploy(provider, signer_wallet["signer"], DeployOptions(satoshis=5000))
            return contract

        def spend(_keys, contract):
            contract.call("refund", [None, None], provider, signer_wallet["signer"])

        mine, theirs = signer_wallet["pubKeyHex"], stranger["pubKeyHex"]
        assert_only_change_rejected(provider, spend, bad=(theirs, mine), good=(mine, mine), deploy=deploy)  # buyer signature
        assert_only_change_rejected(provider, spend, bad=(mine, theirs), good=(mine, mine), deploy=deploy)  # arbiter signature
