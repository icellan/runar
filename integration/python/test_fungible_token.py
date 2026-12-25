"""
FungibleToken integration test -- stateful contract with addOutput.

FungibleToken is a StatefulSmartContract with properties:
    - owner: PubKey (mutable)
    - balance: bigint (mutable)
    - tokenId: ByteString (readonly)

The SDK auto-computes Sig params when None is passed.
"""

import pytest

from conftest import (
    assert_only_change_rejected,
    compile_contract, create_provider, create_funded_wallet, create_wallet,
)
from runar.sdk import RunarContract, DeployOptions, CallOptions


def _merge_parents(provider, contract1, contract2):
    """Companion-parent raw txs for merge(sig, otherBalance, allPrevouts, otherParentTx, outputSatoshis)."""
    utxo1 = contract1.get_utxo()
    utxo2 = contract2.get_utxo()
    parent1 = provider.get_raw_transaction(utxo1.txid)
    parent2 = provider.get_raw_transaction(utxo2.txid)
    return parent1, parent2, utxo2


class TestFungibleToken:

    def test_compile(self):
        """Compile the FungibleToken contract."""
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")
        assert artifact
        assert artifact.contract_name == "FungibleToken"

    def test_deploy_with_owner_and_balance(self):
        """Deploy with owner and initial balance of 1000."""
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")

        provider = create_provider()
        owner = create_wallet()
        wallet = create_funded_wallet(provider)

        token_id_hex = b"TEST-TOKEN-001".hex()

        contract = RunarContract(artifact, [
            owner["pubKeyHex"],
            1000,
            0,
            token_id_hex,
        ])

        txid, _ = contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=5000))
        assert txid
        assert isinstance(txid, str)
        assert len(txid) == 64

    def test_deploy_zero_balance(self):
        """Deploy with zero initial balance."""
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")

        provider = create_provider()
        owner = create_wallet()
        wallet = create_funded_wallet(provider)

        token_id_hex = b"ZERO-BAL-TOKEN".hex()

        contract = RunarContract(artifact, [
            owner["pubKeyHex"],
            0,
            0,
            token_id_hex,
        ])

        txid, _ = contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=5000))
        assert txid

    def test_deploy_large_balance(self):
        """Deploy with a very large balance (21M BTC in satoshis)."""
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")

        provider = create_provider()
        owner = create_wallet()
        wallet = create_funded_wallet(provider)

        token_id_hex = b"BIG-TOKEN".hex()

        contract = RunarContract(artifact, [
            owner["pubKeyHex"],
            21000000_00000000,
            0,
            token_id_hex,
        ])

        txid, _ = contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=5000))
        assert txid

    def test_send(self):
        """Deploy and send entire balance to a recipient."""
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")

        provider = create_provider()
        owner_wallet = create_funded_wallet(provider)
        recipient = create_wallet()

        token_id_hex = b"SEND-TOKEN".hex()

        # Owner is the funded signer
        contract = RunarContract(artifact, [
            owner_wallet["pubKeyHex"],
            1000,
            0,
            token_id_hex,
        ])

        contract.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        # send: sig=None (auto), to=recipient, outputSatoshis=5000
        # State auto-computed from ANF IR (owner changes to recipient)
        call_txid, _ = contract.call(
            "send",
            [None, recipient["pubKeyHex"], 5000],
            provider, owner_wallet["signer"],
        )
        assert call_txid
        assert len(call_txid) == 64

    def test_wrong_owner_rejected(self):
        """Send with wrong signer (not the owner) should be rejected."""
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")

        provider = create_provider()
        owner_wallet = create_funded_wallet(provider)
        wrong_wallet = create_funded_wallet(provider)
        recipient = create_wallet()

        token_id_hex = b"REJECT-TOKEN".hex()

        contract = RunarContract(artifact, [
            owner_wallet["pubKeyHex"],
            1000,
            0,
            token_id_hex,
        ])

        contract.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        def spend(signer):
            contract.call(
                "send",
                [None, recipient["pubKeyHex"], 5000],
                provider, signer,
                options=CallOptions(outputs=[
                    {"satoshis": 5000, "state": {"owner": recipient["pubKeyHex"], "balance": 1000, "mergeBalance": 0}},
                ]),
            )

        assert_only_change_rejected(provider, spend, bad=wrong_wallet["signer"], good=owner_wallet["signer"])

    def test_transfer(self):
        """Transfer using SDK multi-output support: split 1 UTXO into 2 outputs."""
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")
        provider = create_provider()
        owner_wallet = create_funded_wallet(provider)
        recipient = create_wallet()
        token_id_hex = b"TRANSFER-TOKEN".hex()

        contract = RunarContract(artifact, [
            owner_wallet["pubKeyHex"], 1000, 0, token_id_hex,
        ])
        contract.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        # transfer(sig, to, amount, outputSatoshis) — 2 outputs
        call_txid, _ = contract.call(
            "transfer",
            [None, recipient["pubKeyHex"], 300, 2000],
            provider, owner_wallet["signer"],
            options=CallOptions(outputs=[
                {"satoshis": 2000, "state": {"owner": recipient["pubKeyHex"], "balance": 300, "mergeBalance": 0}},
                {"satoshis": 2000, "state": {"owner": owner_wallet["pubKeyHex"], "balance": 700, "mergeBalance": 0}},
            ]),
        )
        assert call_txid
        assert len(call_txid) == 64

    def test_merge(self):
        """Merge using SDK additional-contract-input support: consolidate 2 UTXOs into 1."""
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")
        provider = create_provider()
        owner_wallet = create_funded_wallet(provider)
        token_id_hex = b"MERGE-SDK-TOKEN".hex()

        contract1 = RunarContract(artifact, [owner_wallet["pubKeyHex"], 400, 0, token_id_hex])
        contract1.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        contract2 = RunarContract(artifact, [owner_wallet["pubKeyHex"], 600, 0, token_id_hex])
        contract2.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        parent1, parent2, utxo2 = _merge_parents(provider, contract1, contract2)
        call_txid, _ = contract1.call(
            "merge",
            [None, 600, None, parent2, 4000],
            provider, owner_wallet["signer"],
            options=CallOptions(
                additional_contract_inputs=[utxo2],
                additional_contract_input_args=[[None, 400, None, parent1, 4000]],
                outputs=[{"satoshis": 4000, "state": {"owner": owner_wallet["pubKeyHex"], "balance": 400, "mergeBalance": 600}}],
            ),
        )
        assert call_txid
        assert len(call_txid) == 64

    def test_merge_inflated_total(self):
        """Attacker claims an inflated otherBalance. Should be rejected.

        The claimed output agrees with input 0's args, so hashOutputs matches there.
        Two checks refuse the lie: assert(otherPrimary + otherMerge === otherBalance)
        on both inputs, and hashOutputs on input 1, which builds a different output.
        Neither can be isolated with two token inputs.
        """
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")
        provider = create_provider()
        owner_wallet = create_funded_wallet(provider)
        token_id_hex = b"MERGE-INFLATE".hex()

        contract1 = RunarContract(artifact, [owner_wallet["pubKeyHex"], 400, 0, token_id_hex])
        contract1.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        contract2 = RunarContract(artifact, [owner_wallet["pubKeyHex"], 600, 0, token_id_hex])
        contract2.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        parent1, parent2, utxo2 = _merge_parents(provider, contract1, contract2)

        # Each input claims the other's balance; the honest claims are 600 and 400.
        def spend(claimed):
            contract1.call(
                "merge",
                [None, claimed, None, parent2, 4000],
                provider, owner_wallet["signer"],
                options=CallOptions(
                    additional_contract_inputs=[utxo2],
                    additional_contract_input_args=[[None, claimed - 200, None, parent1, 4000]],
                    outputs=[{"satoshis": 4000, "state": {"owner": owner_wallet["pubKeyHex"], "balance": 400, "mergeBalance": claimed}}],
                ),
            )

        assert_only_change_rejected(provider, spend, bad=1600, good=600)

    def test_merge_deflated(self):
        """Attacker claims a deflated otherBalance (negative on input 1).

        Three checks refuse the lie, and none can be isolated with two token inputs:
        assert(otherPrimary + otherMerge === otherBalance) on both inputs, and on
        input 1 also assert(otherBalance >= 0) and hashOutputs. The companion balance
        is decoded as unsigned, so a negative claim always fails the first check too.
        """
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")
        provider = create_provider()
        owner_wallet = create_funded_wallet(provider)
        token_id_hex = b"MERGE-DEFLATE".hex()

        contract1 = RunarContract(artifact, [owner_wallet["pubKeyHex"], 400, 0, token_id_hex])
        contract1.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        contract2 = RunarContract(artifact, [owner_wallet["pubKeyHex"], 600, 0, token_id_hex])
        contract2.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        parent1, parent2, utxo2 = _merge_parents(provider, contract1, contract2)

        # Each input claims the other's balance; the honest claims are 600 and 400.
        def spend(claimed):
            contract1.call(
                "merge",
                [None, claimed, None, parent2, 4000],
                provider, owner_wallet["signer"],
                options=CallOptions(
                    additional_contract_inputs=[utxo2],
                    additional_contract_input_args=[[None, claimed - 200, None, parent1, 4000]],
                    outputs=[{"satoshis": 4000, "state": {"owner": owner_wallet["pubKeyHex"], "balance": 400, "mergeBalance": claimed}}],
                ),
            )

        assert_only_change_rejected(provider, spend, bad=100, good=600)

    def test_merge_zero_balance(self):
        """Edge case: one zero-balance UTXO merged with a non-zero one. Should succeed."""
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")
        provider = create_provider()
        owner_wallet = create_funded_wallet(provider)
        token_id_hex = b"MERGE-ZERO".hex()

        contract1 = RunarContract(artifact, [owner_wallet["pubKeyHex"], 0, 0, token_id_hex])
        contract1.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        contract2 = RunarContract(artifact, [owner_wallet["pubKeyHex"], 500, 0, token_id_hex])
        contract2.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        parent1, parent2, utxo2 = _merge_parents(provider, contract1, contract2)

        call_txid, _ = contract1.call(
            "merge",
            [None, 500, None, parent2, 4000],
            provider, owner_wallet["signer"],
            options=CallOptions(
                additional_contract_inputs=[utxo2],
                additional_contract_input_args=[[None, 0, None, parent1, 4000]],
                outputs=[{"satoshis": 4000, "state": {"owner": owner_wallet["pubKeyHex"], "balance": 0, "mergeBalance": 500}}],
            ),
        )
        assert call_txid
        assert len(call_txid) == 64

    def test_merge_wrong_signer(self):
        """Wrong signer tries to merge. Should fail checkSig."""
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")
        provider = create_provider()
        owner_wallet = create_funded_wallet(provider)
        wrong_wallet = create_funded_wallet(provider)
        token_id_hex = b"MERGE-WRONG".hex()

        contract1 = RunarContract(artifact, [owner_wallet["pubKeyHex"], 400, 0, token_id_hex])
        contract1.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        contract2 = RunarContract(artifact, [owner_wallet["pubKeyHex"], 600, 0, token_id_hex])
        contract2.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        parent1, parent2, utxo2 = _merge_parents(provider, contract1, contract2)

        def spend(signer):
            contract1.call(
                "merge",
                [None, 600, None, parent2, 4000],
                provider, signer,
                options=CallOptions(
                    additional_contract_inputs=[utxo2],
                    additional_contract_input_args=[[None, 400, None, parent1, 4000]],
                    outputs=[{"satoshis": 4000, "state": {"owner": owner_wallet["pubKeyHex"], "balance": 400, "mergeBalance": 600}}],
                ),
            )

        assert_only_change_rejected(provider, spend, bad=wrong_wallet["signer"], good=owner_wallet["signer"])

    def test_transfer_exact_balance(self):
        """Transfer entire balance to recipient. Should produce 1 output (no change)."""
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")
        provider = create_provider()
        owner_wallet = create_funded_wallet(provider)
        recipient = create_wallet()
        token_id_hex = b"XFER-EXACT".hex()

        contract = RunarContract(artifact, [
            owner_wallet["pubKeyHex"], 1000, 0, token_id_hex,
        ])
        contract.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        call_txid, _ = contract.call(
            "transfer",
            [None, recipient["pubKeyHex"], 1000, 2000],
            provider, owner_wallet["signer"],
            options=CallOptions(outputs=[
                {"satoshis": 2000, "state": {"owner": recipient["pubKeyHex"], "balance": 1000, "mergeBalance": 0}},
            ]),
        )
        assert call_txid
        assert len(call_txid) == 64

    def test_transfer_inflated_balance(self):
        """Attacker inflates output balances beyond input. Should be rejected."""
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")
        provider = create_provider()
        owner_wallet = create_funded_wallet(provider)
        recipient = create_wallet()
        token_id_hex = b"XFER-INFLATE".hex()

        contract = RunarContract(artifact, [
            owner_wallet["pubKeyHex"], 1000, 0, token_id_hex,
        ])
        contract.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        # Recipient gets 800; the sender keeping 500 makes 1300 (inflated from 1000).
        def spend(sender_keeps):
            contract.call(
                "transfer",
                [None, recipient["pubKeyHex"], 800, 2000],
                provider, owner_wallet["signer"],
                options=CallOptions(outputs=[
                    {"satoshis": 2000, "state": {"owner": recipient["pubKeyHex"], "balance": 800, "mergeBalance": 0}},
                    {"satoshis": 2000, "state": {"owner": owner_wallet["pubKeyHex"], "balance": sender_keeps, "mergeBalance": 0}},
                ]),
            )

        assert_only_change_rejected(provider, spend, bad=500, good=200)

    def test_transfer_deflated_balance(self):
        """Attacker deflates output balances to steal tokens. Should be rejected."""
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")
        provider = create_provider()
        owner_wallet = create_funded_wallet(provider)
        recipient = create_wallet()
        token_id_hex = b"XFER-DEFLATE".hex()

        contract = RunarContract(artifact, [
            owner_wallet["pubKeyHex"], 1000, 0, token_id_hex,
        ])
        contract.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        # Recipient gets 300; the sender keeping 200 makes 500 (deflated from 1000).
        def spend(sender_keeps):
            contract.call(
                "transfer",
                [None, recipient["pubKeyHex"], 300, 2000],
                provider, owner_wallet["signer"],
                options=CallOptions(outputs=[
                    {"satoshis": 2000, "state": {"owner": recipient["pubKeyHex"], "balance": 300, "mergeBalance": 0}},
                    {"satoshis": 2000, "state": {"owner": owner_wallet["pubKeyHex"], "balance": sender_keeps, "mergeBalance": 0}},
                ]),
            )

        assert_only_change_rejected(provider, spend, bad=200, good=700)

    def test_transfer_zero_amount_rejected(self):
        """Transfer of zero amount should fail assert(amount > 0)."""
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")
        provider = create_provider()
        owner_wallet = create_funded_wallet(provider)
        recipient = create_wallet()
        token_id_hex = b"XFER-ZERO".hex()

        contract = RunarContract(artifact, [
            owner_wallet["pubKeyHex"], 1000, 0, token_id_hex,
        ])
        contract.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        def spend(amount):
            contract.call(
                "transfer",
                [None, recipient["pubKeyHex"], amount, 2000],
                provider, owner_wallet["signer"],
                options=CallOptions(outputs=[
                    {"satoshis": 2000, "state": {"owner": recipient["pubKeyHex"], "balance": amount, "mergeBalance": 0}},
                    {"satoshis": 2000, "state": {"owner": owner_wallet["pubKeyHex"], "balance": 1000 - amount, "mergeBalance": 0}},
                ]),
            )

        assert_only_change_rejected(provider, spend, bad=0, good=1)

    def test_transfer_exceeds_balance_rejected(self):
        """Transfer exceeding balance should fail assert(amount <= totalBalance)."""
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")
        provider = create_provider()
        owner_wallet = create_funded_wallet(provider)
        recipient = create_wallet()
        token_id_hex = b"XFER-EXCEED".hex()

        contract = RunarContract(artifact, [
            owner_wallet["pubKeyHex"], 1000, 0, token_id_hex,
        ])
        contract.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        def spend(amount):
            contract.call(
                "transfer",
                [None, recipient["pubKeyHex"], amount, 2000],
                provider, owner_wallet["signer"],
                options=CallOptions(outputs=[
                    {"satoshis": 2000, "state": {"owner": recipient["pubKeyHex"], "balance": amount, "mergeBalance": 0}},
                ]),
            )

        assert_only_change_rejected(provider, spend, bad=1001, good=1000)

    def test_transfer_wrong_signer(self):
        """Wrong signer tries to transfer. Should fail checkSig."""
        artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")
        provider = create_provider()
        owner_wallet = create_funded_wallet(provider)
        wrong_wallet = create_funded_wallet(provider)
        recipient = create_wallet()
        token_id_hex = b"XFER-WRONG".hex()

        contract = RunarContract(artifact, [owner_wallet["pubKeyHex"], 1000, 0, token_id_hex])
        contract.deploy(provider, owner_wallet["signer"], DeployOptions(satoshis=5000))

        def spend(signer):
            contract.call(
                "transfer",
                [None, recipient["pubKeyHex"], 300, 2000],
                provider, signer,
                options=CallOptions(outputs=[
                    {"satoshis": 2000, "state": {"owner": recipient["pubKeyHex"], "balance": 300, "mergeBalance": 0}},
                    {"satoshis": 2000, "state": {"owner": owner_wallet["pubKeyHex"], "balance": 700, "mergeBalance": 0}},
                ]),
            )

        assert_only_change_rejected(provider, spend, bad=wrong_wallet["signer"], good=owner_wallet["signer"])
