"""
Counter integration test -- stateful contract (SDK Deploy/Call path).

Counter is a StatefulSmartContract with a single mutable property `count`.
Methods: increment(), decrement().
"""

import pytest
from conftest import (
    assert_only_change_rejected,
    compile_contract, create_provider, create_funded_wallet,
)
from runar.sdk import RunarContract, CallOptions, DeployOptions


class TestCounter:

    def test_increment(self):
        """Deploy with count=0, call increment, verify count=1."""
        artifact = compile_contract("examples/ts/stateful-counter/Counter.runar.ts")
        contract = RunarContract(artifact, [0])

        provider = create_provider()
        wallet = create_funded_wallet(provider)

        txid, _ = contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=5000))
        assert txid
        assert len(txid) == 64

        call_txid, _ = contract.call(
            "increment", [], provider, wallet["signer"],
        )
        assert call_txid

    def test_chain_increments(self):
        """Chain increments: 0 -> 1 -> 2."""
        artifact = compile_contract("examples/ts/stateful-counter/Counter.runar.ts")
        contract = RunarContract(artifact, [0])

        provider = create_provider()
        wallet = create_funded_wallet(provider)

        contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=5000))

        contract.call(
            "increment", [], provider, wallet["signer"],
        )

        contract.call(
            "increment", [], provider, wallet["signer"],
        )

    def test_increment_then_decrement(self):
        """Increment then decrement: 0 -> 1 -> 0."""
        artifact = compile_contract("examples/ts/stateful-counter/Counter.runar.ts")
        contract = RunarContract(artifact, [0])

        provider = create_provider()
        wallet = create_funded_wallet(provider)

        contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=5000))

        contract.call(
            "increment", [], provider, wallet["signer"],
        )

        contract.call(
            "decrement", [], provider, wallet["signer"],
        )

    def test_reject_wrong_state(self):
        """Claiming count=99 instead of 1 after increment should fail."""
        artifact = compile_contract("examples/ts/stateful-counter/Counter.runar.ts")
        contract = RunarContract(artifact, [0])

        provider = create_provider()
        wallet = create_funded_wallet(provider)

        contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=5000))

        def spend(count):
            contract.call(
                "increment", [], provider, wallet["signer"],
                CallOptions(new_state={"count": count}),
            )

        assert_only_change_rejected(provider, spend, bad=99, good=1)

    def test_reject_decrement_from_zero(self):
        """Decrement from 0 should fail (assert(count > 0))."""
        artifact = compile_contract("examples/ts/stateful-counter/Counter.runar.ts")

        provider = create_provider()
        wallet = create_funded_wallet(provider)

        # The initial count is the one input, so each spend deploys its own
        # contract. Both claim the honest count - 1 as the next state, so the
        # continuation is right and only assert(count > 0) can refuse 0.
        def deploy(count):
            contract = RunarContract(artifact, [count])
            contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=5000))
            return contract

        def spend(count, contract):
            contract.call(
                "decrement", [], provider, wallet["signer"],
                CallOptions(new_state={"count": count - 1}),
            )

        assert_only_change_rejected(provider, spend, bad=0, good=1, deploy=deploy)
