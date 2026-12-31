"""
ConvergenceProof integration test -- stateless contract using EC point operations.

The contract verifies that R_A - R_B = deltaO * G on secp256k1. That two OPRF
submissions share an underlying token follows only if the surrounding protocol
guarantees where the two points and deltaO come from; see the contract header.

We verify compilation, deployment, and spending (valid + invalid deltaO).
"""

from conftest import (
    assert_only_change_rejected,
    compile_contract, create_provider, create_funded_wallet,
    ec_mul_gen, encode_point, EC_N,
)
from runar.sdk import RunarContract, DeployOptions


def _generate_test_data():
    """Generate deterministic test data for ConvergenceProof."""
    a = 12345
    b = 6789
    delta_o = ((a - b) % EC_N + EC_N) % EC_N

    ra_x, ra_y = ec_mul_gen(a)
    rb_x, rb_y = ec_mul_gen(b)

    return {
        "rA": encode_point(ra_x, ra_y),
        "rB": encode_point(rb_x, rb_y),
        "deltaO": delta_o,
        "wrongDelta": ((a - b + 1) % EC_N + EC_N) % EC_N,
    }


class TestConvergenceProof:

    def test_compile(self):
        """Compile the ConvergenceProof contract."""
        artifact = compile_contract("examples/ts/convergence-proof/ConvergenceProof.runar.ts")
        assert artifact
        assert artifact.contract_name == "ConvergenceProof"

    def test_deploy(self):
        """Deploy with valid EC points."""
        artifact = compile_contract("examples/ts/convergence-proof/ConvergenceProof.runar.ts")
        test_data = _generate_test_data()

        provider = create_provider()
        wallet = create_funded_wallet(provider)

        contract = RunarContract(artifact, [test_data["rA"], test_data["rB"], wallet["pubKeyHex"]])

        txid, _ = contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=5000))
        assert txid
        assert len(txid) == 64

    def test_spend_valid_delta(self):
        """Deploy and spend with valid deltaO."""
        artifact = compile_contract("examples/ts/convergence-proof/ConvergenceProof.runar.ts")
        test_data = _generate_test_data()

        provider = create_provider()
        wallet = create_funded_wallet(provider)

        contract = RunarContract(artifact, [test_data["rA"], test_data["rB"], wallet["pubKeyHex"]])

        contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=5000))

        call_txid, _ = contract.call(
            "proveConvergence",
            [None, test_data["deltaO"]],
            provider, wallet["signer"],
        )
        assert call_txid
        assert len(call_txid) == 64

    def test_spend_invalid_delta_rejected(self):
        """Invalid deltaO should be rejected."""
        artifact = compile_contract("examples/ts/convergence-proof/ConvergenceProof.runar.ts")
        test_data = _generate_test_data()

        provider = create_provider()
        wallet = create_funded_wallet(provider)

        contract = RunarContract(artifact, [test_data["rA"], test_data["rB"], wallet["pubKeyHex"]])

        contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=5000))

        def spend(delta):
            contract.call(
                "proveConvergence",
                [None, delta],
                provider, wallet["signer"],
            )

        assert_only_change_rejected(provider, spend, bad=test_data["wrongDelta"], good=test_data["deltaO"])
