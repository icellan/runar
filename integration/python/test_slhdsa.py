"""
SLH-DSA integration tests.

Compile + deploy smoke tests for the hybrid SPHINCSWallet, and a spend of the
bare ``verifySLHDSA_SHA2_128s`` verifier on a real regtest node. The hybrid
wallet is spent in ``test_sphincs_wallet.py``.

Signing needs the ``slh-dsa`` PyPI package (requirements.txt), an SLH-DSA
implementation independent of this repo.
"""

import pytest

from conftest import (
    assert_only_change_rejected, compile_contract, create_provider, create_funded_wallet, _hash160,
)
from runar import slh_keygen
from runar.sdk import RunarContract, DeployOptions


# Deterministic SLH-DSA-SHA2-128s test public key (32 bytes hex):
# PK.seed[16] || PK.root[16].
SLHDSA_TEST_PK = "00000000000000000000000000000000b253ffb61412a32b56e07eb091eef8c0"
SLHDSA_TEST_PK_HASH = _hash160(bytes.fromhex(SLHDSA_TEST_PK))


CONTRACT_PATH = "examples/ts/sphincs-wallet/SPHINCSWallet.runar.ts"
NAIVE_CONTRACT_PATH = (
    "examples/ts/post-quantum-slhdsa-naive-INSECURE/PostQuantumSLHDSANaiveInsecure.runar.ts"
)


class TestSLHDSA:

    def test_compile(self):
        """Compile the SPHINCSWallet contract — uses the SLH-DSA codegen."""
        artifact = compile_contract(CONTRACT_PATH)
        assert artifact
        assert artifact.contract_name == "SPHINCSWallet"
        assert len(artifact.script) > 0

    def test_script_size_in_range(self):
        """Hybrid ECDSA+SLH-DSA-SHA2-128s scripts are ~150-300 KB."""
        artifact = compile_contract(CONTRACT_PATH)
        script_bytes = len(artifact.script) // 2
        assert 100_000 < script_bytes < 500_000, (
            f"expected 100-500 KB, got {script_bytes} bytes"
        )

    def test_deploy(self):
        """Deploy with ECDSA pubKeyHash + SLH-DSA pubKeyHash."""
        artifact = compile_contract(CONTRACT_PATH)
        provider = create_provider()
        wallet = create_funded_wallet(provider, btc_amount=2.0)

        contract = RunarContract(
            artifact, [wallet["pubKeyHash"], SLHDSA_TEST_PK_HASH],
        )

        # SLH-DSA scripts are huge, so request more dust to cover the deploy.
        txid, _ = contract.deploy(
            provider, wallet["signer"], DeployOptions(satoshis=50_000),
        )
        assert txid
        assert len(txid) == 64

    def test_spend_accepted_tampered_sig_rejected(self):
        """The node runs the ~188 KB verifier: it refuses a signature with one
        bit flipped and accepts the honest one over the same message.

        NAIVE contract: it does not bind the transaction, so it only serves to
        execute the primitive on its own."""
        provider = create_provider()
        wallet = create_funded_wallet(provider)
        kp = slh_keygen("sha2_128s")
        msg = b"runar slh-dsa integration"
        sig = kp.sign(msg)
        tampered = sig[:500] + bytes([sig[500] ^ 0x01]) + sig[501:]

        contract = RunarContract(compile_contract(NAIVE_CONTRACT_PATH), [kp.pk.hex()])
        contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=50_000))

        def spend(slh_sig):
            contract.call("spend", [msg.hex(), slh_sig.hex()], provider, wallet["signer"])

        assert_only_change_rejected(provider, spend, bad=tampered, good=sig)
