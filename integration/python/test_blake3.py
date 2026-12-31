"""
BLAKE3 integration tests -- compile, deploy and spend the
``examples/ts/blake3/Blake3Test.runar.ts`` reference contract.

The digests are pinned published BLAKE3 values, not derived from this repo's
code. The full reference-vector matrix is in ``integration/ts/blake3.test.ts``.
"""

import hashlib

import pytest

from conftest import (
    assert_only_change_rejected, compile_contract, create_provider, create_funded_wallet,
)
from runar.sdk import RunarContract, DeployOptions


CONTRACT_PATH = "examples/ts/blake3/Blake3Test.runar.ts"

# The BLAKE3 IV as a chaining value: eight little-endian 32-bit words.
BLAKE3_IV = "67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b"
# BLAKE3("abc").
ABC_DIGEST = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
# BLAKE3 of the 64 bytes 0x00..0x3f, the official test vectors' 64-byte input.
KAT_BLOCK = bytes(range(64)).hex()
KAT_DIGEST = "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"


def _flip_first_bit(hex_digest: str) -> str:
    return f"{int(hex_digest[:2], 16) ^ 0x01:02x}" + hex_digest[2:]


class TestBlake3:

    def test_compile(self):
        artifact = compile_contract(CONTRACT_PATH)
        assert artifact
        assert artifact.contract_name == "Blake3Test"
        assert len(artifact.script) > 0

    def test_script_size_is_in_blake3_range(self):
        """Blake3Compress + Blake3Hash inlined yields ~20-30 KB."""
        artifact = compile_contract(CONTRACT_PATH)
        script_bytes = len(artifact.script) // 2
        assert 10_000 < script_bytes < 100_000, (
            f"expected 10-100 KB, got {script_bytes} bytes"
        )

    def test_deploy_with_zero_digest(self):
        """Deploy locking the contract to a 32-byte zero ``expected`` value.

        We don't spend in this test because that requires a known on-chain
        BLAKE3 digest; the spend tests below commit to one.
        """
        artifact = compile_contract(CONTRACT_PATH)
        provider = create_provider()
        wallet = create_funded_wallet(provider)

        zero_digest = "00" * 32
        contract = RunarContract(artifact, [zero_digest])
        txid, _ = contract.deploy(
            provider, wallet["signer"], DeployOptions(satoshis=10_000),
        )
        assert txid
        assert len(txid) == 64

    @staticmethod
    def _deploy(provider, wallet, expected):
        contract = RunarContract(compile_contract(CONTRACT_PATH), [expected])
        contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=50_000))
        return contract

    def test_spend_hash_abc_accepted_wrong_digest_rejected(self):
        """The node refuses the call when the committed digest is one bit off,
        and accepts the same call when it is right."""
        provider = create_provider()
        wallet = create_funded_wallet(provider)

        def spend(_expected, contract):
            contract.call("verifyHash", [b"abc".hex()], provider, wallet["signer"])

        assert_only_change_rejected(
            provider, spend, bad=_flip_first_bit(ABC_DIGEST), good=ABC_DIGEST,
            deploy=lambda expected: self._deploy(provider, wallet, expected),
        )

    def test_spend_compress_full_block_accepted_wrong_digest_rejected(self):
        """The node refuses the call when the committed digest is one bit off,
        and accepts the same call when it is right."""
        provider = create_provider()
        wallet = create_funded_wallet(provider)

        def spend(_expected, contract):
            contract.call("verifyCompress", [BLAKE3_IV, KAT_BLOCK], provider, wallet["signer"])

        assert_only_change_rejected(
            provider, spend, bad=_flip_first_bit(KAT_DIGEST), good=KAT_DIGEST,
            deploy=lambda expected: self._deploy(provider, wallet, expected),
        )
