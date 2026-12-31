"""
SHA-256 ``sha256Compress`` integration tests -- compile, deploy and spend
``examples/ts/sha256-compress/Sha256CompressTest.runar.ts``.

The expected value comes from ``hashlib``: compressing the padded single block
of "abc" from the SHA-256 IV is SHA-256("abc"). The full reference-vector
matrix is in ``integration/ts/sha256-compress.test.ts``.
"""

import hashlib

import pytest

from conftest import (
    assert_only_change_rejected, compile_contract, create_provider, create_funded_wallet,
)
from runar.sdk import RunarContract, DeployOptions


CONTRACT_PATH = "examples/ts/sha256-compress/Sha256CompressTest.runar.ts"

SHA256_IV = "6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19"
# "abc" padded per FIPS 180-4: 0x80, zeros to 56 bytes, 8-byte big-endian bit length.
ABC_BLOCK = (b"abc\x80" + bytes(52) + (24).to_bytes(8, "big")).hex()
ABC_DIGEST = hashlib.sha256(b"abc").hexdigest()


def _flip_first_bit(hex_digest: str) -> str:
    return f"{int(hex_digest[:2], 16) ^ 0x01:02x}" + hex_digest[2:]


class TestSha256Compress:

    def test_compile(self):
        artifact = compile_contract(CONTRACT_PATH)
        assert artifact
        assert artifact.contract_name == "Sha256CompressTest"
        assert len(artifact.script) > 0

    def test_script_is_inlined_compression(self):
        """sha256Compress inlined should yield ~20-30 KB of script."""
        artifact = compile_contract(CONTRACT_PATH)
        script_bytes = len(artifact.script) // 2
        # Generous bounds — exact size drifts with peephole optimisation.
        assert 10_000 < script_bytes < 100_000, (
            f"expected 10-100 KB, got {script_bytes} bytes"
        )

    def test_deploy_with_zero_expected_digest(self):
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

    def test_spend_abc_block_accepted_wrong_digest_rejected(self):
        """The node refuses the call when the committed digest is one bit off,
        and accepts the same call when it is right."""
        provider = create_provider()
        wallet = create_funded_wallet(provider)

        def spend(_expected, contract):
            contract.call("verify", [SHA256_IV, ABC_BLOCK], provider, wallet["signer"])

        assert_only_change_rejected(
            provider, spend, bad=_flip_first_bit(ABC_DIGEST), good=ABC_DIGEST,
            deploy=lambda expected: self._deploy(provider, wallet, expected),
        )
