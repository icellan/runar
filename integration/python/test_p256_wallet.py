"""
P-256 hybrid-wallet integration tests -- compile, deploy and spend
``examples/ts/p256-wallet/P256Wallet.runar.ts`` on a real regtest node.

A deploy never runs the locking script, so the spend legs are what execute the
compiled verifyECDSA_P256. The signer is ``runar``'s own Python implementation.
"""

import secrets

import pytest

from conftest import (
    assert_only_change_rejected, compile_contract, create_provider, create_funded_wallet,
    deploy_hybrid_and_sign, _hash160,
)
from runar import p256_keygen, p256_sign
from runar.sdk import RunarContract, DeployOptions


CONTRACT_PATH = "examples/ts/p256-wallet/P256Wallet.runar.ts"


class TestP256Wallet:

    def test_compile(self):
        artifact = compile_contract(CONTRACT_PATH)
        assert artifact
        assert artifact.contract_name == "P256Wallet"
        assert len(artifact.script) > 0

    def test_script_size_in_p256_range(self):
        """Hybrid ECDSA+P-256 scripts compile to ~500 KB-1 MB depending on
        peephole pass; this just checks an order-of-magnitude bound."""
        artifact = compile_contract(CONTRACT_PATH)
        script_bytes = len(artifact.script) // 2
        assert script_bytes > 100_000, (
            f"expected >100 KB, got {script_bytes} bytes"
        )

    def test_deploy_with_random_p256_pubkey_hash(self):
        artifact = compile_contract(CONTRACT_PATH)
        provider = create_provider()
        wallet = create_funded_wallet(provider)

        # Random 33-byte compressed P-256 pubkey for the hash commitment.
        fake_p256_pubkey = bytes([0x02]) + secrets.token_bytes(32)
        p256_pkh = _hash160(fake_p256_pubkey)

        contract = RunarContract(artifact, [wallet["pubKeyHash"], p256_pkh])
        txid, _ = contract.deploy(
            provider, wallet["signer"], DeployOptions(satoshis=50_000),
        )
        assert txid
        assert len(txid) == 64

    def test_spend_accepted_unauthorised_ecdsa_rejected(self):
        """The attack the contract stops: a valid ECDSA signature the P-256 key
        holder never authorised. The P-256 signature is genuine but covers
        different bytes, so only verifyECDSA_P256 can refuse the spend. The
        honest signature is then accepted."""
        provider = create_provider()
        wallet = create_funded_wallet(provider)
        kp = p256_keygen()

        ecdsa_sig, unlock = deploy_hybrid_and_sign(provider, wallet, CONTRACT_PATH, kp.pk_compressed)
        other = bytes([ecdsa_sig[0] ^ 0xFF]) + ecdsa_sig[1:]

        def spend(message):
            provider.broadcast(unlock(p256_sign(message, kp.sk)))

        assert_only_change_rejected(provider, spend, bad=other, good=ecdsa_sig)
