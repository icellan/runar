"""
PostQuantumWallet integration test -- Hybrid ECDSA + WOTS+ contract.

Security Model: Two-Layer Authentication
=========================================

This contract creates a quantum-resistant spending path by combining
classical ECDSA with WOTS+ (Winternitz One-Time Signature):

1. **ECDSA** proves the signature commits to this specific transaction
   (via OP_CHECKSIG over the sighash preimage).
2. **WOTS+** proves the ECDSA signature was authorized by the WOTS key
   holder -- the ECDSA signature bytes ARE the message that WOTS signs.

A quantum attacker who can break ECDSA could forge a valid ECDSA
signature, but they cannot produce a valid WOTS+ signature over their
forged sig without knowing the WOTS secret key.

Constructor
    - ecdsaPubKeyHash: Addr -- 20-byte HASH160 of compressed ECDSA public key
    - wotsPubKeyHash: ByteString -- 20-byte HASH160 of 64-byte WOTS+ public key

Method: spend(wotsSig, wotsPubKey, sig, pubKey)
    - wotsSig: 2,144-byte WOTS+ signature (67 chains x 32 bytes)
    - wotsPubKey: 64-byte WOTS+ public key (pubSeed[32] || pkRoot[32])
    - sig: ~72-byte DER-encoded ECDSA signature + sighash flag
    - pubKey: 33-byte compressed ECDSA public key

Script Size
    ~10 KB -- dominated by the inline WOTS+ verification logic.
"""

import pytest

from conftest import (
    compile_contract, create_provider, create_funded_wallet,
    wots_keygen, wots_sign, _hash160, assert_only_change_rejected,
)
from runar.sdk import RunarContract, DeployOptions, insert_unlocking_script
from runar.sdk.state import encode_push_data


def _deploy_and_sign_spend(provider, wallet, kp):
    """Deploy the wallet and build the ECDSA-signed transaction that spends it.

    ``contract.call()`` cannot drive this contract: the WOTS+ signature is an
    ordinary ByteString argument that must cover the ECDSA signature bytes, and
    call() only produces those after the arguments are fixed. So the spend is
    built by hand, as integration/go/wots_test.go does: one input (the contract
    UTXO), one P2PKH output, sign, then WOTS-sign the signature.

    Returns ``(ecdsa_sig_bytes, unlock)`` where ``unlock(wots_sig)`` gives the
    raw transaction hex carrying <wotsSig> <wotsPK> <ecdsaSig> <ecdsaPubKey>.
    The unlocking script is not part of the BIP-143 preimage, so the ECDSA
    signature stays valid whatever ``unlock`` attaches.
    """
    artifact = compile_contract("examples/ts/post-quantum-wallet/PostQuantumWallet.runar.ts")
    wots_pk_hash = _hash160(bytes.fromhex(kp["pk"]))
    contract = RunarContract(artifact, [wallet["pubKeyHash"], wots_pk_hash])
    contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=10000))
    # Contract is deployed with correct hash commitments
    assert contract.get_utxo() is not None
    utxo = contract.get_utxo()

    receiver = "76a914" + wallet["pubKeyHash"] + "88ac"
    unsigned = (
        "01000000" + "01"
        + bytes.fromhex(utxo.txid)[::-1].hex() + utxo.output_index.to_bytes(4, "little").hex()
        + "00" + "ffffffff"
        + "01" + (9000).to_bytes(8, "little").hex() + f"{len(receiver) // 2:02x}" + receiver
        + "00000000"
    )
    ecdsa_sig_hex = wallet["signer"].sign(unsigned, 0, utxo.script, utxo.satoshis)

    def unlock(wots_sig: bytes) -> str:
        return insert_unlocking_script(
            unsigned, 0,
            encode_push_data(wots_sig.hex()) + encode_push_data(kp["pk"])
            + encode_push_data(ecdsa_sig_hex) + encode_push_data(wallet["pubKeyHex"]),
        )

    return bytes.fromhex(ecdsa_sig_hex), unlock


def _test_keypair():
    seed = bytearray(32)
    seed[0] = 0x42
    pub_seed = bytearray(32)
    pub_seed[0] = 0x01
    return wots_keygen(bytes(seed), bytes(pub_seed))


class TestPostQuantumWallet:

    def test_compile(self):
        """Compile the PostQuantumWallet contract."""
        artifact = compile_contract("examples/ts/post-quantum-wallet/PostQuantumWallet.runar.ts")
        assert artifact
        assert artifact.contract_name == "PostQuantumWallet"
        assert len(artifact.script) > 0

    def test_script_size(self):
        """Hybrid ECDSA+WOTS+ scripts should be approximately 10 KB."""
        artifact = compile_contract("examples/ts/post-quantum-wallet/PostQuantumWallet.runar.ts")
        script_bytes = len(artifact.script) // 2
        assert script_bytes > 5000
        assert script_bytes < 50000

    def test_deploy(self):
        """Deploy with ECDSA pubkey hash + WOTS+ pubkey hash."""
        artifact = compile_contract("examples/ts/post-quantum-wallet/PostQuantumWallet.runar.ts")

        provider = create_provider()
        wallet = create_funded_wallet(provider)

        # Generate WOTS+ keypair from a deterministic seed
        seed = bytearray(32)
        seed[0] = 0x42
        seed = bytes(seed)
        pub_seed = bytearray(32)
        pub_seed[0] = 0x01
        pub_seed = bytes(pub_seed)

        kp = wots_keygen(seed, pub_seed)

        # WOTS pubkey hash: hash160 of 64-byte pk (pubSeed || pkRoot)
        wots_pk_hash = _hash160(bytes.fromhex(kp["pk"]))

        # Constructor: (ecdsaPubKeyHash, wotsPubKeyHash)
        contract = RunarContract(artifact, [wallet["pubKeyHash"], wots_pk_hash])

        txid, _ = contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=10000))
        assert txid
        assert isinstance(txid, str)
        assert len(txid) == 64

    def test_deploy_different_seed(self):
        """Deploy with a different seed produces a different WOTS+ public key."""
        artifact = compile_contract("examples/ts/post-quantum-wallet/PostQuantumWallet.runar.ts")

        provider = create_provider()
        wallet = create_funded_wallet(provider)

        seed = bytearray(32)
        seed[0] = 0x99
        seed[1] = 0xAB
        seed = bytes(seed)
        pub_seed = bytearray(32)
        pub_seed[0] = 0x02
        pub_seed = bytes(pub_seed)

        kp = wots_keygen(seed, pub_seed)
        wots_pk_hash = _hash160(bytes.fromhex(kp["pk"]))

        contract = RunarContract(artifact, [wallet["pubKeyHash"], wots_pk_hash])

        txid, _ = contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=10000))
        assert txid

    def test_spend_valid_sig(self):
        """Deploy, then broadcast a spend carrying a valid ECDSA + WOTS+ pair.

        The node executes the ~10 KB locking script and must accept. Proves the
        compiled verifyWOTS accepts an honest signature over the ECDSA
        signature bytes; the signer is this suite's own conftest helper, not an
        independent implementation.
        """
        provider = create_provider()
        wallet = create_funded_wallet(provider)
        kp = _test_keypair()

        ecdsa_sig, unlock = _deploy_and_sign_spend(provider, wallet, kp)

        # WOTS+ signs the ECDSA signature bytes (DER + sighash flag).
        txid = provider.broadcast(unlock(wots_sign(ecdsa_sig, kp["sk"], kp["pubSeed"])))
        assert len(txid) == 64

    def test_spend_wots_over_other_message_rejected(self):
        """Control for test_spend_valid_sig, and the attack the contract stops:
        a valid ECDSA signature the WOTS+ key holder never authorised. The
        WOTS+ signature is genuine but covers different bytes, so the ECDSA
        half verifies and only verifyWOTS can refuse the spend.
        """
        provider = create_provider()
        wallet = create_funded_wallet(provider)
        kp = _test_keypair()

        ecdsa_sig, unlock = _deploy_and_sign_spend(provider, wallet, kp)

        other = bytearray(ecdsa_sig)
        other[0] ^= 0xFF

        def spend(message):
            provider.broadcast(unlock(wots_sign(message, kp["sk"], kp["pubSeed"])))

        assert_only_change_rejected(provider, spend, bad=bytes(other), good=ecdsa_sig)
