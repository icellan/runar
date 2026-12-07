"""Hybrid ECDSA + RFC 8391 WOTS+ post-quantum wallet.

ECDSA binds the spend to the transaction; WOTS+ (verify_wots_plus, XMSS-leaf
public key, 104 bytes) signs SHA-256 of the ECDSA signature. See the
.runar.ts twin for details.
The key is committed by SHA-256. One UTXO and one signature per WOTS+ key;
sign ECDSA with SIGHASH_ALL.
"""

from runar import SmartContract, ByteString, Addr, Sig, PubKey, public, assert_, hash160, sha256, check_sig, verify_wots_plus


class PostQuantumWOTSPlusWallet(SmartContract):
    ecdsa_pub_key_hash: Addr
    wots_pub_key_hash: ByteString

    def __init__(self, ecdsa_pub_key_hash: Addr, wots_pub_key_hash: ByteString):
        super().__init__(ecdsa_pub_key_hash, wots_pub_key_hash)
        self.ecdsa_pub_key_hash = ecdsa_pub_key_hash
        self.wots_pub_key_hash = wots_pub_key_hash

    @public
    def spend(self, wots_sig: ByteString, wots_pub_key: ByteString, sig: Sig, pub_key: PubKey):
        assert_(hash160(pub_key) == self.ecdsa_pub_key_hash)
        assert_(check_sig(sig, pub_key))
        assert_(sha256(wots_pub_key) == self.wots_pub_key_hash)
        assert_(verify_wots_plus(sha256(sig), wots_sig, wots_pub_key))
