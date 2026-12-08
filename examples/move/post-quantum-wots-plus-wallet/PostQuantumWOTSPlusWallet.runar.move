// Hybrid ECDSA + RFC 8391 WOTS+ post-quantum wallet. ECDSA binds the spend to
// the transaction; WOTS+ (verifyWOTSPlus, XMSS-leaf public key, 104 bytes)
// signs SHA-256 of the ECDSA signature. The key is committed by SHA-256.
// One UTXO and one signature per WOTS+ key; sign ECDSA with SIGHASH_ALL.
// See the .runar.ts twin for details.
module PostQuantumWOTSPlusWallet {
    use runar::types::{Addr, Sig, PubKey, ByteString, Sha256};
    use runar::crypto::{hash160, sha256, check_sig, verifyWOTSPlus};

    struct PostQuantumWOTSPlusWallet {
        ecdsa_pub_key_hash: Addr,
        wots_pub_key_hash: Sha256,
    }

    public fun spend(contract: &PostQuantumWOTSPlusWallet, wots_sig: ByteString, wots_pub_key: ByteString, sig: Sig, pub_key: PubKey) {
        assert!(hash160(pub_key) == contract.ecdsa_pub_key_hash, 0);
        assert!(check_sig(sig, pub_key), 0);
        assert!(sha256(wots_pub_key) == contract.wots_pub_key_hash, 0);
        assert!(verifyWOTSPlus(sha256(sig), wots_sig, wots_pub_key), 0);
    }
}
