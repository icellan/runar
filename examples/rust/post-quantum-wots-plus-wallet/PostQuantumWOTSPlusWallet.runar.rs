// Hybrid ECDSA + RFC 8391 WOTS+ post-quantum wallet. ECDSA binds the spend to
// the transaction; WOTS+ (verify_wots_plus, XMSS-leaf public key, 104 bytes)
// signs SHA-256 of the ECDSA signature. The key is committed by SHA-256.
// One UTXO and one signature per WOTS+ key; sign ECDSA with SIGHASH_ALL.
// See the .runar.ts twin for details.
use runar::prelude::*;

#[runar::contract]
pub struct PostQuantumWOTSPlusWallet {
    #[readonly]
    pub ecdsa_pub_key_hash: Addr,
    #[readonly]
    pub wots_pub_key_hash: ByteString,
}

impl PostQuantumWOTSPlusWallet {
    pub fn spend(&self, wots_sig: &ByteString, wots_pub_key: &ByteString, sig: &Sig, pub_key: &PubKey) {
        assert!(hash160(pub_key) == self.ecdsa_pub_key_hash);
        assert!(check_sig(sig, pub_key));
        assert!(sha256(wots_pub_key) == self.wots_pub_key_hash);
        assert!(verify_wots_plus(&sha256(sig), wots_sig, wots_pub_key));
    }
}
