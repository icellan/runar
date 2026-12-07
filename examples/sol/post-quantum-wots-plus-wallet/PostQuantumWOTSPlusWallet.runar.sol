pragma runar ^0.1.0;

// Hybrid ECDSA + RFC 8391 WOTS+ post-quantum wallet. ECDSA binds the spend to
// the transaction; WOTS+ (verifyWOTSPlus, XMSS-leaf public key, 104 bytes)
// signs SHA-256 of the ECDSA signature. The key is committed by SHA-256.
// One UTXO and one signature per WOTS+ key; sign ECDSA with SIGHASH_ALL.
// See the .runar.ts twin for details.
contract PostQuantumWOTSPlusWallet is SmartContract {
    Addr immutable ecdsaPubKeyHash;
    ByteString immutable wotsPubKeyHash;

    constructor(Addr _ecdsaPubKeyHash, ByteString _wotsPubKeyHash) {
        ecdsaPubKeyHash = _ecdsaPubKeyHash;
        wotsPubKeyHash = _wotsPubKeyHash;
    }

    function spend(ByteString wotsSig, ByteString wotsPubKey, Sig sig, PubKey pubKey) public {
        require(hash160(pubKey) == this.ecdsaPubKeyHash);
        require(checkSig(sig, pubKey));
        require(sha256(wotsPubKey) == this.wotsPubKeyHash);
        require(verifyWOTSPlus(sha256(sig), wotsSig, wotsPubKey));
    }
}
