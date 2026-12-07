// Hybrid ECDSA + RFC 8391 WOTS+ post-quantum wallet. ECDSA binds the spend to
// the transaction; WOTS+ (verifyWOTSPlus, XMSS-leaf public key, 104 bytes)
// signs SHA-256 of the ECDSA signature. The key is committed by SHA-256.
// One UTXO and one signature per WOTS+ key; sign ECDSA with SIGHASH_ALL.
// See the .runar.ts twin for details.
const runar = @import("runar");

pub const PostQuantumWOTSPlusWallet = struct {
    pub const Contract = runar.SmartContract;

    ecdsaPubKeyHash: runar.Addr,
    wotsPubKeyHash: runar.ByteString,

    pub fn init(ecdsaPubKeyHash: runar.Addr, wotsPubKeyHash: runar.ByteString) PostQuantumWOTSPlusWallet {
        return .{
            .ecdsaPubKeyHash = ecdsaPubKeyHash,
            .wotsPubKeyHash = wotsPubKeyHash,
        };
    }

    pub fn spend(
        self: *const PostQuantumWOTSPlusWallet,
        wotsSig: runar.ByteString,
        wotsPubKey: runar.ByteString,
        sig: runar.Sig,
        pubKey: runar.PubKey,
    ) void {
        runar.assert(runar.bytesEq(runar.hash160(pubKey), self.ecdsaPubKeyHash));
        runar.assert(runar.checkSig(sig, pubKey));
        runar.assert(runar.bytesEq(runar.sha256(wotsPubKey), self.wotsPubKeyHash));
        runar.assert(runar.verifyWOTSPlus(runar.sha256(sig), wotsSig, wotsPubKey));
    }
};
