package runar.examples.postquantumwotspluswallet;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Addr;
import runar.lang.types.Sha256;
import runar.lang.types.ByteString;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;

import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;
import static runar.lang.Builtins.hash160;
import static runar.lang.Builtins.sha256;
import static runar.lang.Builtins.verifyWOTSPlus;

/**
 * Hybrid ECDSA + RFC 8391 WOTS+ post-quantum wallet. ECDSA binds the spend to
 * the transaction; WOTS+ ({@code verifyWOTSPlus}, XMSS-leaf public key,
 * 104 bytes) signs SHA-256 of the ECDSA signature. The key is committed by
 * SHA-256. One UTXO and one signature per WOTS+ key; sign ECDSA with
 * SIGHASH_ALL. See the .runar.ts twin.
 */
class PostQuantumWOTSPlusWallet extends SmartContract {

    @Readonly Addr ecdsaPubKeyHash;
    @Readonly Sha256 wotsPubKeyHash;

    PostQuantumWOTSPlusWallet(Addr ecdsaPubKeyHash, Sha256 wotsPubKeyHash) {
        super(ecdsaPubKeyHash, wotsPubKeyHash);
        this.ecdsaPubKeyHash = ecdsaPubKeyHash;
        this.wotsPubKeyHash = wotsPubKeyHash;
    }

    @Public
    void spend(ByteString wotsSig, ByteString wotsPubKey, Sig sig, PubKey pubKey) {
        assertThat(hash160(pubKey).equals(this.ecdsaPubKeyHash));
        assertThat(checkSig(sig, pubKey));
        assertThat(sha256(wotsPubKey).equals(this.wotsPubKeyHash));
        assertThat(verifyWOTSPlus(sha256(sig), wotsSig, wotsPubKey));
    }
}
