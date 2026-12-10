package runar.examples.postquantumwotspluswallet;

import org.junit.jupiter.api.Test;
import runar.lang.runtime.ContractSimulator;
import runar.lang.runtime.MockCrypto;
import runar.lang.runtime.WotsPlus;
import runar.lang.types.Addr;
import runar.lang.types.ByteString;
import runar.lang.types.PubKey;
import runar.lang.types.Sha256;
import runar.lang.types.Sig;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * {@link PostQuantumWOTSPlusWallet} through {@link ContractSimulator}. The
 * WOTS+ layer is real RFC 8391 ({@link WotsPlus}, pinned to the RFC reference
 * implementation); {@code checkSig} is mocked by the simulator, so the ECDSA
 * layer is exercised end to end only by the conformance suite.
 */
class PostQuantumWOTSPlusWalletTest {

    private static final PubKey PK = PubKey.fromHex(
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    private static final Sig SIG = Sig.fromHex("30440220" + "00".repeat(32) + "0220" + "00".repeat(32));

    private static byte[] filled(int b, int n) {
        byte[] out = new byte[n];
        Arrays.fill(out, (byte) b);
        return out;
    }

    private static final byte[] SK_SEED = filled(0x42, 32);
    private static final byte[] PUB_SEED = filled(0x13, 32);
    private static final byte[] OTS = new byte[20];
    private static final byte[] LTREE = new byte[20];
    static {
        OTS[19] = 3;                  // OTS address type 0, leaf 3
        LTREE[15] = 1; LTREE[19] = 3; // L-tree address type 1, leaf 3
    }
    private static final byte[] WOTS_PK = WotsPlus.keygen(SK_SEED, PUB_SEED, OTS, LTREE);

    private ContractSimulator wallet() {
        Addr ecdsaPubKeyHash = MockCrypto.hash160(PK);
        Sha256 wotsPubKeyHash = new Sha256(MockCrypto.sha256(new ByteString(WOTS_PK)).toByteArray());
        return ContractSimulator.stateless(new PostQuantumWOTSPlusWallet(ecdsaPubKeyHash, wotsPubKeyHash));
    }

    private static byte[] digestOfSig() {
        return MockCrypto.sha256(new ByteString(SIG.toByteArray())).toByteArray();
    }

    @Test
    void spendSucceedsWithHonestWotsPlusSignature() {
        byte[] wotsSig = WotsPlus.sign(digestOfSig(), SK_SEED, PUB_SEED, OTS);
        assertDoesNotThrow(() ->
            wallet().call("spend", new ByteString(wotsSig), new ByteString(WOTS_PK), SIG, PK));
    }

    @Test
    void spendFailsOnTamperedWotsPlusSignature() {
        byte[] wotsSig = WotsPlus.sign(digestOfSig(), SK_SEED, PUB_SEED, OTS);
        wotsSig[100] ^= (byte) 0xff;
        assertThrows(AssertionError.class, () ->
            wallet().call("spend", new ByteString(wotsSig), new ByteString(WOTS_PK), SIG, PK));
    }

    @Test
    void spendFailsOnWotsPlusOverADifferentDigest() {
        byte[] wotsSig = WotsPlus.sign(filled(0x77, 32), SK_SEED, PUB_SEED, OTS);
        assertThrows(AssertionError.class, () ->
            wallet().call("spend", new ByteString(wotsSig), new ByteString(WOTS_PK), SIG, PK));
    }
}
