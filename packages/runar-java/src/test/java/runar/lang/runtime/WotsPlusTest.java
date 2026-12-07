package runar.lang.runtime;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import runar.lang.Builtins;
import runar.lang.types.ByteString;

/**
 * RFC 8391 WOTS+ against bytes emitted by the RFC reference implementation
 * (xmss-reference 171ccbd): tests/vectors/wots-rfc8391/.
 */
class WotsPlusTest {

    private static final HexFormat HEX = HexFormat.of();

    private static String field(String obj, String key) {
        Matcher m = Pattern.compile("\"" + key + "\": \"([0-9a-f]*)\"").matcher(obj);
        if (!m.find()) throw new AssertionError("missing " + key);
        return m.group(1);
    }

    @Test
    void matchesRfcReferenceByteForByte() throws Exception {
        checkVectorFile("xmss-reference-vectors.json", 5);
    }

    /** Deterministic random vectors (random seeds, digests, all five address words). */
    @Test
    void matchesRandomReferenceVectors() throws Exception {
        checkVectorFile("xmss-reference-random-vectors.json", 24);
    }

    private static void checkVectorFile(String name, int want) throws Exception {
        String raw = Files.readString(Path.of("../../tests/vectors/wots-rfc8391/" + name));
        String[] objs = raw.split("\"name\"");
        assertEquals(want + 1, objs.length, want + " reference vectors in " + name);
        for (int k = 1; k < objs.length; k++) {
            String o = objs[k];
            byte[] sk = HEX.parseHex(field(o, "skSeed"));
            byte[] ps = HEX.parseHex(field(o, "pubSeed"));
            byte[] msg = HEX.parseHex(field(o, "msg"));
            byte[] ots = Arrays.copyOf(HEX.parseHex(field(o, "otsAddr")), 20);
            byte[] lt = Arrays.copyOf(HEX.parseHex(field(o, "ltreeAddr")), 20);
            assertArrayEquals(HEX.parseHex(field(o, "pk")), WotsPlus.pkGen(sk, ps, ots));
            byte[] pk = WotsPlus.keygen(sk, ps, ots, lt);
            assertArrayEquals(HEX.parseHex(field(o, "leaf")), Arrays.copyOfRange(pk, 72, 104));
            assertArrayEquals(HEX.parseHex(field(o, "sig")), WotsPlus.sign(msg, sk, ps, ots));
            assertTrue(WotsPlus.verify(msg, HEX.parseHex(field(o, "sig")), pk));
        }
    }

    @Test
    void rejectsTamperAndWrongLengths() {
        byte[] sk = new byte[32];
        Arrays.fill(sk, (byte) 7);
        byte[] ps = new byte[32];
        Arrays.fill(ps, (byte) 9);
        byte[] pk = WotsPlus.keygen(sk, ps, new byte[20], new byte[20]);
        byte[] msg = new byte[32];
        Arrays.fill(msg, (byte) 0x42);
        byte[] sig = WotsPlus.sign(msg, sk, ps, new byte[20]);
        assertTrue(WotsPlus.verify(msg, sig, pk));
        byte[] bad = sig.clone();
        bad[100] ^= 1;
        assertFalse(WotsPlus.verify(msg, bad, pk));
        byte[] other = msg.clone();
        other[0] ^= 1;
        assertFalse(WotsPlus.verify(other, sig, pk));
        assertFalse(WotsPlus.verify(Arrays.copyOf(msg, 33), sig, pk));
        assertFalse(WotsPlus.verify(Arrays.copyOf(msg, 31), sig, pk));
        assertFalse(WotsPlus.verify(msg, Arrays.copyOf(sig, 2145), pk));
        assertFalse(WotsPlus.verify(msg, sig, Arrays.copyOf(pk, 103)));
    }

    @Test
    void builtinRoutesToTheRealVerifierInsideTheSimulator() {
        byte[] sk = new byte[32];
        byte[] ps = new byte[32];
        ps[0] = 1;
        byte[] pk = WotsPlus.keygen(sk, ps, new byte[20], new byte[20]);
        byte[] msg = new byte[32];
        byte[] sig = WotsPlus.sign(msg, sk, ps, new byte[20]);
        assertTrue(MockCrypto.verifyWOTSPlus(new ByteString(msg), new ByteString(sig), new ByteString(pk)));
        sig[0] ^= 1;
        assertFalse(MockCrypto.verifyWOTSPlus(new ByteString(msg), new ByteString(sig), new ByteString(pk)));
    }
}
