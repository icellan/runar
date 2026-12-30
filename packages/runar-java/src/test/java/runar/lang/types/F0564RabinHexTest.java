package runar.lang.types;

import java.math.BigInteger;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-0564: the Rabin hex helpers were big-endian, while the native verifiers of
 * the other SDKs read Rabin bytes as little-endian and the script takes a
 * little-endian Script number; {@code toHex} could also have an odd length.
 *
 * <p>Proves: {@code fromHex} reads little-endian with or without the Script
 * number's sign byte, {@code toHex} writes the Script number, and the two agree.
 * Does not prove: anything about verification, which takes the BigInteger.
 */
class F0564RabinHexTest {

    @Test
    void hexIsALittleEndianScriptNumber() {
        // {value (big-endian hex), Script number}
        String[][] vectors = {
            {"0", ""}, {"5", "05"}, {"123", "2301"}, {"80", "8000"},
            {"1234567890abcdef", "efcdab9078563412"}, {"ff01", "01ff00"},
        };
        for (String[] v : vectors) {
            BigInteger n = new BigInteger(v[0], 16);
            assertEquals(v[1], new RabinPubKey(n).toHex());
            assertEquals(v[1], new RabinSig(n).toHex());
            assertEquals(n, RabinPubKey.fromHex(v[1]).value());
            assertEquals(n, RabinSig.fromHex(v[1]).value());
        }
        // Without the sign byte, as Go's RabinSignToBytes writes it.
        assertEquals(BigInteger.valueOf(0xff01), RabinPubKey.fromHex("01ff").value());
        assertEquals(BigInteger.valueOf(0xff01), RabinSig.fromHex("01ff").value());
    }

    @Test
    void toStringStaysTheNumber() {
        assertEquals("RabinPubKey(0x123)", new RabinPubKey(BigInteger.valueOf(0x123)).toString());
        assertEquals("RabinSig(0x123)", new RabinSig(BigInteger.valueOf(0x123)).toString());
    }

    @Test
    void aNegativeValueHasNoHex() {
        assertThrows(IllegalStateException.class, () -> new RabinPubKey(BigInteger.valueOf(-5)).toHex());
        assertThrows(IllegalStateException.class, () -> new RabinSig(BigInteger.valueOf(-5)).toHex());
    }
}
