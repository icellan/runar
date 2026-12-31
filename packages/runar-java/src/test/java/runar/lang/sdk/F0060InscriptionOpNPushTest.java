package runar.lang.sdk;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * F-0060: a 1-byte inscription field is built as {@code 01 <byte>} in all seven
 * SDKs and read back in that form and as OP_1..OP_16 / OP_1NEGATE. This tier, Go
 * and Zig used to build the opcode form, which stays readable.
 *
 * <p>Proves: for each of the 17 values, an envelope whose data field or
 * content type field is the OP_N opcode parses to exactly what the
 * direct-push form parses to; OP_RESERVED (0x50) and OP_NOP (0x61) are still
 * not pushes; every 1-byte value 0x00..0xff this tier builds round-trips; the
 * builder writes the listed bytes for a 1-byte field and at each change of push
 * form.
 *
 * <p>Does not prove: the other six SDKs (each asserts the same bytes). Java has
 * no strip helper and
 * {@code fromUtxo} does not recover inscriptions, so neither is exercised.
 */
class F0060InscriptionOpNPushTest {

    private static final String HEAD = "0063036f726451"; // OP_FALSE OP_IF PUSH3 "ord" OP_1
    private static final String CT = "0a746578742f706c61696e"; // PUSH10 "text/plain"
    private static final String DATA = "026869"; // PUSH2 "hi"

    private static List<String[]> opN() {
        List<String[]> out = new ArrayList<>();
        for (int n = 1; n <= 16; n++) {
            out.add(new String[] {String.format("%02x", 0x50 + n), String.format("%02x", n)});
        }
        out.add(new String[] {"4f", "81"});
        return out;
    }

    @Test
    void opNInDataField() {
        for (String[] p : opN()) {
            String op = p[0], b = p[1];
            for (String s : new String[] {HEAD + CT + "00" + "01" + b + "68", HEAD + CT + "00" + op + "68"}) {
                assertEquals(new Inscription("text/plain", b), Inscription.parseEnvelope(s), s);
                assertEquals(new Inscription("text/plain", b), Inscription.parseEnvelope("51" + s + "52"), s);
            }
        }
    }

    @Test
    void opNInContentTypeField() {
        for (String[] p : opN()) {
            String op = p[0], b = p[1];
            Inscription want = Inscription.parseEnvelope(HEAD + "01" + b + "00" + DATA + "68");
            assertNotNull(want, b);
            assertEquals(want, Inscription.parseEnvelope(HEAD + op + "00" + DATA + "68"), op);
        }
    }

    @Test
    void neighboursAreNotPushes() {
        for (String op : new String[] {"50", "61"}) {
            assertNull(Inscription.parseEnvelope(HEAD + CT + "00" + op + "68"), op);
            assertNull(Inscription.parseEnvelope(HEAD + op + "00" + DATA + "68"), op);
        }
    }

    @Test
    void everyOneByteValueRoundTrips() {
        for (int i = 0; i < 256; i++) {
            String b = String.format("%02x", i);
            assertEquals(new Inscription("text/plain", b),
                Inscription.parseEnvelope(Inscription.buildEnvelope("text/plain", b)), b);
        }
    }

    @Test
    void builderPushesTheByte() {
        for (String[] p : opN()) {
            String b = p[1];
            assertEquals(HEAD + CT + "00" + "01" + b + "68", Inscription.buildEnvelope("text/plain", b));
            if (b.equals("81")) continue; // not a UTF-8 string, so not a content type
            String ct = String.valueOf((char) Integer.parseInt(b, 16));
            assertEquals(HEAD + "01" + b + "00" + DATA + "68", Inscription.buildEnvelope(ct, "6869"));
        }
    }

    @Test
    void builderPushForms() {
        int[] lengths = {0, 2, 75, 76, 255, 256, 65535, 65536};
        String[] prefixes = {"00", "02", "4b", "4c4c", "4cff", "4d0001", "4dffff", "4e00000100"};
        for (int i = 0; i < lengths.length; i++) {
            String data = "ab".repeat(lengths[i]);
            assertEquals(HEAD + CT + "00" + prefixes[i] + data + "68",
                Inscription.buildEnvelope("text/plain", data), lengths[i] + " bytes");
        }
    }
}
