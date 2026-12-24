package runar.lang.sdk;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * F-0059: the Java SDK built inscription envelopes but had no reader, so
 * nothing it emitted could be parsed back; the other six SDKs could not read
 * an envelope with an empty field (OP_0). {@link Inscription#parseEnvelope}
 * now reads them, with the same grammar as the other six readers.
 *
 * <p>Proves: empty data, empty content type, both empty, and data lengths at
 * each push-opcode boundary (1, 75, 76, 255, 256, 65535, 65536 bytes) parse
 * back, also when the envelope is embedded between other opcodes; scripts
 * without an envelope, truncated envelopes and non-hex input give null.
 *
 * <p>Does not prove: 1-byte payloads 0x01..0x10 / 0x81, which this tier builds
 * as OP_1..OP_16 / OP_1NEGATE (F-0060, a separate item); the 1-byte case here
 * uses 0xff / 0xab. Does not wire the reader into {@code fromUtxo} and adds no
 * strip helper. Builder bytes are unchanged.
 */
class F0059InscriptionEnvelopeParseTest {

    private static void roundTrip(String contentType, String data) {
        String envelope = Inscription.buildEnvelope(contentType, data);
        for (String script : new String[] {envelope, "51" + envelope + "52"}) {
            Inscription got = Inscription.parseEnvelope(script);
            assertNotNull(got, "ct=" + contentType + " len=" + data.length() / 2);
            assertEquals(contentType, got.contentType());
            assertEquals(data, got.data());
        }
    }

    @Test
    void emptyData() {
        assertEquals("0063036f7264510a746578742f706c61696e000068",
            Inscription.buildEnvelope("text/plain", ""));
        roundTrip("text/plain", "");
    }

    @Test
    void emptyContentType() {
        assertEquals("0063036f7264510000020a0b68", Inscription.buildEnvelope("", "0a0b"));
        roundTrip("", "0a0b");
    }

    @Test
    void bothEmpty() {
        assertEquals("0063036f72645100000068", Inscription.buildEnvelope("", ""));
        roundTrip("", "");
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 75, 76, 255, 256, 65535, 65536})
    void pushBoundaries(int n) {
        roundTrip("application/octet-stream", "ff".repeat(n));
        roundTrip("", "ab".repeat(n));
    }

    @Test
    void nonEnvelopeInputsGiveNull() {
        assertNull(Inscription.parseEnvelope("76a914" + "00".repeat(20) + "88ac"));
        String env = Inscription.buildEnvelope("text/plain", "0a0b");
        assertNull(Inscription.parseEnvelope(env.substring(0, env.length() - 2)));
        assertNull(Inscription.parseEnvelope("0063036f726451zz"));
        // OP_PUSHDATA4 declaring 0xffffffff bytes must not overflow or loop.
        assertNull(Inscription.parseEnvelope("4effffffff00"));
        assertNull(Inscription.parseEnvelope("0063036f726451" + "4effffffff"));
    }

    /**
     * F-0059 negative: a push opcode that is not two ASCII hex digits is not
     * OP_0. {@code Character.digit} and {@code Integer.parseInt(.., 16)}
     * accept non-ASCII digits such as fullwidth U+FF10, which would read
     * two U+FF10 chars as 0x00.
     * Proves: an envelope whose content-type or data push byte is non-hex
     * (including fullwidth digits) returns null rather than parsing or
     * throwing. Does not prove anything about strip (Java has no strip helper).
     */
    @ParameterizedTest
    @ValueSource(strings = {
        "0063036f726451zz00zz68",
        "0063036f7264510z000068",
        "0063036f726451 0000068",
        "0063036f726451+0000068",
        "0063036f726451\uFF10\uFF1000\uFF10\uFF1068",
        "0063036f726451000001\uFF10a68",
    })
    void nonHexPushOpcodeDoesNotParse(String script) {
        assertNull(Inscription.parseEnvelope(script));
    }
}
