package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

/**
 * F-0595: Json.asLong took a Double through {@code longValue()}, so 12.7 read as
 * 12 and 1e30 as Long.MAX_VALUE, and a malformed artifact loaded with silently
 * shifted slot offsets. A Double is now accepted only when it is integral and in
 * long range. Proves the helper and the artifact loader refuse; does not prove
 * every other numeric consumer (satoshi amounts read through btcToSatoshis are a
 * separate path) and does not restrict sigHashType to the six defined values.
 */
class F0595JsonIntegerTest {

    private static String artifactWith(String extra) {
        return "{"
            + "\"version\":\"runar-v0.1.0\",\"compilerVersion\":\"0.1.0\",\"contractName\":\"C\","
            + "\"script\":\"51\",\"asm\":\"\","
            + "\"abi\":{\"constructor\":{\"params\":[]},\"methods\":[]},"
            + "\"buildTimestamp\":\"2026-05-18T00:00:00.000Z\"" + extra + "}";
    }

    @Test
    void aFractionalDoubleIsNotAnInteger() {
        assertThrows(IllegalArgumentException.class, () -> Json.asLong(Json.parse("12.7")));
        assertThrows(IllegalArgumentException.class, () -> Json.asInt(Json.parse("12.7")));
        assertThrows(IllegalArgumentException.class, () -> Json.asLong(Json.parse("-0.5")));
    }

    @Test
    void anOutOfRangeDoubleIsNotAnInteger() {
        assertThrows(IllegalArgumentException.class, () -> Json.asLong(Json.parse("1e30")));
        assertThrows(IllegalArgumentException.class, () -> Json.asLong(Json.parse("-1e30")));
        // 2^63 is exactly representable as a double and is one past Long.MAX_VALUE.
        assertThrows(IllegalArgumentException.class, () -> Json.asLong(Json.parse("9.223372036854775808E18")));
    }

    @Test
    void anIntegralDoubleInRangeStillReads() {
        assertEquals(12L, Json.asLong(Json.parse("12.0")));
        assertEquals(1000L, Json.asLong(Json.parse("1e3")));
        assertEquals(12, Json.asInt(Json.parse("12")));
    }

    @Test
    void anArtifactWithAFractionalSlotOffsetIsRefused() {
        String json = artifactWith(",\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":3.5}]");
        assertThrows(IllegalArgumentException.class, () -> RunarArtifact.fromJson(json));
    }

    @Test
    void anArtifactWithAFractionalCodeSeparatorIndexIsRefused() {
        String json = artifactWith(",\"codeSeparatorIndex\":4.25");
        assertThrows(IllegalArgumentException.class, () -> RunarArtifact.fromJson(json));
    }

    @Test
    void anArtifactWithAnIntegerSlotOffsetStillLoads() {
        RunarArtifact a = RunarArtifact.fromJson(
            artifactWith(",\"constructorSlots\":[{\"paramIndex\":0,\"byteOffset\":3}]"));
        assertEquals(3, a.constructorSlots().get(0).byteOffset());
    }
}
