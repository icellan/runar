package runar.integration;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Node-free well-formedness check for the data-output payload that
 * {@link PrivateHelperOutputsIntegrationTest} feeds to {@code log()} (F-0587).
 *
 * <p>The payload is {@code OP_RETURN <push>}. It declared a 7-byte push but
 * carried 6 bytes of data, so the script was a truncated push and the
 * integration test passed only because the node does not parse data after
 * OP_RETURN. This asserts the declared length equals the remaining byte count.
 * It does not prove the node accepts the output.
 */
class PrivateHelperLogPayloadTest {

    @Test
    @DisplayName("F-0587: the log() payload's declared push length equals its remaining byte count")
    void logPayloadPushIsWellFormed() {
        String hex = PrivateHelperOutputsIntegrationTest.LOG_PAYLOAD;
        assertTrue(hex.matches("(?:[0-9a-f]{2})+"), hex);
        assertEquals("6a", hex.substring(0, 2), "must start with OP_RETURN");
        int declared = Integer.parseInt(hex.substring(2, 4), 16);
        assertTrue(declared > 0 && declared < 0x4c, "direct push expected: " + declared);
        int remaining = (hex.length() - 4) / 2;
        assertEquals(declared, remaining, "declared push length vs data bytes in " + hex);
    }
}
