package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.math.BigInteger;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * F-1420: the SDK ANF interpreter reads {@code data[i]} as the script does, the
 * unsigned value of one byte, and throws when there is no byte at {@code i}. The
 * call used to evaluate to null. The vectors are executed on the Spend engine by
 * conformance/negatives/f1420-bytestring-index-parity.test.ts.
 */
class F1420AnfByteStringIndexTest {

    private static Object byteAt(String data, BigInteger i) {
        return AnfInterpreter.evalCall("__array_access", List.of(data, i), null, null);
    }

    @Test
    void theByteIsUnsigned() {
        long[] want = {0, 127, 128, 255};
        for (int i = 0; i < want.length; i++) {
            assertEquals(BigInteger.valueOf(want[i]), byteAt("007f80ff", BigInteger.valueOf(i)));
        }
    }

    @Test
    void anIndexWithoutAByteThrows() {
        for (long i : new long[] {4, 5, -1, 1L << 32}) {
            Exception e = assertThrows(ArithmeticException.class, () -> byteAt("007f80ff", BigInteger.valueOf(i)));
            assertEquals("index " + i + " is outside a ByteString of 4 bytes", e.getMessage());
        }
        assertThrows(ArithmeticException.class, () -> byteAt("007f80ff", BigInteger.ONE.shiftLeft(64)));
        assertThrows(ArithmeticException.class, () -> byteAt("", BigInteger.ZERO));
    }
}
