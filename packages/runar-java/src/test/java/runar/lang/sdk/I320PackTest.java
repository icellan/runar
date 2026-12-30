package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import runar.lang.runtime.MockCrypto;
import runar.lang.types.ByteString;

// #320: pack(n) is the MINIMAL script-number encoding (OP_BIN2NUM OP_SIZE OP_NUM2BIN)
// and unpack is OP_BIN2NUM. Expected bytes are hand-written; the compiled script is
// run against the same ones in conformance/negatives/i320-pack-minimal-encoding-parity.test.ts.
// The `<<` case hands pack a NON-minimal stack value (2 << 8 leaves [0x00]), which
// OP_BIN2NUM accepts, so the interpreter's minimal-operand gate must not refuse it.
class I320PackTest {

    private static final Map<BigInteger, String> VECTORS = Map.ofEntries(
        Map.entry(BigInteger.valueOf(0), ""),
        Map.entry(BigInteger.valueOf(5), "05"),
        Map.entry(BigInteger.valueOf(-1), "81"),
        Map.entry(BigInteger.valueOf(127), "7f"),
        Map.entry(BigInteger.valueOf(128), "8000"),
        Map.entry(BigInteger.valueOf(-127), "ff"),
        Map.entry(BigInteger.valueOf(-128), "8080"),
        Map.entry(BigInteger.valueOf(255), "ff00"),
        Map.entry(BigInteger.valueOf(256), "0001"),
        Map.entry(BigInteger.valueOf(-32768), "008080"),
        Map.entry(BigInteger.ONE.shiftLeft(64), "000000000000000001"));

    private static Map<String, Object> bind(String name, Map<String, Object> value) {
        return Map.of("name", name, "value", value);
    }

    /** `r = func(a)`, or `r = func(a << b)` when {@code shift}. */
    private static Object run(String func, boolean shift, Object a, long b, String paramType, Object r) {
        Map<String, Object> x = bind("x", Map.of("kind", "load_param", "name", "a"));
        Map<String, Object> y = bind("y", Map.of("kind", "load_param", "name", "b"));
        Map<String, Object> s = bind("s", Map.of("kind", "bin_op", "op", "<<", "left", "x", "right", "y"));
        Map<String, Object> v = bind("v", Map.of("kind", "call", "func", func, "args", List.of(shift ? "s" : "x")));
        Map<String, Object> u = bind("u", Map.of("kind", "update_prop", "name", "r", "value", "v"));
        Map<String, Object> anf = Map.of(
            "contractName", "Pack320",
            "properties", List.of(Map.of("name", "r", "type", paramType.equals("bigint") ? "ByteString" : "bigint", "readonly", false)),
            "methods", List.of(Map.of("name", "m", "isPublic", true,
                "params", List.of(Map.of("name", "a", "type", paramType), Map.of("name", "b", "type", "bigint")),
                "body", shift ? List.of(x, y, s, v, u) : List.of(x, v, u))));
        return AnfInterpreter.computeNewState(anf, "m", Map.of("r", r),
            Map.of("a", a, "b", BigInteger.valueOf(b)), List.of()).get("r");
    }

    @Test
    void packIsTheMinimalEncodingAndUnpackInvertsIt() {
        VECTORS.forEach((n, want) -> {
            ByteString packed = MockCrypto.pack(n);
            assertEquals(want, packed.toHex(), "pack(" + n + ")");
            assertEquals(n, MockCrypto.unpack(packed));
            assertEquals(want, run("pack", false, n, 0, "bigint", "aa"));
            assertEquals(n, run("unpack", false, want, 0, "ByteString", BigInteger.valueOf(99)));
        });
    }

    @Test
    void packAcceptsANonMinimalShiftResult() {
        assertEquals("", run("pack", true, BigInteger.TWO, 8, "bigint", "aa"));
    }
}
