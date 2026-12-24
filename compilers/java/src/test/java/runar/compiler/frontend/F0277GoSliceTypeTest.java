package runar.compiler.frontend;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * F-0277 (CX-BUG-052): a .runar.go slice type was typed as its element by
 * this tier, so a readonly {@code B []runar.Bigint} compared with a bigint,
 * or a parameter {@code x []runar.Bigint}, compiled as a plain bigint.
 *
 * <p>Proves: a slice in a property or parameter type is refused with the
 * shared sentence. Does NOT prove the other tiers (see
 * conformance/negatives/f0277-go-array-length-parity.test.ts).
 */
class F0277GoSliceTypeTest {

    private static String src(String field, String sig, String body) {
        return "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n"
            + "type A struct {\n\trunar.SmartContract\n\t" + field + " `runar:\"readonly\"`\n}\n\n"
            + "func (c *A) Unlock(" + sig + ") {\n\t" + body + "\n}\n";
    }

    private static void refused(String source) {
        try {
            GoParser.parse(source, "A.runar.go");
            fail("accepted");
        } catch (GoParser.ParseException e) {
            assertTrue(e.getMessage().contains(GoParser.goSliceTypeMessage("[]runar.Bigint")), e.getMessage());
        }
    }

    @Test
    void sliceProperty() {
        refused(src("B []runar.Bigint", "x runar.Bigint", "runar.Assert(c.B == x)"));
    }

    @Test
    void sliceParameter() {
        refused(src("K runar.Bigint", "x []runar.Bigint", "runar.Assert(x == c.K)"));
    }
}
