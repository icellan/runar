package runar.compiler.frontend;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * F-0276 (CX-BUG-048): a .runar.go for-loop initializer that is not a
 * declaration was dropped by this tier (the loop kept a null init, the same
 * as an omitted clause), so {@code for j = 0; j < 3; j++} reached the loop
 * validator as a loop over an unnamed variable.
 *
 * <p>Proves: the initializer is now reported at the initializer (line 14)
 * with the shared sentence. Does NOT prove the other tiers (see
 * conformance/negatives/f0276-go-for-header-parity.test.ts).
 */
class F0276GoForInitializerTest {

    private static final String SRC = "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n"
        + "type L struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n"
        + "func (c *L) Unlock(a runar.Bigint) {\n\ts := runar.Bigint(0)\n\tfor i := 0; i < 2; i++ {\n"
        + "\t\tj := 5\n\t\tfor j = 0; j < 3; j++ {\n\t\t\ts = s + j\n\t\t}\n\t}\n\trunar.Assert(s == c.K)\n}\n";

    @Test
    void assignmentInitializerIsReportedAtTheInitializer() {
        try {
            GoParser.parse(SRC, "L.runar.go");
            fail("accepted");
        } catch (GoParser.ParseException e) {
            assertTrue(e.getMessage().contains("L.runar.go:14:"), e.getMessage());
            assertTrue(e.getMessage().contains(GoParser.GO_FOR_INIT_MESSAGE), e.getMessage());
        }
    }
}
