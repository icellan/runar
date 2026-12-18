package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import org.junit.jupiter.api.Test;

/**
 * F-0762 — a .runar.java {@code for} loop without a condition is refused with
 * a located diagnostic.
 *
 * <p>Java allows {@code for (init; ; update)}. The Java tier checked the
 * initializer and the update, then handed javac's null condition to the
 * expression converter, which dereferenced it: the user saw
 * {@code Cannot invoke "...getKind()" because "e" is null}.
 *
 * <p>What this proves: the loop is refused with
 * "for-loop must have a condition" at the {@code for}, and the message is not
 * a null dereference. What it does NOT prove: the other tiers, which refuse
 * the same loop with their own words (gated by
 * conformance/negatives/f0762-java-for-without-condition-parity.test.ts).
 */
class F0762ForWithoutConditionTest {

    private static final String SRC = "import runar.lang.SmartContract;\n"
        + "import runar.lang.annotations.Public;\n"
        + "import java.math.BigInteger;\n"
        + "import static runar.lang.Builtins.assertThat;\n"
        + "class Probe extends SmartContract {\n"
        + "    @Public\n"
        + "    void unlock(BigInteger a) {\n"
        + "        for (BigInteger i = BigInteger.ZERO; ; i = i + 1) { assertThat(a > i); }\n"
        + "        assertThat(a > 0);\n"
        + "    }\n"
        + "}\n";

    @Test
    void omittedConditionIsRefusedWithALocatedDiagnostic() {
        try {
            JavaParser.parse(SRC, "Probe.runar.java");
        } catch (JavaParser.ParseException e) {
            assertTrue(e.getMessage().contains("Probe.runar.java:8:8: for-loop must have a condition"),
                "wrong diagnostic: " + e.getMessage());
            assertFalse(e.getMessage().contains("Cannot invoke"), e.getMessage());
            return;
        } catch (NullPointerException e) {
            fail("null dereference instead of a diagnostic: " + e.getMessage());
        }
        fail("a for loop without a condition was accepted");
    }
}
