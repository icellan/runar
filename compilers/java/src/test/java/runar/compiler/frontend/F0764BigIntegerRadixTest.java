package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.math.BigInteger;
import org.junit.jupiter.api.Test;
import runar.compiler.ir.ast.BigIntLiteral;
import runar.compiler.ir.ast.BinaryExpr;
import runar.compiler.ir.ast.CallExpr;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.ir.ast.ExpressionStatement;

/**
 * F-0764 — {@code new BigInteger(str, radix)} folds only when the radix is an
 * integer literal from 2 to 36, and only in its one- and two-argument forms.
 *
 * <p>The Java tier's fold started from radix 10 and replaced it only when the
 * second argument was a numeric literal, narrowed through {@code intValue()}.
 * So {@code new BigInteger("12", r)} folded to 12, {@code ("12", (16))} folded
 * to 12 where Java gives 18, {@code ("12", 4294967312L)} narrowed the radix to
 * 16, and a third argument was ignored. The other tiers refuse the first
 * three shapes; the out-of-range literal is F-0757's.
 *
 * <p>What this proves: the variable radix, the parenthesised radix, the
 * {@code long} radix past {@code int} and the three-argument form are
 * refused; {@code ("ff", 16)} and {@code ("12", 16L)} still fold to 255 and
 * 18. What it does NOT prove: the other tiers (gated by
 * conformance/negatives/f0764-java-biginteger-radix-literal-parity.test.ts
 * and the F-0757 negative).
 */
class F0764BigIntegerRadixTest {

    private static String src(String args) {
        return "import runar.lang.SmartContract;\n"
            + "import runar.lang.annotations.Public;\n"
            + "import java.math.BigInteger;\n"
            + "import static runar.lang.Builtins.assertThat;\n"
            + "class Probe extends SmartContract {\n"
            + "    @Public\n"
            + "    void unlock(BigInteger r) { assertThat(r == new BigInteger(" + args + ")); }\n"
            + "}\n";
    }

    private static final String MSG = "the radix of new BigInteger(\"...\", radix) must be an integer literal from 2 to 36";

    private static void assertRefused(String args) {
        try {
            JavaParser.parse(src(args), "Probe.runar.java");
        } catch (JavaParser.ParseException e) {
            assertTrue(e.getMessage().contains("cannot parse"), args + ": wrong diagnostic: " + e.getMessage());
            return;
        }
        fail("new BigInteger(" + args + ") was folded");
    }

    private static BigInteger folded(String args) {
        ContractNode c = JavaParser.parse(src(args), "Probe.runar.java");
        var stmt = (ExpressionStatement) c.methods().get(0).body().get(0);
        var cmp = (BinaryExpr) ((CallExpr) stmt.expression()).args().get(0);
        return ((BigIntLiteral) cmp.right()).value();
    }

    @Test
    void nonLiteralOrNarrowedRadixIsRefused() {
        assertRefused("\"12\", r");
        assertRefused("\"12\", (16)");
        assertRefused("\"12\", 4294967312L");
        assertRefused("\"12\", 16, 3");
    }

    @Test
    void refusalNamesTheRule() {
        try {
            JavaParser.parse(src("\"12\", r"), "Probe.runar.java");
            fail("folded");
        } catch (JavaParser.ParseException e) {
            assertTrue(e.getMessage().contains(MSG), e.getMessage());
        }
    }

    @Test
    void literalRadixStillFolds() {
        assertEquals(BigInteger.valueOf(255), folded("\"ff\", 16"));
        assertEquals(BigInteger.valueOf(18), folded("\"12\", 16L"));
        assertEquals(BigInteger.valueOf(12), folded("\"12\""));
    }
}
