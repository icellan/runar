package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import org.junit.jupiter.api.Test;
import runar.compiler.ir.ast.BinaryExpr;
import runar.compiler.ir.ast.CallExpr;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.ir.ast.Expression;
import runar.compiler.ir.ast.ExpressionStatement;
import runar.compiler.ir.ast.Identifier;

/**
 * F-0765 — the {@code a.compareTo(b) <cmp> 0} fold recognises only an
 * integer zero.
 *
 * <p>The fold tested the literal with {@code Number.longValue() == 0}, which a
 * fractional literal such as {@code 0.5} or {@code 0.0} also satisfies, so
 * {@code a.compareTo(b) > 0.5} silently became {@code a > b} instead of
 * reaching the floating-point refusal.
 *
 * <p>What this proves: {@code 0.5}, {@code 0.0} and {@code 0.5f}, on either
 * side, are refused with "floating-point literals are unsupported";
 * {@code 0} and {@code 0L} still fold to {@code a > b}. What it does NOT
 * prove: the other tiers (gated by
 * conformance/negatives/f0765-java-compare-to-float-zero-parity.test.ts).
 */
class F0765CompareToFloatZeroTest {

    private static String src(String cond) {
        return "import runar.lang.SmartContract;\n"
            + "import runar.lang.annotations.Public;\n"
            + "import java.math.BigInteger;\n"
            + "import static runar.lang.Builtins.assertThat;\n"
            + "class Probe extends SmartContract {\n"
            + "    @Public\n"
            + "    void unlock(BigInteger a, BigInteger b) { assertThat(" + cond + "); }\n"
            + "}\n";
    }

    @Test
    void fractionalZeroIsRefused() {
        for (String cond : new String[] {
            "a.compareTo(b) > 0.5", "a.compareTo(b) > 0.0", "a.compareTo(b) > 0.5f", "0.5 < a.compareTo(b)"}) {
            try {
                JavaParser.parse(src(cond), "Probe.runar.java");
            } catch (JavaParser.ParseException e) {
                assertTrue(e.getMessage().contains("floating-point literals are unsupported"),
                    cond + ": wrong diagnostic: " + e.getMessage());
                continue;
            }
            fail(cond + " was folded");
        }
    }

    @Test
    void integerZeroStillFolds() {
        for (String cond : new String[] {"a.compareTo(b) > 0", "a.compareTo(b) > 0L"}) {
            ContractNode c = JavaParser.parse(src(cond), "Probe.runar.java");
            var stmt = (ExpressionStatement) c.methods().get(0).body().get(0);
            var cmp = (BinaryExpr) ((CallExpr) stmt.expression()).args().get(0);
            assertEquals(Expression.BinaryOp.GT, cmp.op(), cond);
            assertEquals("a", ((Identifier) cmp.left()).name(), cond);
            assertEquals("b", ((Identifier) cmp.right()).name(), cond);
        }
    }
}
