package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import org.junit.jupiter.api.Test;
import runar.compiler.ir.ast.BigIntLiteral;
import runar.compiler.ir.ast.BinaryExpr;
import runar.compiler.ir.ast.CallExpr;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.ir.ast.ExpressionStatement;

/**
 * F-0458 (CL-BUG-374): the string of a .runar.java {@code new BigInteger(str[, radix])} is
 * one optional sign and one or more ASCII digits of the radix, as
 * java.math.BigInteger reads it (which also takes non-ASCII digits; no tier does).
 * This tier took the non-ASCII digits.
 *
 * <p>What this proves, for this tier: the listed strings are refused with a {@code cannot
 * parse} diagnostic, and signed, upper-case and leading-zero strings keep their
 * value. What it does not prove: the other tiers and the emitted script
 * (conformance/negatives/f0458-java-biginteger-string-digits-parity.test.ts).
 */
class F0458BigIntegerDigitsTest {

    private static final String SRC = """
        import runar.lang.SmartContract;
        import runar.lang.annotations.Public;
        import java.math.BigInteger;
        import static runar.lang.Builtins.assertThat;
        class Probe extends SmartContract {
            @Public
            void unlock(BigInteger r) { assertThat(r == new BigInteger(ARGS)); }
        }
        """;

    private static final String[] REFUSED = {
        "\"0x10\"",
        "\"0b11\"",
        "\"0o17\"",
        "\"12L\"",
        "\"\"",
        "\" 16 \"",
        "\"1_6\"",
        "\"_5\"",
        "\"5_\"",
        "\"0x1f\", 16",
        "\"0b101\", 2",
        "\"0o17\", 8",
        "\"f_f\", 16",
        "\"\u0661\u0662\"",
        "\"\uff11\uff12\", 16",
        "\"\\u0031\", 36",
        "\"\\b1\", 16",
        "\"1\" + \"6\"",
    };

    private static final String[][] ACCEPTED = {
        {"\"16\"", "16"},
        {"\"012\"", "12"},
        {"\"+5\"", "5"},
        {"\"-5\"", "-5"},
        {"\"FF\", 16", "255"},
        {"\"0b1\", 16", "177"},
        {"\"-ff\", 16", "-255"},
        {"\"-101\", 2", "-5"},
        {"\"-z\", 36", "-35"},
        {"\"-123456789012345678901234567890\"", "-123456789012345678901234567890"},
    };

    private static ContractNode parse(String args) {
        return JavaParser.parse(SRC.replace("ARGS", args), "Probe.runar.java");
    }

    @Test
    void anythingButASignAndDigitsIsRefused() {
        for (String args : REFUSED) {
            var e = assertThrows(JavaParser.ParseException.class, () -> parse(args), args);
            assertTrue(e.getMessage().contains("cannot parse `new BigInteger("), e.getMessage());
        }
    }

    @Test
    void signedAndUpperCaseStringsKeepTheirValue() {
        for (String[] c : ACCEPTED) {
            var stmt = (ExpressionStatement) parse(c[0]).methods().get(0).body().get(0);
            var eq = (BinaryExpr) ((CallExpr) stmt.expression()).args().get(0);
            assertEquals(new BigInteger(c[1]), ((BigIntLiteral) eq.right()).value(), c[0]);
        }
    }
}
