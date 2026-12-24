package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import org.junit.jupiter.api.Test;
import runar.compiler.ir.ast.ContractNode;

/**
 * F-0761 — a private method's primitive return type other than
 * {@code boolean} / {@code void} is not a Rúnar type.
 *
 * <p>The Java tier's primitive-return branch set the declared type for
 * {@code boolean} and {@code void} only. Every other primitive left it unset,
 * so a private {@code int helper(...)} was converted as if it declared no
 * return type and compiled.
 *
 * <p>What this proves: each of {@code int}, {@code long}, {@code byte},
 * {@code short}, {@code char}, {@code float} and {@code double} as a private
 * method's return type is refused with the TS reference's sentence, and a
 * private {@code boolean} helper still parses. What it does NOT prove: the
 * other tiers (gated by
 * conformance/negatives/f0761-java-primitive-return-type-parity.test.ts).
 */
class F0761PrimitiveReturnTypeTest {

    private static String src(String member) {
        return "import runar.lang.SmartContract;\n"
            + "import runar.lang.annotations.Public;\n"
            + "import runar.lang.annotations.Readonly;\n"
            + "import runar.lang.types.PubKey;\n"
            + "import runar.lang.types.Sig;\n"
            + "import java.math.BigInteger;\n"
            + "import static runar.lang.Builtins.assertThat;\n"
            + "import static runar.lang.Builtins.checkSig;\n"
            + "class Probe extends SmartContract {\n"
            + "    @Readonly PubKey pk;\n"
            + "    Probe(PubKey pk) { super(pk); this.pk = pk; }\n"
            + member
            + "    @Public\n"
            + "    void unlock(Sig sig) { assertThat(checkSig(sig, pk)); }\n"
            + "}\n";
    }

    @Test
    void unsupportedPrimitiveReturnTypesAreRefused() {
        for (String t : new String[] {"int", "long", "byte", "short", "char", "float", "double"}) {
            String msg = "Type '" + t + "' of the return value of method 'helper' is not a Rúnar type";
            try {
                JavaParser.parse(src("    " + t + " helper(BigInteger x) { return x; }\n"), "Probe.runar.java");
            } catch (JavaParser.ParseException e) {
                assertTrue(e.getMessage().contains(msg), t + ": wrong diagnostic: " + e.getMessage());
                continue;
            }
            fail(t + ": a private helper returning " + t + " was accepted");
        }
    }

    @Test
    void booleanHelperStillParses() {
        ContractNode c = JavaParser.parse(
            src("    boolean helper(BigInteger x) { return x > 0; }\n"), "Probe.runar.java");
        assertEquals(2, c.methods().size());
    }
}
