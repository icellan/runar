package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import org.junit.jupiter.api.Test;

/**
 * F-0760 — a .runar.java method must have a body.
 *
 * <p>javac's parser accepts a semicolon-only method ({@code abstract} or
 * {@code native}, or no modifier at all; "missing method body" is an
 * attribution error this parse-only tier never runs). The converter used to
 * give it an empty body, so an uncalled or called private {@code void
 * helper(BigInteger x);} compiled as a no-op helper.
 *
 * <p>What this proves: the Java tier refuses a bodyless private method, a
 * bodyless {@code abstract} method and a bodyless {@code @Public} method with
 * the shared sentence. What it does NOT prove: the other tiers (gated by
 * conformance/negatives/f0760-java-bodyless-method-parity.test.ts).
 */
class F0760BodylessMethodTest {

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
            + "    void unlock(Sig sig, BigInteger a) { assertThat(checkSig(sig, pk)); }\n"
            + "}\n";
    }

    private static void assertRefused(String label, String source, String name) {
        String msg = "method '" + name + "' has no body; a .runar.java method must be declared with a body";
        try {
            JavaParser.parse(source, "Probe.runar.java");
        } catch (JavaParser.ParseException e) {
            assertTrue(e.getMessage().contains(msg), label + ": wrong diagnostic: " + e.getMessage());
            return;
        }
        fail(label + ": a bodyless method was accepted");
    }

    @Test
    void bodylessMethodsAreRefused() {
        assertRefused("private", src("    void helper(BigInteger x);\n"), "helper");
        assertRefused("abstract", src("    abstract boolean check(BigInteger x);\n"), "check");
        assertRefused("@Public", src("    @Public\n    void spend(Sig s);\n"), "spend");
    }
}
