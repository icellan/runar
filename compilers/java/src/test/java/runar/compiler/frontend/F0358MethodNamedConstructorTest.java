package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import org.junit.jupiter.api.Test;
import runar.compiler.ir.ast.ContractNode;

/**
 * F-0358 — an ordinary .runar.java method named {@code constructor} is not
 * the constructor.
 *
 * <p>Before the fix the Java tier kept such a method in the method list under
 * the AST name {@code constructor}, which downstream passes reserve for the
 * real constructor: a {@code @Public void constructor(Sig s)} spending method
 * silently disappeared from the compiled script.
 *
 * <p>What this proves: the Java tier refuses the method with the shared
 * sentence (private and {@code @Public}), and a class-name constructor still
 * parses. What it does NOT prove: the other tiers (gated by
 * conformance/negatives/f0358-java-method-named-constructor-parity.test.ts).
 */
class F0358MethodNamedConstructorTest {

    private static final String MSG =
        "a method named 'constructor' is not allowed in .runar.java; declare the constructor with the class name";

    private static String src(String member) {
        return "import runar.lang.SmartContract;\n"
            + "import runar.lang.annotations.Public;\n"
            + "import runar.lang.annotations.Readonly;\n"
            + "import runar.lang.types.PubKey;\n"
            + "import runar.lang.types.Sig;\n"
            + "import static runar.lang.Builtins.assertThat;\n"
            + "import static runar.lang.Builtins.checkSig;\n"
            + "class Probe extends SmartContract {\n"
            + "    @Readonly PubKey pk;\n"
            + member
            + "    @Public\n"
            + "    void unlock(Sig sig) { assertThat(checkSig(sig, pk)); }\n"
            + "}\n";
    }

    private static void assertRefused(String label, String source) {
        try {
            JavaParser.parse(source, "Probe.runar.java");
        } catch (JavaParser.ParseException e) {
            assertTrue(e.getMessage().contains(MSG), label + ": wrong diagnostic: " + e.getMessage());
            return;
        }
        fail(label + ": an ordinary method named constructor was accepted");
    }

    @Test
    void methodNamedConstructorIsRefused() {
        assertRefused("private", src("    void constructor(PubKey p) { assertThat(checkSig(null, p)); }\n"));
        assertRefused("@Public", src("    @Public\n    void constructor(Sig s) { assertThat(checkSig(s, pk)); }\n"));
    }

    @Test
    void classNameConstructorStillParses() {
        ContractNode c = JavaParser.parse(
            src("    Probe(PubKey pk) { super(pk); this.pk = pk; }\n"), "Probe.runar.java");
        assertEquals(1, c.methods().size());
    }
}
