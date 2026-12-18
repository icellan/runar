package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import org.junit.jupiter.api.Test;
import runar.compiler.ir.ast.ContractNode;

/**
 * F-0758 — a .runar.java file declares exactly one class.
 *
 * <p>Before the fix the Java tier took the first top-level class and silently
 * discarded every declaration after it, so a second contract class (or an
 * interface, enum or helper class) never reached the compiler.
 *
 * <p>What this proves: the Java tier refuses a second top-level class, a
 * trailing interface and a trailing enum with the shared sentence, located at
 * the extra declaration, and still parses a single class followed by a stray
 * {@code ;}. What it does NOT prove: the other tiers (gated by
 * conformance/negatives/f0758-java-extra-top-level-class-parity.test.ts).
 */
class F0758ExtraTopLevelClassTest {

    private static final String MSG =
        "only one class declaration is allowed in a .runar.java file; nothing may follow the contract class";

    private static final String CONTRACT = "import runar.lang.SmartContract;\n"
        + "import runar.lang.annotations.Public;\n"
        + "import runar.lang.annotations.Readonly;\n"
        + "import runar.lang.types.PubKey;\n"
        + "import runar.lang.types.Sig;\n"
        + "import static runar.lang.Builtins.assertThat;\n"
        + "import static runar.lang.Builtins.checkSig;\n"
        + "class Probe extends SmartContract {\n"
        + "    @Readonly PubKey pk;\n"
        + "    Probe(PubKey pk) { super(pk); this.pk = pk; }\n"
        + "    @Public\n"
        + "    void unlock(Sig sig) { assertThat(checkSig(sig, pk)); }\n"
        + "}\n";

    private static void assertRefused(String label, String source, String where) {
        try {
            JavaParser.parse(source, "Probe.runar.java");
        } catch (JavaParser.ParseException e) {
            assertTrue(e.getMessage().contains(MSG), label + ": wrong diagnostic: " + e.getMessage());
            assertTrue(e.getMessage().contains(where), label + ": not located at " + where + ": " + e.getMessage());
            return;
        }
        fail(label + ": the extra top-level declaration was silently discarded");
    }

    @Test
    void secondContractClassIsRefused() {
        assertRefused("second class", CONTRACT
            + "class Other extends SmartContract {\n"
            + "    @Readonly PubKey pk;\n"
            + "    Other(PubKey pk) { super(pk); this.pk = pk; }\n"
            + "    @Public\n"
            + "    void unlock(Sig sig) { assertThat(false); }\n"
            + "}\n", "Probe.runar.java:14:0");
    }

    @Test
    void trailingInterfaceAndEnumAreRefused() {
        assertRefused("interface", CONTRACT + "interface Helper {}\n", "Probe.runar.java:14:0");
        assertRefused("enum", CONTRACT + "enum Mode { A, B }\n", "Probe.runar.java:14:0");
    }

    @Test
    void singleClassWithStraySemicolonStillParses() {
        ContractNode c = JavaParser.parse(CONTRACT + ";\n", "Probe.runar.java");
        assertEquals("Probe", c.name());
        assertEquals(1, c.methods().size());
    }
}
