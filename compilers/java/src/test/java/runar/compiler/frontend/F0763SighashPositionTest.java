package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import org.junit.jupiter.api.Test;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.passes.SighashDirective;

/**
 * F-0763 — a {@code @Sighash} annotation that annotates no method is refused
 * wherever it is written.
 *
 * <p>The Java tier checked a misplaced {@code @Sighash} on a field and on the
 * constructor (the lost-directive error), but class, parameter and local
 * declarations never had their modifiers inspected, so the directive there
 * vanished without a diagnostic or any AST metadata.
 *
 * <p>What this proves: a class-level, a parameter and a local {@code @Sighash}
 * are each refused with the lost-directive message, and a {@code @Sighash} on
 * a public method still parses. What it does NOT prove: the other tiers
 * (gated by conformance/negatives/f0763-java-sighash-position-parity.test.ts);
 * {@code @EmbedAlways} in the same positions (not changed here).
 */
class F0763SighashPositionTest {

    private static final String LOST = SighashDirective.lostDirectiveMessage("@sighash");

    private static String src(String classAnn, String unlock) {
        return "import runar.lang.SmartContract;\n"
            + "import runar.lang.annotations.Public;\n"
            + "import runar.lang.annotations.Readonly;\n"
            + "import runar.lang.annotations.Sighash;\n"
            + "import runar.lang.types.PubKey;\n"
            + "import runar.lang.types.Sig;\n"
            + "import java.math.BigInteger;\n"
            + "import static runar.lang.Builtins.assertThat;\n"
            + "import static runar.lang.Builtins.checkSig;\n"
            + classAnn
            + "class Probe extends SmartContract {\n"
            + "    @Readonly PubKey pk;\n"
            + "    Probe(PubKey pk) { super(pk); this.pk = pk; }\n"
            + "    @Public\n"
            + unlock
            + "}\n";
    }

    private static final String PLAIN =
        "    void unlock(Sig sig) { assertThat(checkSig(sig, pk)); }\n";

    private static void assertLost(String label, String source) {
        try {
            JavaParser.parse(source, "Probe.runar.java");
        } catch (JavaParser.ParseException e) {
            assertTrue(e.getMessage().contains(LOST), label + ": wrong diagnostic: " + e.getMessage());
            return;
        }
        fail(label + ": a misplaced @Sighash was silently dropped");
    }

    @Test
    void classParameterAndLocalSighashAreRefused() {
        assertLost("class", src("@Sighash(\"ALL|FORKID\")\n", PLAIN));
        assertLost("parameter", src("",
            "    void unlock(@Sighash(\"ALL|FORKID\") Sig sig) { assertThat(checkSig(sig, pk)); }\n"));
        assertLost("local", src("",
            "    void unlock(Sig sig, BigInteger a) { @Sighash(\"ALL|FORKID\") BigInteger b = a; "
                + "assertThat(b > 0); assertThat(checkSig(sig, pk)); }\n"));
    }

    @Test
    void methodSighashStillParses() {
        ContractNode c = JavaParser.parse(src("", "    @Sighash(\"ALL|FORKID\")\n" + PLAIN), "Probe.runar.java");
        assertEquals(1, c.methods().size());
    }
}
