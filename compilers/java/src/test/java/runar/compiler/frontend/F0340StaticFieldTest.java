package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import org.junit.jupiter.api.Test;
import runar.compiler.ir.ast.ContractNode;

/**
 * F-0340 (CX-BUG-152, CL-BUG-308 in part) — a {@code static} field in a
 * .runar.java contract is not a contract property.
 *
 * <p>Before the fix {@code JavaParser.convertClass} checked {@code STATIC} on
 * methods only (N-050) and sent every field through {@code convertField}, which
 * never looked at the modifier. A {@code static} field therefore became an
 * ordinary instance property: with no explicit constructor an uninitialized
 * {@code @Readonly static PubKey pk;} became a synthesized constructor
 * parameter, and in a {@code StatefulSmartContract} a plain
 * {@code static BigInteger count;} became mutable state. javac accepts both
 * (a static field lives on the class, not the instance), so the Rúnar meaning
 * silently differed from the Java meaning.
 *
 * <p>The rule: the field declaration is refused with
 * {@code static fields are not allowed in Rúnar contracts; field '<f>' is
 * declared static}, the field-side twin of N-050's static-method sentence.
 *
 * <p>What this proves: the Java tier's own .runar.java frontend refuses an
 * uninitialized static field (the synthesized-constructor case), an
 * initialized {@code @Readonly static} field, {@code static final}, a
 * {@code private static} field and a stateful {@code static} state field, and
 * still parses the same contracts with {@code static} removed.
 *
 * <p>What it does NOT prove: the other six tiers (they are gated by
 * conformance/negatives/f0340-java-static-field-parity.test.ts), the
 * {@code var}/{@code final}-field and method-name-lowering parts of
 * CL-BUG-308 (not addressed by this item), or anything on chain.
 */
class F0340StaticFieldTest {

    private static String msg(String name) {
        return "static fields are not allowed in Rúnar contracts; field '" + name + "' is declared static";
    }

    private static final String HDR = "import runar.lang.SmartContract;\n"
        + "import runar.lang.StatefulSmartContract;\n"
        + "import runar.lang.annotations.Public;\n"
        + "import runar.lang.annotations.Readonly;\n"
        + "import runar.lang.types.PubKey;\n"
        + "import runar.lang.types.Sig;\n"
        + "import java.math.BigInteger;\n"
        + "import static runar.lang.Builtins.assertThat;\n"
        + "import static runar.lang.Builtins.checkSig;\n";

    /** No explicit constructor: the field is the only constructor-parameter source. */
    private static String stateless(String field) {
        return HDR
            + "class StaticF extends SmartContract {\n"
            + "    " + field + "\n"
            + "    @Public\n"
            + "    void unlock(Sig sig) {\n"
            + "        assertThat(checkSig(sig, pk));\n"
            + "    }\n"
            + "}\n";
    }

    private static String stateful(String field) {
        return HDR
            + "class StaticF extends StatefulSmartContract {\n"
            + "    " + field + "\n"
            + "    @Public\n"
            + "    void inc() {\n"
            + "        this.count = this.count + BigInteger.ONE;\n"
            + "    }\n"
            + "}\n";
    }

    private static void assertRefused(String label, String source, String name) {
        try {
            JavaParser.parse(source, "StaticF.runar.java");
        } catch (JavaParser.ParseException e) {
            assertTrue(e.getMessage().contains(msg(name)),
                label + ": wrong diagnostic: " + e.getMessage());
            return;
        }
        fail(label + ": a static field was accepted as a contract property");
    }

    @Test
    void uninitializedStaticFieldIsNotASynthesizedConstructorParameter() {
        assertRefused("@Readonly static PubKey pk;", stateless("@Readonly static PubKey pk;"), "pk");
    }

    @Test
    void otherStaticFieldSpellingsAreRefused() {
        assertRefused("@Readonly static PubKey pk = init", stateless(
            "@Readonly static PubKey pk = PubKey.fromHex(\"020000000000000000000000000000000000000000000000000000000000000001\");"),
            "pk");
        assertRefused("static final PubKey pk;", stateless("static final PubKey pk;"), "pk");
        assertRefused("private static PubKey pk;", stateless("private static PubKey pk;"), "pk");
        assertRefused("stateful static BigInteger count;", stateful("static BigInteger count;"), "count");
    }

    @Test
    void controlsWithoutStaticStillParse() {
        ContractNode a = JavaParser.parse(stateless("@Readonly PubKey pk;"), "StaticF.runar.java");
        assertEquals(1, a.properties().size());
        assertEquals("pk", a.properties().get(0).name());
        ContractNode b = JavaParser.parse(stateful("BigInteger count;"), "StaticF.runar.java");
        assertEquals("count", b.properties().get(0).name());
    }
}
