package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import org.junit.jupiter.api.Test;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.ir.ast.MethodNode;
import runar.compiler.ir.ast.Visibility;

/**
 * F-0759 — a method spelled with the class name is an ordinary method.
 *
 * <p>Java declares a constructor without a return type; {@code void Probe(...)}
 * is an ordinary method that happens to share the class name. javac names
 * the real constructor {@code <init>} in its parse tree, but the Java tier
 * also classified any member named after the class as the constructor: next
 * to a real constructor it raised "Probe has more than one constructor", and
 * alone it replaced the synthesized constructor (forced public, return type
 * dropped). The six other tiers keep it as a method.
 *
 * <p>What this proves: with a real constructor present, a private
 * {@code void Probe(BigInteger x)} parses into the method list under its own
 * name, private, with its declared {@code void}, and the constructor is the
 * real one; a {@code @Public void Probe(Sig s)} with no constructor is a
 * public method and the constructor is synthesized. What it does NOT prove:
 * the other tiers' bytes (gated by
 * conformance/negatives/f0759-java-class-named-method-parity.test.ts).
 */
class F0759ClassNamedMethodTest {

    private static String src(String members) {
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
            + members
            + "    @Public\n"
            + "    void unlock(Sig sig) { assertThat(checkSig(sig, pk)); }\n"
            + "}\n";
    }

    @Test
    void classNamedMethodBesideRealConstructorIsAMethod() {
        ContractNode c = JavaParser.parse(src(
            "    Probe(PubKey pk) { super(pk); this.pk = pk; }\n"
            + "    void Probe(BigInteger x) { assertThat(x > 0); }\n"), "Probe.runar.java");
        List<String> names = c.methods().stream().map(MethodNode::name).toList();
        assertEquals(List.of("Probe", "unlock"), names);
        MethodNode m = c.methods().get(0);
        assertEquals(Visibility.PRIVATE, m.visibility());
        assertEquals(1, m.params().size());
        assertEquals("constructor", c.constructor().name());
        assertEquals(1, c.constructor().params().size());
    }

    @Test
    void publicClassNamedMethodWithoutConstructorIsAMethod() {
        ContractNode c = JavaParser.parse(src(
            "    @Public\n    void Probe(Sig s) { assertThat(false); }\n"), "Probe.runar.java");
        List<String> names = c.methods().stream().map(MethodNode::name).toList();
        assertEquals(List.of("Probe", "unlock"), names);
        assertEquals(Visibility.PUBLIC, c.methods().get(0).visibility());
        // The synthesized constructor takes the one property.
        assertEquals("constructor", c.constructor().name());
        assertEquals("pk", c.constructor().params().get(0).name());
    }
}
