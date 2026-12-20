package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * F-0811 (CX-BUG-151) — a parameterized contract base class is refused.
 *
 * <p>{@code determineParentClass} resolved the extends clause through
 * {@code typeSimpleName}, whose ParameterizedTypeTree arm drops the type
 * arguments, so {@code class P2 extends SmartContract<Bigint>} compiled as a
 * plain SmartContract ({@code 009c}). TS, Go, Rust, Python, Ruby and Zig
 * refuse it at the {@code <} (7:30) with "expected '{', got '<'"; the Java
 * tier now refuses it there with the same sentence.
 *
 * <p>What this proves: the Java tier refuses a parameterized SmartContract,
 * StatefulSmartContract and UnsafeSmartContract base at the {@code <}.
 * What it does NOT prove: the other tiers' behaviour (probed by hand, not
 * gated here), or anything on chain.
 */
class F0811GenericBaseClassTest {

    private static String src(String base) {
        return "import runar.lang.SmartContract;\n"
            + "import runar.lang.annotations.Public;\n"
            + "import runar.lang.annotations.Readonly;\n"
            + "import runar.lang.types.Bigint;\n"
            + "import static runar.lang.Builtins.assertThat;\n"
            + "\n"
            + "class P2 extends " + base + " {\n"
            + "    @Readonly Bigint target;\n"
            + "    P2(Bigint target) { super(target); this.target = target; }\n"
            + "    @Public\n"
            + "    void unlock(Bigint x) { assertThat(x == target); }\n"
            + "}\n";
    }

    @Test
    void parameterizedBaseIsRefusedAtTheAngleBracket() {
        for (String base : new String[] {"SmartContract", "StatefulSmartContract", "UnsafeSmartContract"}) {
            JavaParser.ParseException e = assertThrows(JavaParser.ParseException.class,
                () -> JavaParser.parse(src(base + "<Bigint>"), "P2.runar.java"), base);
            int col = "class P2 extends ".length() + base.length();
            assertTrue(e.getMessage().contains("P2.runar.java:7:" + col + ": expected '{', got '<'"),
                base + ": wrong diagnostic: " + e.getMessage());
        }
    }

    @Test
    void plainBaseStillParses() {
        JavaParser.parse(src("SmartContract"), "P2.runar.java");
    }
}
