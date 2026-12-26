package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

// F-1388: the bare-property rule (N-023) looked only at an identifier target,
// so a write through an index (`count[0] = ...`, `count[0]++`) rooted in an
// unshadowed property parsed without the diagnostic. Proves: the write target
// is followed through its index chain, with the N-023 shadowing rules, and
// bare indexed reads stay accepted. Does not prove: anything past the parser
// (validation or stack lowering refused these writes before this rule did).
class F1388BareIndexedWriteTest {

    private static final String MSG =
        "bare assignment to property 'count' is not allowed; write `this.count = ...`";

    private static void parse(String body, String params) throws ParserDispatch.ParseException {
        ParserDispatch.parse("package p;\n"
            + "import runar.lang.StatefulSmartContract;\n"
            + "import runar.lang.annotations.Public;\n"
            + "import runar.lang.types.Bigint;\n"
            + "import static runar.lang.Builtins.assertThat;\n\n"
            + "class BareCounter extends StatefulSmartContract {\n"
            + "    Bigint count;\n\n"
            + "    BareCounter(Bigint count) {\n        super(count);\n        this.count = count;\n    }\n\n"
            + "    @Public\n    void increment(" + params + ") {\n        " + body + "\n    }\n}\n",
            "BareCounter.runar.java");
    }

    @Test
    void indexedWriteRootedInAnUnshadowedPropertyIsRefused() {
        String[] bodies = {
            "count[0] = Bigint.ONE;",
            "count[0][1] = Bigint.ONE;",
            "count[0] += Bigint.ONE;",
            "count[0]++;",
            "--count[0];",
            "if (this.count.gt(Bigint.ZERO)) { count[0] = Bigint.ONE; }",
            "assertThat((count[0]++).gt(Bigint.ZERO));",
        };
        for (String body : bodies) {
            ParserDispatch.ParseException e =
                assertThrows(ParserDispatch.ParseException.class, () -> parse(body, ""), body);
            assertTrue(e.getMessage().contains(MSG), body + ": got " + e.getMessage());
        }
    }

    @Test
    void explicitShadowedOrReadIndexStillParses() {
        String[][] cases = {
            {"this.count[0] = Bigint.ONE;", ""},
            {"this.count[0]++;", ""},
            {"Bigint count = this.count;\n        count[0] = Bigint.ONE;", ""},
            {"count[0] = Bigint.ONE;", "Bigint count"},
            {"for (Bigint count = Bigint.ZERO; count.lt(Bigint.TWO); count++) { count[0] = Bigint.ONE; }", ""},
            {"this.count = count[0];", ""},
            {"this.count[count] = Bigint.ONE;", ""},
        };
        for (String[] c : cases) assertDoesNotThrow(() -> parse(c[0], c[1]), c[0]);
    }
}
