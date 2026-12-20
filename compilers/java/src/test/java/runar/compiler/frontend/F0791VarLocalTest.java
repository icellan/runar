package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import org.junit.jupiter.api.Test;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.passes.Typecheck;

/**
 * F-0791 (CL-BUG-308) — a .runar.java {@code var} local is refused with a
 * located diagnostic naming {@code var}, as in every peer tier.
 *
 * <p>javac's parse tree carries no type for {@code var y = x;} (the type is
 * inferred later, and the Java tier never attributes). The Java tier handed
 * that null type to {@code convertType}, which dereferenced it: the user saw
 * {@code Cannot invoke "com.sun.source.tree.Tree.getKind()" because "type" is
 * null}. TS, Go, Rust, Python, Ruby and Zig read {@code var} as a named type
 * and refuse the declaration at type check with
 * "type 'bigint' is not assignable to type 'var'" at the declaration
 * (12:8 here); the Java tier now does the same.
 *
 * <p>What this proves: the Java tier parses the source without a null
 * dereference and its type check refuses the declaration with the peer
 * sentence, located at 12:8, for a statement local and a for-loop initialiser.
 * What it does NOT prove: anything about the other F-0791 sub-defects
 * ({@code final} fields, receiver-agnostic method lowering), or on chain.
 */
class F0791VarLocalTest {

    private static String src(String body) {
        return "import runar.lang.SmartContract;\n"
            + "import runar.lang.annotations.Public;\n"
            + "import runar.lang.annotations.Readonly;\n"
            + "import runar.lang.types.Bigint;\n"
            + "import static runar.lang.Builtins.assertThat;\n"
            + "\n"
            + "class VarL extends SmartContract {\n"
            + "    @Readonly Bigint target;\n"
            + "    VarL(Bigint target) { super(target); this.target = target; }\n"
            + "    @Public\n"
            + "    void unlock(Bigint x) {\n"
            + body
            + "    }\n"
            + "}\n";
    }

    private static void refusedAtTypecheck(String body, String where) {
        ContractNode c;
        try {
            c = JavaParser.parse(src(body), "VarL.runar.java");
        } catch (NullPointerException e) {
            fail("null dereference instead of a diagnostic: " + e.getMessage());
            return;
        }
        Typecheck.TypeCheckException ex = assertThrows(Typecheck.TypeCheckException.class, () -> Typecheck.run(c));
        boolean matched = ex.errors().stream().anyMatch(e -> e.contains(where) && e.contains("not assignable to type 'var'"));
        assertTrue(matched, "expected a 'var' refusal at " + where + ", got: " + ex.errors());
    }

    @Test
    void varLocalIsRefusedWithALocatedDiagnostic() {
        refusedAtTypecheck("        var y = x;\n        assertThat(y == target);\n", "12:8");
    }

    @Test
    void varForInitialiserIsRefusedWithALocatedDiagnostic() {
        refusedAtTypecheck(
            "        for (var i = x; i < target; i = i + 1) { assertThat(i > 0); }\n        assertThat(x == target);\n",
            "12:13");
    }
}
