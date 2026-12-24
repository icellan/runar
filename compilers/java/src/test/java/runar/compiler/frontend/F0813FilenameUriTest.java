package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import runar.compiler.ir.ast.ContractNode;

/**
 * F-0813 (CX-BUG-162) — a legal source path that is not a legal URI.
 *
 * <p>The javac adapter built its URI as {@code URI.create("mem:///" + name)}
 * from the caller's filename, unescaped, before javac parsed anything, so a
 * path with a space ({@code /tmp/dir with space/P.runar.java}) threw
 * {@code IllegalArgumentException: Illegal character in path} and the source
 * never reached the parser.
 *
 * <p>What this proves: a valid contract parses when its path has a directory
 * or a file name with a space (or a {@code %} or {@code #}), and a diagnostic
 * still names the path exactly as the caller supplied it.
 * What it does NOT prove: the other tiers (none builds a URI from the path),
 * or anything on chain.
 */
class F0813FilenameUriTest {

    private static final String SRC = "import runar.lang.SmartContract;\n"
        + "import runar.lang.annotations.Public;\n"
        + "import runar.lang.annotations.Readonly;\n"
        + "import runar.lang.types.Bigint;\n"
        + "import static runar.lang.Builtins.assertThat;\n"
        + "\n"
        + "class P extends SmartContract {\n"
        + "    @Readonly Bigint target;\n"
        + "    P(Bigint target) { super(target); this.target = target; }\n"
        + "    @Public\n"
        + "    void unlock(Bigint x) { assertThat(x == target); }\n"
        + "}\n";

    @Test
    void pathWithASpaceParses() {
        for (String path : new String[] {
            "/tmp/dir with space/P.runar.java",
            "dir with space/P.runar.java",
            "/tmp/odd%dir#x/P.runar.java",
            "/tmp/x/My P.runar.java",
        }) {
            ContractNode c = JavaParser.parse(SRC, path);
            assertEquals("P", c.name(), path);
        }
    }

    @Test
    void diagnosticKeepsTheSuppliedPath() {
        String path = "/tmp/dir with space/P.runar.java";
        JavaParser.ParseException e = assertThrows(JavaParser.ParseException.class,
            () -> JavaParser.parse(SRC.replace("class P extends SmartContract {", "class P extends SmartContract<X> {"), path));
        assertTrue(e.getMessage().contains(path + ":7:"), e.getMessage());
    }
}
