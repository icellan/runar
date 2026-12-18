package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

// F-0743 (CX-BUG-042): in .runar.go, an `else` that starts on a later line
// than the closing `}` of its `if` block is a syntax error, as in Go (which
// inserts a semicolon at the line break).
//
// Pre-fix this tier attached the `else` to the preceding `if` and compiled
// the conditional, while the Go tier refused it.
//
// What this proves: `else {` and `else if` on the next line (also after a
// trailing line comment) are refused with the shared sentence at the `else`
// (1-based line, 0-based column); `} else {` on one line parses.
// What it does not prove: the other tiers
// (conformance/negatives/f0743-go-else-newline-parity.test.ts).
class F0743GoElseNewlineTest {

    private static final String FILE = "A.runar.go";
    private static final String MSG =
        "'else' must directly follow the closing '}' of the if block on the same line in .runar.go source "
            + "(Go ends the if statement at a line break or ';')";
    private static final String ELSE_BLOCK = "else {\n\t\ty = x + 1\n\t}";
    private static final String ELSE_IF = "else if x > 2 {\n\t\ty = x + 1\n\t}";

    private static String src(String between, String tail) {
        return "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n"
            + "type A struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n"
            + "func (c *A) Unlock(x runar.Bigint) {\n\ty := x\n\tif x > 5 {\n\t\ty = x - 1\n\t}"
            + between + tail + "\n\trunar.Assert(y == c.K)\n}\n";
    }

    private static String refusal(String source) {
        try {
            ParserDispatch.parse(source, FILE);
            return null;
        } catch (ParserDispatch.ParseException e) {
            return e.getMessage();
        }
    }

    @Test
    void elseOnNextLineIsRefused() {
        String[][] cases = {{"\n\t", ELSE_BLOCK}, {"\n\t", ELSE_IF}, {" // done\n\t", ELSE_BLOCK}};
        for (String[] c : cases) {
            String msg = refusal(src(c[0], c[1]));
            assertNotNull(msg, c[1] + ": accepted");
            String want = FILE + ":15:1: " + MSG;
            assertTrue(msg.contains(want), "want " + want + ", got " + msg);
        }
    }

    // Round 2 (review): `}; else {` on one line. The explicit `;` ends the if
    // statement in Go; this tier skipped it with the inserted ones and
    // compiled the conditional.
    @Test
    void elseAfterExplicitSemicolonIsRefused() {
        String msg = refusal(src("; ", ELSE_BLOCK));
        assertNotNull(msg, "}; else {: accepted");
        String want = FILE + ":14:4: " + MSG;
        assertTrue(msg.contains(want), "want " + want + ", got " + msg);
    }

    @Test
    void elseOnSameLineIsAccepted() {
        assertDoesNotThrow(() -> ParserDispatch.parse(src(" ", ELSE_BLOCK), FILE));
    }
}
