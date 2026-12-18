package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

// F-0741 (CX-BUG-040): a .runar.go block comment left open at end of file is
// an error at its opening `/*`, as in Go ("comment not terminated").
//
// Pre-fix this tier's Go lexer stopped the comment scan at EOF with no
// diagnostic, so a complete contract followed by an unclosed `/*` compiled
// (009c), while the Go and Rust tiers refused it.
//
// What this proves: an unclosed comment after a complete contract (on its own
// line, or as the file's last two bytes) is refused with "unterminated block
// comment" at the line and 0-based column of `/*`; a closed comment and a
// non-nesting `/* a /* b */` parse.
// What it does not prove: the other tiers
// (conformance/negatives/f0741-go-unterminated-block-comment-parity.test.ts).
class F0741GoUnterminatedBlockCommentTest {

    private static final String FILE = "A.runar.go";
    private static final String MSG = "unterminated block comment";

    private static final String BASE = String.join("\n", List.of(
        "package contract",
        "",
        "import runar \"github.com/icellan/runar/packages/runar-go\"",
        "",
        "type A struct {",
        "\trunar.SmartContract",
        "\tK runar.Bigint `runar:\"readonly\"`",
        "}",
        "",
        "func (c *A) Unlock(x runar.Bigint) {",
        "\trunar.Assert(x == c.K)",
        "}",
        ""));

    private static String refusal(String source) {
        try {
            ParserDispatch.parse(source, FILE);
            return null;
        } catch (ParserDispatch.ParseException e) {
            return e.getMessage();
        }
    }

    @Test
    void unclosedCommentIsRefused() {
        String[][] cases = {
            {BASE + "\n  /* never closed\n", "14:2"},
            {BASE + "/*", "13:0"},
        };
        for (String[] c : cases) {
            String msg = refusal(c[0]);
            assertNotNull(msg, c[1] + ": accepted");
            String want = FILE + ":" + c[1] + ": " + MSG;
            assertTrue(msg.contains(want), "want " + want + ", got " + msg);
        }
    }

    @Test
    void closedCommentsAreAccepted() {
        assertDoesNotThrow(() -> ParserDispatch.parse(BASE + "\n/* closed */\n", FILE));
        assertDoesNotThrow(() -> ParserDispatch.parse(BASE + "\n/* a /* b */\n", FILE));
    }
}
