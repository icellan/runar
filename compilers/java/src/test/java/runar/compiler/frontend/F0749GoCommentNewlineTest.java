package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import org.junit.jupiter.api.Test;

// F-0749 round 3 (CX-BUG-060): in .runar.go a general comment that contains
// a line break acts like a line break, as in Go: a `;` is inserted after it
// under the usual rule.
//
// Pre-fix this tier's Go lexer inserted the `;` only at a newline character
// outside comments, so `c.add(x, x /* a\nb */)` compiled (the hex of
// `c.add(x, x)`) while gofmt ("missing ',' before newline in argument
// list"), the Go, TS, Rust and Ruby tiers refuse it.
//
// What this proves: that call is refused; the one-line comment and a
// multi-line comment after a trailing `,` still parse.
// What it does not prove: the other tiers
// (conformance/negatives/f0749-go-call-args-parity.test.ts).
class F0749GoCommentNewlineTest {

    private static final String FILE = "A.runar.go";

    private static String src(String stmt) {
        return "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n"
            + "type A struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n"
            + "func (c *A) add(a runar.Bigint, b runar.Bigint) runar.Bigint {\n\treturn a + b\n}\n\n"
            + "func (c *A) Unlock(x runar.Bigint) {\n\t" + stmt + "\n}\n";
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
    void multilineCommentBeforeCloseParenIsRefused() {
        assertNotNull(refusal(src("runar.Assert(c.add(x, x /* a\nb */) == c.K)")), "accepted");
    }

    @Test
    void commentsThatDoNotEndALineAreAccepted() {
        assertDoesNotThrow(() -> ParserDispatch.parse(src("runar.Assert(c.add(x, x /* a */) == c.K)"), FILE));
        assertDoesNotThrow(() -> ParserDispatch.parse(src("runar.Assert(c.add(x, x, /* a\nb */) == c.K)"), FILE));
    }
}
