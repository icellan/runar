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

    // Round 4 (review): Go inserts a `;` at a line break (or a comment that
    // spans lines) only after an identifier, a literal, break, continue,
    // fallthrough, return, ++, --, ), ] or }. The round-3 change also
    // inserted one after a multi-line comment that follows a keyword, which
    // refused valid Go such as `if /* a\nb */ x > 5 {`.
    private static final String KW_BASE =
        "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n"
        + "type A struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n"
        + "func (c *A) Unlock(x runar.Bigint) {\n\ty := x\n"
        + "\tif x > 5 {\n\t\ty = x - 1\n\t} else if x > 2 {\n\t\ty = x + 2\n\t} else {\n\t\ty = x + 1\n\t}\n"
        + "\tfor i := 0; i < 2; i++ {\n\t\ty = y + 1\n\t}\n"
        + "\tvar z runar.Bigint = y\n\trunar.Assert(z == c.K)\n}\n";
    private static final String C = "/* a\nb */";

    @Test
    void multilineCommentAfterAKeywordIsNotALineBreak() {
        String[][] shapes = {
            {"\tif x > 5 {", "\tif " + C + " x > 5 {"},
            {"\t} else {", "\t} else " + C + " {"},
            {"\t} else if", "\t} else " + C + " if"},
            {"\tfor i", "\tfor " + C + " i"},
            {"func (c *A)", "func " + C + " (c *A)"},
            {"type A struct", "type " + C + " A struct"},
            {"A struct {", "A struct " + C + " {"},
            {"package contract", "package " + C + " contract"},
            {"\tvar z", "\tvar " + C + " z"},
        };
        assertDoesNotThrow(() -> ParserDispatch.parse(KW_BASE, FILE));
        for (String[] sh : shapes) {
            String src = KW_BASE.replaceFirst(java.util.regex.Pattern.quote(sh[0]), java.util.regex.Matcher.quoteReplacement(sh[1]));
            String msg = refusal(src);
            org.junit.jupiter.api.Assertions.assertNull(msg, sh[1] + ": " + msg);
        }
    }
}
