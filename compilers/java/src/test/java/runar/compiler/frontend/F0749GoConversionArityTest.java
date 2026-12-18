package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

// F-0749 (CX-BUG-060): a .runar.go type conversion runar.Int, runar.Bigint,
// runar.BigintBig or runar.Bool with other than one argument is an error on
// the call.
//
// Pre-fix this tier replaced a wrong-arity conversion with the literal 0 and
// no diagnostic: runar.Assert(runar.Int(x, x) == c.K) and
// runar.Assert(runar.Int() == c.K) compiled to 00009c77, a script that never
// reads K, while the other tiers refuse both.
//
// What this proves: zero and two arguments are refused with
// "runar.Int() expects exactly 1 argument, got N" at the call (1-based line,
// 0-based column of `runar`); runar.Int(x) parses.
// What it does not prove: the other tiers
// (conformance/negatives/f0749-go-call-args-parity.test.ts).
class F0749GoConversionArityTest {

    private static final String FILE = "A.runar.go";

    private static String src(String stmt) {
        return "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n"
            + "type A struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n"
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
    void wrongArityConversionIsRefused() {
        String[][] cases = {
            {"runar.Assert(runar.Int(x, x) == c.K)", "runar.Int() expects exactly 1 argument, got 2"},
            {"runar.Assert(runar.Int() == c.K)", "runar.Int() expects exactly 1 argument, got 0"},
            {"runar.Assert(runar.Bigint(x, x) == c.K)", "runar.Bigint() expects exactly 1 argument, got 2"},
        };
        for (String[] c : cases) {
            String msg = refusal(src(c[0]));
            assertNotNull(msg, c[0] + ": accepted");
            String want = FILE + ":11:14: " + c[1];
            assertTrue(msg.contains(want), "want " + want + ", got " + msg);
        }
    }

    @Test
    void oneArgumentConversionIsAccepted() {
        assertDoesNotThrow(() -> ParserDispatch.parse(src("runar.Assert(runar.Int(x) == c.K)"), FILE));
    }
}
