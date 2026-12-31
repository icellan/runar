package runar.compiler.frontend;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * F-0718 (CL-BUG-159): a .runar.go {@code :=} whose left side is not a name is
 * refused. This tier read {@code c.Count := x} as a declaration with an empty
 * name, so the property write and the whole state continuation disappeared.
 *
 * <p>Proves: each non-name left side is refused by this tier's parser; an
 * ordinary {@code y := x} is not. Does NOT prove the other tiers (see
 * conformance/negatives/f0718-go-define-non-name-parity.test.ts).
 */
class F0718GoDefineNonNameTest {

    private static String errorsOf(String body) {
        String src = "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n"
            + "type C struct {\n\trunar.StatefulSmartContract\n\tCount runar.Bigint\n}\n\n"
            + "func (c *C) M(x runar.Bigint) {\n\t" + body + "\n\trunar.Assert(x > 0)\n}\n";
        try {
            GoParser.parse(src, "C.runar.go");
            return "";
        } catch (GoParser.ParseException e) {
            return e.getMessage();
        }
    }

    @Test
    void nonNameLeftSideIsRefused() {
        String[] bodies = {
            "c.Count := x",
            "z := x\n\tz[0] := x\n\tc.Count = x",
            "runar.Abs(x) := x\n\tc.Count = x",
            "runar.Abs := x\n\tc.Count = x",
            "runar.Bigint(y) := x\n\tc.Count = x",
            "(y) := x\n\tc.Count = x",
            "x + 1 := x\n\tc.Count = x",
            "1 := x\n\tc.Count = x",
        };
        List<String> failures = new ArrayList<>();
        for (String body : bodies) {
            String got = errorsOf(body);
            if (!got.contains("the left side of := must be an identifier")) failures.add(body + ": got " + got);
        }
        assertTrue(failures.isEmpty(), String.join("\n", failures));
    }

    @Test
    void aNameIsAccepted() {
        assertEquals("", errorsOf("y := x\n\tc.Count = y"));
    }
}
