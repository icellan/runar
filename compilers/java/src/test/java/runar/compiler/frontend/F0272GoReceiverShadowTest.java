package runar.compiler.frontend;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * F-0272 (CX-BUG-039): a .runar.go parameter or local whose camelCase name
 * equals the method receiver's is refused at the binding. Selector
 * resolution compares against one method-wide receiver name, so
 * {@code c := a + 1; runar.Assert(c.K == 2)} inside a branch compiled as a
 * read of the contract property K.
 *
 * <p>Proves: every binding form ({@code :=}, {@code var}, {@code for}
 * initializer, parameter, the case-folded spelling {@code C}) is refused by
 * this tier's parser with the shared sentence; a renamed binding is not.
 * Does NOT prove the other tiers (see
 * conformance/negatives/f0272-go-receiver-shadow-parity.test.ts).
 */
class F0272GoReceiverShadowTest {

    private static String src(String sig, String body) {
        return "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n"
            + "type Shadow struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n"
            + "func (c *Shadow) Unlock(" + sig + ") {\n" + body + "\n\trunar.Assert(c.K == a)\n}\n";
    }

    private static String errorsOf(String sig, String body) {
        try {
            GoParser.parse(src(sig, body), "Shadow.runar.go");
            return "";
        } catch (GoParser.ParseException e) {
            return e.getMessage();
        }
    }

    private static String msg(String name) {
        return "'" + name + "' shadows the method receiver 'c' (names are compared after camelCase conversion); "
            + "shadowing the receiver is not supported in .runar.go source, rename it";
    }

    @Test
    void receiverShadowIsRefused() {
        String[][] cases = {
            {"a runar.Bigint", "\tif a > 0 {\n\t\tc := a + 1\n\t\trunar.Assert(c.K == 2)\n\t}", "c"},
            {"a runar.Bigint", "\tif a > 0 {\n\t\tC := a + 1\n\t\trunar.Assert(C == 2)\n\t}", "C"},
            {"a runar.Bigint", "\tif a > 0 {\n\t\tvar c runar.Bigint = a\n\t\trunar.Assert(c == 2)\n\t}", "c"},
            {"a runar.Bigint", "\tfor c := 0; c < 2; c++ {\n\t\trunar.Assert(a == a)\n\t}", "c"},
            {"a runar.Bigint, C runar.Bigint", "\trunar.Assert(C == 2)", "C"},
        };
        List<String> failures = new ArrayList<>();
        for (String[] c : cases) {
            String got = errorsOf(c[0], c[1]);
            if (!got.contains(msg(c[2]))) failures.add(c[1] + ": got " + got);
        }
        assertTrue(failures.isEmpty(), String.join("\n", failures));
    }

    @Test
    void renamedBindingIsAccepted() {
        assertEquals("", errorsOf("a runar.Bigint", "\tif a > 0 {\n\t\tx := a + 1\n\t\trunar.Assert(x == 2)\n\t}"));
    }

    /**
     * F-0272 round 2: a named result is a binding like a parameter. Before this,
     * {@code func (c *P) pick(x runar.Bigint) (C runar.Bigint) { return C.K }}
     * compiled in this tier as a read of the contract property (76007b9c77).
     */
    @Test
    void namedResultShadowingTheReceiverIsRefused() {
        String src = "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n"
            + "type P struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n"
            + "func (c *P) Unlock(a runar.Bigint) {\n\trunar.Assert(c.pick(a) == a)\n}\n\n"
            + "func (c *P) pick(x runar.Bigint) (C runar.Bigint) {\n\treturn C.K\n}\n";
        String got;
        try {
            GoParser.parse(src, "P.runar.go");
            got = "";
        } catch (GoParser.ParseException e) {
            got = e.getMessage();
        }
        assertTrue(got.contains(msg("C")), got);
    }
}
