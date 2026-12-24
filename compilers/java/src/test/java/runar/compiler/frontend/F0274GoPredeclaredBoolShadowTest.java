package runar.compiler.frontend;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * F-0274 (CX-BUG-045): a .runar.go binding spelled {@code true} or
 * {@code false} is refused with the shared sentence. In Go those are
 * predeclared constants, not keywords, so the binding is legal Go; this tier
 * accepted it and then read every later {@code true} / {@code false} as the
 * literal.
 *
 * <p>Proves: each binding form is refused with the shared sentence; a
 * parameter spelled {@code True} is an ordinary name. Does NOT prove the other
 * tiers (see conformance/negatives/f0274-go-predeclared-bool-shadow-parity.test.ts).
 */
class F0274GoPredeclaredBoolShadowTest {

    private static String src(String helper, String body) {
        return "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n"
            + "type B struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n"
            + helper + "\nfunc (c *B) Unlock(a runar.Bigint, b runar.Bool) {\n" + body + "\n\trunar.Assert(a == c.K)\n}\n";
    }

    private static String errorsOf(String helper, String body) {
        try {
            GoParser.parse(src(helper, body), "B.runar.go");
            return "";
        } catch (GoParser.ParseException e) {
            return e.getMessage();
        }
    }

    private static String msg(String n) {
        return "'" + n + "' shadows the predeclared constant '" + n + "'; "
            + "shadowing true or false is not supported in .runar.go source, rename it";
    }

    @Test
    void predeclaredBindingIsRefused() {
        String[][] cases = {
            {"\nfunc pick(true runar.Bool) runar.Bool {\n\treturn true\n}\n", "\trunar.Assert(pick(b))", "true"},
            {"", "\tfalse := b\n\trunar.Assert(false)", "false"},
            {"", "\tvar true runar.Bool = b\n\trunar.Assert(true)", "true"},
            {"", "\tfor true := 0; true < 2; true++ {\n\t\trunar.Assert(b)\n\t}", "true"},
        };
        List<String> failures = new ArrayList<>();
        for (String[] c : cases) {
            String got = errorsOf(c[0], c[1]);
            if (!got.contains(msg(c[2]))) failures.add(c[1] + ": got " + got);
        }
        assertTrue(failures.isEmpty(), String.join("\n", failures));
    }

    @Test
    void capitalisedTrueIsAnOrdinaryName() {
        assertEquals("", errorsOf("\nfunc pick(True runar.Bool) runar.Bool {\n\treturn True\n}\n", "\trunar.Assert(pick(b))"));
    }

    /**
     * F-0274 round 2 (review): a package-scope const, var, type or func spelled
     * {@code true} / {@code false} shadows the predeclared constant for the
     * whole file. The parser skipped package-scope const/var, so
     * {@code const true = false} compiled with every later {@code true} read
     * as the literal.
     */
    @Test
    void packageScopePredeclaredIsRefused() {
        String[][] cases = {
            {"const true = false", "\trunar.Assert(true == b)", "true"},
            {"var false = true", "\trunar.Assert(false == b)", "false"},
            {"const (\n\tx    = 1\n\ttrue = false\n)", "\trunar.Assert(true == b)", "true"},
            {"func true() runar.Bool {\n\treturn false\n}", "\trunar.Assert(b)", "true"},
            {"type true = runar.Bool", "\trunar.Assert(b)", "true"},
        };
        List<String> failures = new ArrayList<>();
        for (String[] c : cases) {
            String src = "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" + c[0] + "\n\n"
                + "type B struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n"
                + "func (c *B) Unlock(a runar.Bigint, b runar.Bool) {\n" + c[1] + "\n\trunar.Assert(a == c.K)\n}\n";
            String got;
            try {
                GoParser.parse(src, "B.runar.go");
                got = "";
            } catch (GoParser.ParseException e) {
                got = e.getMessage();
            }
            if (!got.contains(msg(c[2]))) failures.add(c[0] + ": got " + got);
        }
        assertTrue(failures.isEmpty(), String.join("\n", failures));
    }
}
