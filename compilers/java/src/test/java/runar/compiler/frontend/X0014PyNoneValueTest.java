package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import org.junit.jupiter.api.Test;

/**
 * X-0014 — {@code None} used as a VALUE in a .runar.py contract is refused
 * with the shared text. This tier (like the other six) mapped the name
 * {@code None} to the bigint literal 0 (PyParser), so
 * {@code fee = None; assert_(paid >= fee)} compiled as {@code paid >= 0}
 * (hex 00a2, identical to {@code fee = 0}) and {@code paid == None} as
 * {@code paid == 0}.
 *
 * <p>What this proves: {@link ParserDispatch#parse} refuses each
 * value-position shape (assignment, typed local, argument, return,
 * comparison, class-level property initializer) with the shared text at the
 * line of the {@code None}, and still parses the {@code -> None} return
 * annotation (the one exemption), True and False, and {@code None} inside
 * comments, a docstring, a bytes literal and an identifier. What it does NOT
 * prove: the other tiers or the emitted bytes
 * (conformance/negatives/x0014-py-none-value-parity.test.ts).
 */
class X0014PyNoneValueTest {

    private static final String WANT =
        "None is not supported: Rúnar has no null value; initialise with an explicit value";

    private static String py(String body, String helper, String props, String annot) {
        return "from runar import SmartContract, Bigint, ByteString, public, assert_\n\n"
            + "class U(SmartContract):\n"
            + "    t: Bigint\n"
            + props + "\n"
            + "    def __init__(self, t: Bigint):\n"
            + "        super().__init__(t)\n"
            + "        self.t = t\n"
            + helper + "\n"
            + "    @public\n"
            + "    def verify(self, paid: Bigint, b: ByteString)" + annot + ":\n"
            + body + "\n";
    }

    private static int noneLine(String src) {
        String[] lines = src.split("\n", -1);
        for (int i = 0; i < lines.length; i++) if (lines[i].contains("None")) return i + 1;
        return 0;
    }

    private static void refused(String label, String src) {
        try {
            ParserDispatch.parse(src, "U.runar.py");
        } catch (ParserDispatch.ParseException e) {
            String m = e.getMessage();
            assertTrue(m.contains(WANT), label + ": expected '" + WANT + "', got: " + m);
            assertTrue(m.matches("(?s).*U\\.runar\\.py:" + noneLine(src) + ":\\d+: "
                + java.util.regex.Pattern.quote(WANT) + ".*"), label + ": not located at line " + noneLine(src) + ": " + m);
            return;
        }
        fail(label + ": accepted; None as a value must be refused");
    }

    private static void accepted(String label, String src) {
        try {
            ParserDispatch.parse(src, "U.runar.py");
        } catch (ParserDispatch.ParseException e) {
            fail(label + ": unexpected refusal: " + e.getMessage());
        }
    }

    @Test
    void noneValueRefused() {
        refused("fee = None", py("        fee = None\n        assert_(paid >= fee)", "", "", ""));
        refused("fee: Bigint = None", py("        fee: Bigint = None\n        assert_(paid >= fee)", "", "", ""));
        refused("argument", py("        assert_(paid >= self.f(None))", "\n    def f(self, x: Bigint) -> Bigint:\n        return x\n", "", ""));
        refused("return None", py("        assert_(paid >= self.f())", "\n    def f(self) -> Bigint:\n        return None\n", "", ""));
        refused("paid == None", py("        assert_(paid == None)", "", "", ""));
        refused("class-level", py("        assert_(paid >= self.fee)", "", "    fee: Bigint = None\n", ""));
    }

    @Test
    void controlsAccepted() {
        accepted("public -> None", py("        assert_(paid >= 0)", "", "", " -> None"));
        accepted("private -> None", py("        self.g(paid)\n        assert_(paid >= 0)", "\n    def g(self, a: Bigint) -> None:\n        assert_(a >= 0)\n", "", ""));
        accepted("True/False", py("        assert_(True)\n        assert_(not False)\n        fee = 0\n        assert_(paid >= fee)", "", "", ""));
        accepted("comments etc", py("        \"\"\"None again\"\"\"\n        none_fee = 0  # None\n        assert_(b != b\"None\")\n        assert_(paid >= none_fee)", "", "", ""));
    }
}
