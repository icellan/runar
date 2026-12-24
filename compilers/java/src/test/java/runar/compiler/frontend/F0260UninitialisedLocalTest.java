package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import org.junit.jupiter.api.Test;

/**
 * F-0260 — a local declaration without an initializer is refused, as the TS
 * reference refuses it ({@code Variable 'fee' must have an initializer},
 * spec/grammar.md's VariableDeclaration production).
 *
 * <p>This tier used to default the local to 0 on .runar.ts, .runar.move,
 * .runar.sol, .runar.go and .runar.py, so {@code assert(paid >= fee)}
 * compiled to {@code paid >= 0} (hex 00a2690000a0): a guard that accepts any
 * non-negative payment.
 *
 * <p>What this proves: {@link ParserDispatch#parse} refuses every listed shape
 * with the shared text prefixed by {@code file:line:col}, and accepts the same
 * contracts written with an initializer (and a .sol contract PROPERTY
 * without one). .runar.java keeps its own existing refusal
 * ({@code local variable fee must have an initializer}).
 *
 * <p>What it does NOT prove: the other tiers (their own suites and
 * conformance/negatives/f0260-uninitialised-local-parity.test.ts), or that
 * every legal declaration elsewhere is still accepted.
 */
class F0260UninitialisedLocalTest {

    private static String ts(String decl, String extra) {
        return "import { SmartContract, assert } from 'runar-lang';\n"
            + "class U extends SmartContract {\n"
            + "  readonly t: bigint;\n"
            + "  constructor(t: bigint) { super(t); this.t = t; }\n"
            + extra
            + "  public verify(paid: bigint): void {\n"
            + "    " + decl + "\n"
            + "    assert(paid >= fee);\n"
            + "  }\n"
            + "}\n";
    }

    private static String move(String decl) {
        return "module U {\n"
            + "    use runar::types::{Int};\n"
            + "    struct U { t: Int, }\n"
            + "    public fun verify(contract: &U, paid: Int) {\n"
            + "        " + decl + "\n"
            + "        assert!(paid >= fee, 0);\n"
            + "    }\n"
            + "}\n";
    }

    private static String sol(String decl, String props) {
        return "pragma runar ^0.1.0;\n"
            + "contract U is SmartContract {\n"
            + "    int immutable t;\n"
            + props
            + "    constructor(int _t) { t = _t; }\n"
            + "    function verify(int paid) public {\n"
            + "        " + decl + "\n"
            + "        require(paid >= fee);\n"
            + "    }\n"
            + "}\n";
    }

    private static String go(String decl) {
        return "package contract\n\n"
            + "import runar \"github.com/icellan/runar/packages/runar-go\"\n\n"
            + "type U struct {\n"
            + "\trunar.SmartContract\n"
            + "\tT runar.Int `runar:\"readonly\"`\n"
            + "}\n\n"
            + "func (c *U) Verify(paid runar.Int) {\n"
            + "\t" + decl + "\n"
            + "\trunar.Assert(paid >= fee)\n"
            + "}\n";
    }

    private static String py(String decl) {
        return "from runar import SmartContract, Bigint, public, assert_\n\n"
            + "class U(SmartContract):\n"
            + "    t: Bigint\n\n"
            + "    def __init__(self, t: Bigint):\n"
            + "        super().__init__(t)\n"
            + "        self.t = t\n\n"
            + "    @public\n"
            + "    def verify(self, paid: Bigint):\n"
            + "        " + decl + "\n"
            + "        assert_(paid >= fee)\n";
    }

    private static void refused(String label, String src, String file, String name, int line) {
        String want = "Variable '" + name + "' must have an initializer";
        try {
            ParserDispatch.parse(src, file);
        } catch (ParserDispatch.ParseException e) {
            String m = e.getMessage();
            assertTrue(m.contains(want), label + ": expected '" + want + "', got: " + m);
            assertTrue(m.matches("(?s).*" + java.util.regex.Pattern.quote(file) + ":" + line + ":\\d+: "
                + java.util.regex.Pattern.quote(want) + ".*"), label + ": not located at line " + line + ": " + m);
            return;
        }
        fail(label + ": " + file + " was accepted; an uninitialised local must be refused");
    }

    private static void accepted(String label, String src, String file) {
        try {
            ParserDispatch.parse(src, file);
        } catch (ParserDispatch.ParseException e) {
            fail(label + ": unexpected refusal: " + e.getMessage());
        }
    }

    @Test
    void tsUninitialisedLocalRefused() {
        for (String d : new String[] {"let fee: bigint;", "let fee;", "var fee: bigint;", "const fee: bigint;",
                "let fee: bigint;\n    fee = paid;"}) {
            refused(".ts " + d, ts(d, ""), "U.runar.ts", "fee", 6);
        }
        refused(".ts for-init", ts("for (let i: bigint; i < 2n; i++) { }\n    const fee = 1n;", ""), "U.runar.ts", "i", 6);
        refused(".ts helper", ts("const fee = 1n;", "  private h(): bigint { let k: bigint; return k; }\n"),
            "U.runar.ts", "k", 5);
        accepted(".ts control", ts("let fee: bigint = 0n;", ""), "U.runar.ts");
    }

    @Test
    void moveUninitialisedLocalRefused() {
        for (String d : new String[] {"let fee: Int;", "let fee;", "let mut fee: Int;"}) {
            refused(".move " + d, move(d), "U.runar.move", "fee", 5);
        }
        accepted(".move control", move("let fee: Int = 0;"), "U.runar.move");
    }

    @Test
    void solUninitialisedLocalRefused() {
        refused(".sol int fee;", sol("int fee;", ""), "U.runar.sol", "fee", 6);
        refused(".sol int fee; assign", sol("int fee;\n        fee = paid;", ""), "U.runar.sol", "fee", 6);
        refused(".sol bool ok;", sol("bool ok;\n        int fee = 0;", ""), "U.runar.sol", "ok", 6);
        accepted(".sol control", sol("int fee = 0;", ""), "U.runar.sol");
        accepted(".sol property", sol("int fee = 0;", "    int count;\n"), "U.runar.sol");
    }

    @Test
    void goVarWithoutInitializerRefused() {
        refused(".go var", go("var fee runar.Int"), "U.runar.go", "fee", 11);
        refused(".go var assign", go("var fee runar.Int\n\tfee = paid"), "U.runar.go", "fee", 11);
        accepted(".go control", go("var fee runar.Int = 0"), "U.runar.go");
    }

    @Test
    void pyBareAnnotationRefused() {
        for (String d : new String[] {"fee: Bigint", "fee: Bigint\n        fee = paid", "fee = paid\n        fee: Bigint"}) {
            String src = py(d);
            int line = d.startsWith("fee = paid") ? 13 : 12;
            refused(".py " + d, src, "U.runar.py", "fee", line);
        }
        accepted(".py control", py("fee: Bigint = 0"), "U.runar.py");
    }
}
