package runar.compiler.passes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import runar.compiler.frontend.ParserDispatch;

/**
 * A constructor write that no compiled contract would carry is refused, and so is
 * any statement in a .runar.go / .runar.rs init() other than {@code property = value}. The
 * constructor body is not compiled into the locking script, so {@code c: bigint = 0n} with
 * {@code this.c = 5n} in the constructor used to deploy 0 without a diagnostic.
 *
 * <p>What this proves, for this tier: a literal, a conditional write, a parameter write and
 * a write in a called method are each refused once, on their own line; a parameter
 * assigned over an initializer and a write to a shadowing local are accepted.
 *
 * <p>An output intrinsic, an assert or a built-in call reached from the constructor, and a second constructor are refused; a
 * <p>.runar.sol local that hides a property is accepted.
 * <p>What it does not prove: the other tiers, the other surfaces and the compiled bytes
 * (conformance/negatives/constructor-write-ignored-parity.test.ts).
 */
class ConstructorWriteIgnoredTest {

    private static final String SRC = """
        import { StatefulSmartContract, assert } from 'runar-lang';
        class P extends StatefulSmartContract {
          k: bigint;
          c: bigint = 0n;
          constructor(k: bigint, c: bigint) {
            super(k, c);
            this.k = k;
            this.c = c;
            BODY
          }
          private reset(): void { this.c = 5n; }
          public u(x: bigint) {
            assert(x > 0n);
            this.c = x;
            this.k = x;
          }
        }
        """;

    private static final String REFUSED = """
        this.c = 5n;
            if (k > 3n) { this.c = c; }
            k++;
            this.reset();""";

    private static final String ACCEPTED = """
        if (k > 3n) {
              let c: bigint = 1n;
              c = 2n;
            }""";

    private static final String GO = """
        package contract

        import "github.com/icellan/runar/packages/runar-go"

        type P struct {
        	runar.StatefulSmartContract
        	C runar.Int
        	K runar.Int
        }

        func (c *P) init() {
        	c.C = 0
        	if true { c.K = 5 }
        	c.Cc = 5
        }

        func (c *P) U(x runar.Int) {
        	c.C = x
        	c.K = x
        }
        """;

    private static final String RS = """
        use runar::prelude::*;

        #[runar::stateful_contract]
        pub struct P {
            pub c: Bigint,
            pub k: Bigint,
        }

        impl P {
            fn init(&mut self) {
                self.c = 0;
                if true { self.k = 5; }
                self.cc = 5;
            }

            pub fn u(&mut self, x: Bigint) {
                self.c = x;
                self.k = x;
            }
        }
        """;

    private static final String INIT =
        "init() may contain only 'property = value' assignments to declared properties; "
            + "any other statement in it would be ignored";

    private static String sentence(String name) {
        return "The constructor's write to '" + name + "' would be ignored: the constructor body is not compiled "
            + "into the locking script, and only a top-level assignment of a constructor parameter to a "
            + "property sets a value. Give the property a literal initializer, or pass the value as a "
            + "constructor argument.";
    }

    private static List<String> validate(String body) throws Exception {
        return Validate.runCollecting(ParserDispatch.parse(SRC.replace("BODY", body), "P.runar.ts")).errors();
    }

    @Test
    void ignoredConstructorWritesAreRefused() throws Exception {
        List<String> errors = validate(REFUSED);
        assertEquals(4, errors.size(), errors.toString());
        String[] names = {"c", "c", "k", "c"};
        for (int i = 0; i < names.length; i++) {
            String at = "P.runar.ts:" + (9 + i) + ":";
            String sentence = sentence(names[i]);
            assertTrue(errors.stream().anyMatch(e -> e.contains(at) && e.contains(sentence)), at + " in " + errors);
        }
    }

    @Test
    void honouredConstructorWritesAreAccepted() throws Exception {
        assertEquals(List.of(), validate(ACCEPTED));
    }

    @Test
    void constructorOutputsAreRefused() throws Exception {
        String source = SRC.replace("BODY", "this.addOutput(1000n, k, c);\n    this.reset();")
            .replace("private reset(): void { this.c = 5n; }", "private reset(): void { this.addDataOutput(0n, '6a'); }");
        List<String> errors = Validate.runCollecting(ParserDispatch.parse(source, "P.runar.ts")).errors();
        assertEquals(2, errors.size(), errors.toString());
        assertTrue(errors.stream().anyMatch(e -> e.contains("P.runar.ts:9:") && e.contains(
            "The constructor's call to 'addOutput' would be ignored: the constructor body is not compiled into the locking script, so it cannot add an output. Add the output in a public method.")), errors.toString());
        assertTrue(errors.stream().anyMatch(e -> e.contains("P.runar.ts:10:") && e.contains(
            "The constructor's call to 'addDataOutput' would be ignored: the constructor body is not compiled into the locking script, so it cannot add an output. Add the output in a public method.")), errors.toString());
    }

    @Test
    void constructorAssertsAreRefused() throws Exception {
        String source = SRC.replace("BODY", "assert(k > 0n);\n    this.reset();")
            .replace("this.c = 5n; }", "assert(this.c > 0n); }");
        List<String> errors = Validate.runCollecting(ParserDispatch.parse(source, "P.runar.ts")).errors();
        assertEquals(2, errors.size(), errors.toString());
        String message = "The constructor's assert would be ignored: the constructor body is not compiled into the locking script, so it does not check the deployment arguments. Check them before deploying, or assert the condition in a public method.";
        for (int line = 9; line <= 10; line++) {
            String at = "P.runar.ts:" + line + ":";
            assertTrue(errors.stream().anyMatch(e -> e.contains(at) && e.contains(message)), at + " in " + errors);
        }
    }

    @Test
    void constructorBuiltinCallsAreRefused() throws Exception {
        String source = SRC.replace("BODY", "safediv(1n, k);\n    this.reset();").replace("this.c = 5n; }", "safediv(1n, this.c); }");
        List<String> errors = Validate.runCollecting(ParserDispatch.parse(source, "P.runar.ts")).errors();
        assertEquals(2, errors.size(), errors.toString());
        String message = "The constructor's call to 'safediv' would be ignored: the constructor body is not compiled into the locking script, so the call has no effect. Compute or check the value before deploying, or make the call in a public method.";
        for (int line = 9; line <= 10; line++) {
            String at = "P.runar.ts:" + line + ":";
            assertTrue(errors.stream().anyMatch(e -> e.contains(at) && e.contains(message)), at + " in " + errors);
        }
        List<String> used = validate("let half = safediv(k, 2n);");
        assertEquals(1, used.size(), used.toString());
        assertTrue(used.get(0).contains(message), used.toString());
    }

    @Test
    void aSecondConstructorIsRefused() throws Exception {
        String[][] cases = {
            {"sol", "pragma runar ^0.1.0;\ncontract P is SmartContract {\n    int immutable k;\n    int immutable c = 7;\n    constructor(int _k) { k = _k; int c = 1; c = 2; }\n    function m(int x) public { require(x == k + c); }\n}\n", "    constructor(int _k) { k = _k; int c = 1; c = 2; }\n"},
            {"py", "from runar import SmartContract, Bigint, public, assert_\n\nclass P(SmartContract):\n    k: Bigint\n\n    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k\n\n    @public\n    def m(self, x: Bigint):\n        assert_(x == self.k)\n", "    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k\n"},
            {"rb", "require 'runar'\n\nclass P < Runar::SmartContract\n  prop :k, Bigint\n\n  def initialize(k)\n    super(k)\n    @k = k\n  end\n\n  runar_public x: Bigint\n  def m(x)\n    assert x == @k\n  end\nend\n", "  def initialize(k)\n    super(k)\n    @k = k\n  end\n"},
            {"zig", "const runar = @import(\"runar\");\n\npub const P = struct {\n    pub const Contract = runar.SmartContract;\n\n    k: i64,\n\n    pub fn init(k: i64) P { return .{ .k = k }; }\n    pub fn m(self: *const P, x: i64) void { runar.assert(x == self.k); }\n};\n", "    pub fn init(k: i64) P { return .{ .k = k }; }\n"},
        };
        for (String[] c : cases) {
            String file = "P.runar." + c[0];
            // The .runar.sol source also writes a local that hides a property.
            assertEquals(List.of(), Validate.runCollecting(ParserDispatch.parse(c[1], file)).errors());
            String twice = c[1].replace(c[2], c[2] + c[2]);
            String msg = assertThrows(Exception.class, () -> ParserDispatch.parse(twice, file)).getMessage();
            assertEquals(2, msg.split("duplicate constructor", -1).length, msg);
        }
    }

    @Test
    void otherStatementsInInitAreRefused() {
        assertInit(GO, "P.runar.go", 13, 14);
        assertInit(RS, "P.runar.rs", 12, 13);
    }

    private static void assertInit(String source, String file, int... lines) {
        String msg = assertThrows(Exception.class, () -> ParserDispatch.parse(source, file)).getMessage();
        for (int line : lines) {
            assertTrue(msg.matches("(?s).*" + java.util.regex.Pattern.quote(file + ":" + line + ":") + "\\d+: "
                + java.util.regex.Pattern.quote(INIT) + ".*"), "line " + line + ": " + msg);
        }
        assertEquals(lines.length + 1, msg.split(java.util.regex.Pattern.quote(INIT), -1).length, msg);
    }
}
