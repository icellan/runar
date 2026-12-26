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
