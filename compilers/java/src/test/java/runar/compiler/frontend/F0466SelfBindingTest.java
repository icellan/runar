package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.passes.Typecheck;

/**
 * F-0466: on .runar.py and .runar.rs {@code self} is the receiver, never a local or a
 * loop variable. This tier took them, and on .runar.rs read {@code let} or
 * {@code fn} followed by any other token as a local or method named {@code unknown}.
 *
 * <p>What this proves, for this tier: each binding of {@code self} is refused by the
 * parser or the type checker, and the same method with another name is accepted.
 * What it does not prove: the other tiers and the emitted script
 * (conformance/negatives/f0466-self-not-receiver-parity.test.ts).
 */
class F0466SelfBindingTest {

    private static final String PY = """
        from runar import StatefulSmartContract, Bigint, public

        class P(StatefulSmartContract):
            count: Bigint

            def __init__(self, count: Bigint):
                super().__init__(count)
                self.count = count

            @public
            def go(self, x: Bigint):
                BODY
        """;

    private static final String RS = """
        #[runar::stateful_contract]
        pub struct P {
            pub count: Bigint,
        }

        impl P {
            pub fn go(&mut self, x: Bigint) { BODY }
        }
        """;

    private static boolean accepted(String src, String body, String ext) {
        ContractNode contract;
        try {
            contract = ParserDispatch.parse(src.replace("BODY", body), "P.runar." + ext);
        } catch (Exception e) {
            return false;
        }
        return Typecheck.collect(contract).isEmpty();
    }

    private static void check(String src, String ext, String[][] cases) {
        for (String[] c : cases) {
            assertFalse(accepted(src, c[0], ext), c[0]);
            assertTrue(accepted(src, c[1], ext), c[1]);
        }
    }

    @Test
    void selfIsNotALocalOnPy() {
        check(PY, "py", new String[][] {
            {"self = x\n        self.count = self + 1", "q = x\n        self.count = q + 1"},
            {"self: Bigint = x\n        self.count = self", "q: Bigint = x\n        self.count = q"},
            {"for self in range(3):\n            self.count = x", "for q in range(3):\n            self.count = x"},
        });
    }

    @Test
    void selfIsNotALocalOnRs() {
        check(RS, "rs", new String[][] {
            {"let self = x; self.count = x;", "let q = x; self.count = q;"},
            {"let mut self = x; self.count = unknown;", "let mut q = x; q += 1; self.count = q;"},
            {"for self in 0..3 { self.count = x; }", "for q in 0..3 { self.count = x; }"},
            {"self.count = x; } fn self(&self, a: Bigint) { assert!(a > 0);", "self.count = x; } fn h(&self, a: Bigint) { assert!(a > 0);"},
            {"self.count = x; } fn let(&self, a: Bigint) { assert!(a > 0);", "self.count = x; } fn h(&self, a: Bigint) { assert!(a > 0);"},
        });
    }
}
