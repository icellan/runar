package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * F-0319 (CL-BUG-083, AG-BUG-078): {@code ++} / {@code --} on a {@code const} local is refused inside
 * an expression too. The const-reassignment pass (N-342) only looked at {@code s++;} as a
 * whole statement, so {@code const s = x; let y = s++;} compiled and advanced a constant.
 *
 * <p>What this proves, for this tier: a return value, a declaration initializer, a call
 * argument, an if condition and an operand are each refused once, at the enclosing
 * statement's line; the same program with {@code let} is accepted.
 *
 * <p>What it does not prove: the other tiers and the remaining positions
 * (conformance/negatives/f0319-const-nested-increment-parity.test.ts).
 */
class F0319ConstNestedIncrementTest {

    private static final String SRC = """
        import { SmartContract, assert } from 'runar-lang';
        class P extends SmartContract {
          readonly n: bigint;
          constructor(n: bigint) { super(n); this.n = n; }
          private h(v: bigint): bigint {
            KW s: bigint = v;
            return s++;
          }
          public u(x: bigint) {
            KW s: bigint = x;
            let y: bigint = s++;
            y = this.h(--s);
            if (-(s--) > 3n) {
              assert(this.n === s++);
            }
            assert(y + s === this.n);
          }
        }
        """;

    private static final String SENTENCE = "Cannot assign to 's' because it is a constant.";

    @Test
    void nestedIncrementOfConstIsRefused() {
        Exception e = assertThrows(Exception.class,
            () -> ParserDispatch.parse(SRC.replace("KW", "const"), "P.runar.ts"));
        String msg = e.getMessage();
        for (int line : new int[] {7, 11, 12, 13, 14}) {
            assertTrue(msg.lines().anyMatch(l -> l.contains("P.runar.ts:" + line + ":") && l.contains(SENTENCE)),
                "line " + line + " is not refused: " + msg);
        }
        assertEquals(5, msg.split(SENTENCE.replace(".", "\\."), -1).length - 1, msg);
    }

    @Test
    void theLetTwinIsAccepted() {
        assertDoesNotThrow(() -> ParserDispatch.parse(SRC.replace("KW", "let"), "P.runar.ts"));
    }
}
