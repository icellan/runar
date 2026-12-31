package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;

// F-0916: Python reads `a == b == c` as `a == b and b == c`. A second comparison
// operator in one unparenthesised comparison is refused.
// All tiers: conformance/negatives/f0916-py-chained-comparison-parity.test.ts.
class F0916PyChainedComparisonTest {
    private static final Map<String, String[]> SRC = Map.of(
        "T.runar.py", new String[] {
            "from runar import SmartContract, Bigint, public, assert_\n\nclass T(SmartContract):\n    k: Bigint\n\n    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k\n\n    @public\n    def unlock(self, a: bool, b: bool, c: bool, n: Bigint):\n        assert_(n == self.k)\n        assert_(",
            ")\n"});

    /** File, expression, start of the one diagnostic ("" = parses). */
    private static final String[][] ROWS = {
        {"T.runar.py", "a == b == c", "T.runar.py:13:23: chained comparison: Python reads "},
        {"T.runar.py", "a == n < 3", "T.runar.py:13:23: chained comparison: Python reads "},
        {"T.runar.py", "1 < n == a", "T.runar.py:13:22: chained comparison: Python reads "},
        {"T.runar.py", "1 < n < 3", "T.runar.py:13:22: chained comparison: Python reads "},
        {"T.runar.py", "a == (b == c) == a", "T.runar.py:13:30: chained comparison: Python reads "},
        {"T.runar.py", "(a == b) == c", ""},
        {"T.runar.py", "a == (n < 3)", ""},
        {"T.runar.py", "a == b and b == c or 1 < n", ""},
    };

    @Test
    void pyChainedComparison() {
        for (String[] r : ROWS) {
            String src = SRC.get(r[0])[0] + r[1] + SRC.get(r[0])[1];
            if (r[2].isEmpty()) {
                assertDoesNotThrow(() -> ParserDispatch.parse(src, r[0]), r[1]);
                continue;
            }
            Exception e = assertThrows(Exception.class, () -> ParserDispatch.parse(src, r[0]), r[1]);
            assertTrue(e.getMessage().startsWith(r[2]), r[1] + ": " + e.getMessage());
            assertTrue(e.getMessage().indexOf(r[0] + ":", 1) < 0, r[1] + ": more than one error: " + e.getMessage());
        }
    }
}
