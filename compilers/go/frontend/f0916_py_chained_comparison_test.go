package frontend

import (
	"strings"
	"testing"
)

// TestF0916_PyChainedComparison is F-0916.
// Python reads `a == b == c` as `a == b and b == c`. A second comparison
// operator in one unparenthesised comparison is refused.
// All tiers: conformance/negatives/f0916-py-chained-comparison-parity.test.ts.
func TestF0916_PyChainedComparison(t *testing.T) {
	src := map[string][2]string{
		"T.runar.py": {
			"from runar import SmartContract, Bigint, public, assert_\n\nclass T(SmartContract):\n    k: Bigint\n\n    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k\n\n    @public\n    def unlock(self, a: bool, b: bool, c: bool, n: Bigint):\n        assert_(n == self.k)\n        assert_(",
			")\n",
		},
	}
	for _, c := range []struct{ file, expr, want string }{
		{"T.runar.py", "a == b == c", "T.runar.py:13:23: chained comparison: Python reads "},
		{"T.runar.py", "a == n < 3", "T.runar.py:13:23: chained comparison: Python reads "},
		{"T.runar.py", "1 < n == a", "T.runar.py:13:22: chained comparison: Python reads "},
		{"T.runar.py", "1 < n < 3", "T.runar.py:13:22: chained comparison: Python reads "},
		{"T.runar.py", "a == (b == c) == a", "T.runar.py:13:30: chained comparison: Python reads "},
		{"T.runar.py", "(a == b) == c", ""},
		{"T.runar.py", "a == (n < 3)", ""},
		{"T.runar.py", "a == b and b == c or 1 < n", ""},
	} {
		res := ParseSource([]byte(src[c.file][0]+c.expr+src[c.file][1]), c.file)
		if c.want == "" {
			if len(res.Errors) != 0 {
				t.Errorf("%s: unexpected errors %v", c.expr, res.Errors)
			}
			continue
		}
		if len(res.Errors) != 1 || !strings.HasPrefix(res.Errors[0].FormatMessage(), c.want) {
			t.Errorf("%s: want one error starting %q, got %v", c.expr, c.want, res.Errors)
		}
	}
}
