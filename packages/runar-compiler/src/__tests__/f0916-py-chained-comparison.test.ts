import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';

// F-0916: Python reads `a == b == c` as `a == b and b == c`. A second comparison
// operator in one unparenthesised comparison is refused.
// All tiers: conformance/negatives/f0916-py-chained-comparison-parity.test.ts.
const SRC: Record<string, [string, string]> = {
  "T.runar.py": [
    "from runar import SmartContract, Bigint, public, assert_\n\nclass T(SmartContract):\n    k: Bigint\n\n    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k\n\n    @public\n    def unlock(self, a: bool, b: bool, c: bool, n: Bigint):\n        assert_(n == self.k)\n        assert_(",
    ")\n",
  ],
};

/** File, expression, start of the one diagnostic ('' = parses). */
const ROWS: Array<[string, string, string]> = [
  ["T.runar.py", "a == b == c", "T.runar.py:13:23: chained comparison: Python reads "],
  ["T.runar.py", "a == n < 3", "T.runar.py:13:23: chained comparison: Python reads "],
  ["T.runar.py", "1 < n == a", "T.runar.py:13:22: chained comparison: Python reads "],
  ["T.runar.py", "1 < n < 3", "T.runar.py:13:22: chained comparison: Python reads "],
  ["T.runar.py", "a == (b == c) == a", "T.runar.py:13:30: chained comparison: Python reads "],
  ["T.runar.py", "(a == b) == c", ""],
  ["T.runar.py", "a == (n < 3)", ""],
  ["T.runar.py", "a == b and b == c or 1 < n", ""],
];

describe("F-0916: a chained comparison is refused", () => {
  for (const [file, expr, want] of ROWS) {
    it(`${want ? 'refuses' : 'parses'} \`${expr}\` (${file})`, () => {
      const [head, tail] = SRC[file]!;
      const got = parse(head + expr + tail, file).errors
        .filter((e) => e.severity === 'error')
        .map((e) => `${e.loc?.file}:${e.loc?.line}:${e.loc?.column}: ${e.message}`);
      expect(got.map((g) => g.slice(0, want.length))).toEqual(want ? [want] : []);
    });
  }
});
