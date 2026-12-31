//! F-0916: Python reads `a == b == c` as `a == b and b == c`. A second comparison
//! operator in one unparenthesised comparison is refused.
//! All tiers: conformance/negatives/f0916-py-chained-comparison-parity.test.ts.

use runar_compiler_rust::frontend::parser::parse_source;

/// File, text before and after the expression.
const SRC: &[(&str, &str, &str)] = &[
    (
        "T.runar.py",
        "from runar import SmartContract, Bigint, public, assert_\n\nclass T(SmartContract):\n    k: Bigint\n\n    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k\n\n    @public\n    def unlock(self, a: bool, b: bool, c: bool, n: Bigint):\n        assert_(n == self.k)\n        assert_(",
        ")\n",
    ),
];

/// File, expression, start of the one diagnostic ("" = parses).
const ROWS: &[(&str, &str, &str)] = &[
    ("T.runar.py", "a == b == c", "T.runar.py:13:23: chained comparison: Python reads "),
    ("T.runar.py", "a == n < 3", "T.runar.py:13:23: chained comparison: Python reads "),
    ("T.runar.py", "1 < n == a", "T.runar.py:13:22: chained comparison: Python reads "),
    ("T.runar.py", "1 < n < 3", "T.runar.py:13:22: chained comparison: Python reads "),
    ("T.runar.py", "a == (b == c) == a", "T.runar.py:13:30: chained comparison: Python reads "),
    ("T.runar.py", "(a == b) == c", ""),
    ("T.runar.py", "a == (n < 3)", ""),
    ("T.runar.py", "a == b and b == c or 1 < n", ""),
];

#[test]
fn f0916_py_chained_comparison() {
    for (file, expr, want) in ROWS {
        let (_, head, tail) = SRC.iter().find(|s| s.0 == *file).unwrap();
        let r = parse_source(&format!("{head}{expr}{tail}"), Some(file));
        let got: Vec<String> = r.errors.iter().map(|e| e.format_message()).collect();
        if want.is_empty() {
            assert!(got.is_empty(), "{expr}: {got:?}");
        } else {
            assert!(got.len() == 1 && got[0].starts_with(want), "{expr}: want {want}, got {got:?}");
        }
    }
}
