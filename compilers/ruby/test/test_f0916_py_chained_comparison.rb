# frozen_string_literal: true

require_relative 'test_helper'

# F-0916: Python reads `a == b == c` as `a == b and b == c`. A second comparison
# operator in one unparenthesised comparison is refused.
# All tiers: conformance/negatives/f0916-py-chained-comparison-parity.test.ts.
class F0916PyChainedComparisonTest < Minitest::Test
  SRC = {
    "T.runar.py" => [
      "from runar import SmartContract, Bigint, public, assert_\n\nclass T(SmartContract):\n    k: Bigint\n\n    def __init__(self, k: Bigint):\n        super().__init__(k)\n        self.k = k\n\n    @public\n    def unlock(self, a: bool, b: bool, c: bool, n: Bigint):\n        assert_(n == self.k)\n        assert_(",
      ")\n"
    ],
  }.freeze

  # File, expression, start of the one diagnostic ('' = parses).
  ROWS = [
    ["T.runar.py", "a == b == c", "T.runar.py:13:23: chained comparison: Python reads "],
    ["T.runar.py", "a == n < 3", "T.runar.py:13:23: chained comparison: Python reads "],
    ["T.runar.py", "1 < n == a", "T.runar.py:13:22: chained comparison: Python reads "],
    ["T.runar.py", "1 < n < 3", "T.runar.py:13:22: chained comparison: Python reads "],
    ["T.runar.py", "a == (b == c) == a", "T.runar.py:13:30: chained comparison: Python reads "],
    ["T.runar.py", "(a == b) == c", ""],
    ["T.runar.py", "a == (n < 3)", ""],
    ["T.runar.py", "a == b and b == c or 1 < n", ""],
  ].freeze

  def test_f0916_py_chained_comparison
    ROWS.each do |file, expr, want|
      head, tail = SRC[file]
      got = RunarCompiler.send(:_parse_source, head + expr + tail, file).errors.map(&:format_message)
      if want.empty?
        assert_empty got, expr
      else
        assert_equal 1, got.length, "#{expr}: #{got}"
        assert got[0].start_with?(want), "#{expr}: #{got}"
      end
    end
  end
end
