# frozen_string_literal: true

require_relative 'test_helper'

# F-0296, F-0909: Ruby gives `^` and `|` one level, Zig gives `&`, `^` and `|`
# one level, and Ruby binds `~` tighter than `**`. A mix that the shared ladder
# groups differently is refused at its second operator; the rest still parses.
# All tiers: conformance/negatives/f0296-rb-zig-bitwise-precedence-parity.test.ts.
class F0296HostBitwisePrecedenceTest < Minitest::Test
  SRC = {
    "T.runar.rb" => [
      "require 'runar'\n\nclass T < Runar::SmartContract\n  prop :k, Bigint\n\n  def initialize(k)\n    super(k)\n    @k = k\n  end\n\n  runar_public a: Bigint, b: Bigint, c: Bigint\n  def unlock(a, b, c)\n    assert((",
      ") == @k)\n  end\nend\n"
    ],
    "T.runar.zig" => [
      "const runar = @import(\"runar\");\n\npub const T = struct {\n    pub const Contract = runar.SmartContract;\n\n    k: runar.Bigint,\n\n    pub fn init(k: runar.Bigint) T {\n        return .{ .k = k };\n    }\n\n    pub fn unlock(self: *const T, a: runar.Bigint, b: runar.Bigint, c: runar.Bigint) void {\n        runar.assert((",
      ") == self.k);\n    }\n};\n"
    ],
  }.freeze

  # File, expression, start of the one diagnostic ('' = parses).
  ROWS = [
    ["T.runar.rb", "a | b ^ c", "T.runar.rb:13:18: ambiguous operator precedence in .runar.rb: `a | b ^ c` groups differently in Ruby "],
    ["T.runar.rb", "~a ** 2", "T.runar.rb:13:15: ambiguous operator precedence in .runar.rb: `~a ** b` groups differently in Ruby "],
    ["T.runar.zig", "a | b ^ c", "T.runar.zig:13:28: ambiguous operator precedence in .runar.zig: `a | b ^ c` groups differently in Zig "],
    ["T.runar.zig", "a | b & c", "T.runar.zig:13:28: ambiguous operator precedence in .runar.zig: `a | b & c` groups differently in Zig "],
    ["T.runar.zig", "a ^ b & c", "T.runar.zig:13:28: ambiguous operator precedence in .runar.zig: `a ^ b & c` groups differently in Zig "],
    ["T.runar.rb", "a ^ b | c", ""],
    ["T.runar.rb", "a | b & c", ""],
    ["T.runar.rb", "a | (b ^ c)", ""],
    ["T.runar.rb", "-a ** 2", ""],
    ["T.runar.zig", "a & b ^ c", ""],
    ["T.runar.zig", "a ^ b | c", ""],
    ["T.runar.zig", "a | (b & c)", ""],
  ].freeze

  def test_f0296_host_bitwise_precedence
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
