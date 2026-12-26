# frozen_string_literal: true

# F-0319 (CL-BUG-083, AG-BUG-078): `++` / `--` on a `const` local is refused inside
# an expression too. The const-reassignment pass (N-342) only looked at `s++;` as a
# whole statement, so `const s = x; let y = s++;` compiled and advanced a constant.
#
# What this proves, for this tier: a return value, a declaration initializer, a call
# argument, an if condition and an operand are each refused once, at the enclosing
# statement's line; the same program with `let` is accepted.
# What it does not prove: the other tiers and the remaining positions
# (conformance/negatives/f0319-const-nested-increment-parity.test.ts).

require_relative 'test_helper'

class TestF0319ConstNestedIncrement < Minitest::Test
  SRC = <<~'RUNAR'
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
  RUNAR

  def refused_lines(keyword)
    errors = RunarCompiler.send(:_parse_source, SRC.gsub('KW', keyword), 'P.runar.ts').errors
    errors.each { |e| assert_equal "Cannot assign to 's' because it is a constant.", e.message }
    errors.map { |e| e.loc.line }.sort
  end

  def test_nested_increment_of_const_is_refused
    assert_equal [7, 11, 12, 13, 14], refused_lines('const')
    assert_empty refused_lines('let')
  end
end
