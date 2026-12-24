# frozen_string_literal: true

# F-0133 (AG-BUG-039, item 3): `!` precedence and `x!=y` lexing in .runar.rb.
#
# Ruby binds `!` tighter than `==` (`!a == b` is `(!a) == b`); only the keyword
# `not` sits below `==`; and `x!=y` lexes as `x != y`. This tier's Ruby-surface
# parser read `!a == b` as `!(a == b)` and lexed `x!=y` as `x!` `=` `y`
# (refused).
#
# What this proves: the parser gives `(!a) === b`, `x !== y` and, for the
# keyword, `!(a === b)`.
# What it does NOT prove: the compiled bytes (checked against the .runar.ts
# twin in all seven tiers by
# conformance/runner/__tests__/f0133-ruby-bang-precedence.test.ts); `not a && b`,
# which Ruby reads as `not (a && b)` and this parser does not (separate defect).

require_relative 'test_helper'

class TestF0133RbBangPrecedence < Minitest::Test
  include RunarCompiler::Frontend

  def assert_arg(body)
    source = "class Bang < Runar::SmartContract\n" \
             "  prop :k, Bigint\n" \
             "  def initialize(k)\n" \
             "    super(k)\n" \
             "    @k = k\n" \
             "  end\n" \
             "  runar_public a: Boolean, b: Boolean, x: Bigint, y: Bigint\n" \
             "  def check(a, b, x, y)\n" \
             "#{body}\n" \
             "  end\n" \
             "end\n"
    result = RunarCompiler.send(:_parse_source, source, 'Bang.runar.rb')
    assert_empty result.errors, "#{body.inspect}: #{result.errors.inspect}"
    check = result.contract.methods.find { |m| m.name == 'check' }
    check.body[0].expr.args[0]
  end

  def test_bang_binds_tighter_than_eq_f0133
    e = assert_arg('    assert !a == b')
    assert_instance_of BinaryExpr, e
    assert_equal '===', e.op
    assert_instance_of UnaryExpr, e.left
    assert_equal '!', e.left.op
    assert_equal 'a', e.left.operand.name
    assert_equal 'b', e.right.name
  end

  def test_tight_not_equal_lexes_f0133
    e = assert_arg('    assert x!=y')
    assert_instance_of BinaryExpr, e
    assert_equal '!==', e.op
    assert_equal 'x', e.left.name
    assert_equal 'y', e.right.name
  end

  def test_not_keyword_stays_low_f0133
    e = assert_arg('    assert not a == b')
    assert_instance_of UnaryExpr, e
    assert_equal '!', e.op
    assert_instance_of BinaryExpr, e.operand
    assert_equal '===', e.operand.op
  end
end
