# frozen_string_literal: true

# F-0215: Rust has no `++` / `--` operators. This tier read `--b` as a
# decrement and `++b` as an increment, so `a == --b` and `a == ++b` compiled to
# OP_1SUB / OP_1ADD scripts that no other tier emits (rustc reads `--b` as
# `-(-b)` and rejects `++b`). Both are refused, in postfix position too, as in
# every tier. The statements `x++;` and `x--;`, which compiled in this tier and in
# TypeScript only, are refused too. `- -b` still compiles. The shared cases are the F-0215 rows of conformance/negatives/parser-refusal-cases.json.

require 'tmpdir'
require_relative 'test_helper'

class F0215RsNoIncrementExpressionTest < Minitest::Test
  def compile(body)
    Dir.mktmpdir do |dir|
      path = File.join(dir, 'T.runar.rs')
      File.write(path, <<~RS)
        use runar::prelude::*;

        #[runar::contract]
        struct T {
            #[readonly]
            k: Bigint,
        }

        impl T {
            pub fn unlock(&self, a: Bigint, b: Bigint) {
                #{body}
            }
        }
      RS
      RunarCompiler.compile_from_source(path).script
    end
  end

  def test_increment_and_decrement_expressions_are_refused
    ['assert!(a == --b);', 'assert!(a == ++b);', 'assert!(a == b--);', 'assert!(a == b++);',
     'let y = a--; assert!(y == b);', '--b; assert!(a == b);',
     'let mut x = b; x++; assert!(a == x);', 'let mut x = b; x--; assert!(a == x);'].each do |body|
      e = assert_raises(StandardError, body) { compile(body) }
      assert_match(/'(\+\+|--)' is not supported in \.runar\.rs source/, e.message, body)
    end
  end

  def test_double_negation_still_compiles
    assert_equal compile('assert!(a == b);'), compile('assert!(a == - -b);').sub('8f8f', '')
    assert_equal compile('assert!(a == b);'), compile('assert!(a == -(-b));').sub('8f8f', '')
  end
end
