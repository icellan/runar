# frozen_string_literal: true

# F-0218 -- TypeScript allows no line break before a postfix `++` / `--` or
# between `return` and its value.
#
# This tier dropped line breaks, so `this.last = a` followed by a line
# `++this.uses` parsed as `this.last = a++; this.uses`: the increment was lost
# and a use-limited covenant could be spent past its limit.
#
# Proves: each semicolon-free source compiles to the hex of the same source
# written with semicolons (a line break inside a comment counts), and `return`
# followed by a line break returns nothing.
# Does not prove: the other tiers
# (conformance/negatives/f0218-ts-line-break-restricted-productions-parity.test.ts).

require 'minitest/autorun'
require 'open3'
require 'tmpdir'

class TestF0218TsLineBreakProductions < Minitest::Test
  CLI = File.expand_path('../bin/runar-compiler-ruby', __dir__)
  TAIL = "\n    assert(this.uses <= 3n)"

  def compile(body, helper = '')
    src = "import { StatefulSmartContract, assert } from 'runar-lang'\n" \
          "class Uses extends StatefulSmartContract {\n" \
          "  last: bigint\n  uses: bigint\n" \
          "  constructor(last: bigint, uses: bigint) { super(last, uses); this.last = last; this.uses = uses }\n" \
          "#{helper}" \
          "  public use(a: bigint) {\n#{body}\n  }\n}\n"
    Dir.mktmpdir do |dir|
      path = File.join(dir, 'Uses.runar.ts')
      File.write(path, src)
      out, err, status = Open3.capture3('ruby', CLI, '--source', path, '--hex')
      [status.success?, status.success? ? out.strip : err]
    end
  end

  def hex(body, helper = '')
    ok, out = compile(body, helper)
    assert ok, out
    refute_empty out
    out
  end

  def test_line_break_ends_the_statement_before_increment
    ['++', '--'].each do |op|
      want = hex("    this.last = a;\n    #{op}this.uses;#{TAIL};")
      ["\n    ", " /* c\n */ ", " // c\n    "].each do |gap|
        assert_equal want, hex("    this.last = a#{gap}#{op}this.uses#{TAIL}"), "#{op} after #{gap.inspect}"
      end
    end
  end

  def test_postfix_on_the_operand_line_still_binds
    assert_equal hex("    this.uses++;\n    this.last = a;#{TAIL};"), hex("    this.uses++\n    this.last = a#{TAIL}")
  end

  def test_return_does_not_take_a_value_from_the_next_line
    helper = ->(gap) { "  private f(a: bigint): bigint {\n    return#{gap}a + 1n\n  }\n" }
    body = "    this.last = this.f(a)#{TAIL}"
    hex(body, helper.call(' '))
    ok, err = compile(body, helper.call("\n    "))
    refute ok, "compiled: #{err}"
    assert_match(/expression value has no effect/, err)
  end
end
