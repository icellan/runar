# frozen_string_literal: true

# F-0749 (CX-BUG-060): .runar.go call arguments are separated by `,`.
#
# Pre-fix this tier's call loop consumed a `,` after an argument only if one
# was there, so `c.add(x x)` parsed as a two-argument call and compiled
# (767c93009c), while Go refuses it ("missing ',' in argument list").
#
# What this proves: adjacent arguments are refused with Go's sentence at the
# second argument (1-based line, 0-based column); `c.add(x, x)` and the Go
# trailing-comma spelling `c.add(x, x,)` parse clean.
# What it does not prove: the other tiers
# (conformance/negatives/f0749-go-call-args-parity.test.ts).

require_relative 'test_helper'

class TestF0749GoCallArgsSeparator < Minitest::Test
  FILE = 'A.runar.go'

  def src(stmt)
    "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" \
      "type A struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n" \
      "func (c *A) add(a runar.Bigint, b runar.Bigint) runar.Bigint {\n\treturn a + b\n}\n\n" \
      "func (c *A) Unlock(x runar.Bigint) {\n\t#{stmt}\n}\n"
  end

  def errors_of(stmt)
    RunarCompiler.send(:_parse_source, src(stmt), FILE).errors.map(&:format_message)
  end

  def test_adjacent_arguments_are_refused
    assert_includes errors_of('runar.Assert(c.add(x x) == c.K)'), "#{FILE}:15:22: missing ',' in argument list"
  end

  # Round 2 (review): `)` on a later line than the last argument needs a
  # trailing `,` in Go (gofmt: "missing ',' before newline in argument list").
  def test_multiline_call_without_trailing_comma_is_refused
    assert_includes errors_of("runar.Assert(c.add(\n\t\tx,\n\t\tx\n\t) == c.K)"),
                    "#{FILE}:18:1: missing ',' before newline in argument list"
  end

  def test_separated_arguments_are_accepted
    assert_empty errors_of('runar.Assert(c.add(x, x) == c.K)')
    assert_empty errors_of('runar.Assert(c.add(x, x,) == c.K)')
    assert_empty errors_of("runar.Assert(c.add(\n\t\tx,\n\t\tx,\n\t) == c.K)")
  end

  # Round 3 (review): the conversion and BigintBig call forms parsed their
  # arguments by hand, so the newline rule was missing there (these compiled)
  # and a valid trailing comma was refused.
  def test_conversion_forms_follow_the_call_argument_rules
    ["runar.Assert(runar.Int(\n\t\tx\n\t) == c.K)",
     "runar.Assert(runar.Bool(\n\t\tx == c.K\n\t))",
     "runar.Assert(runar.BigintBigEqual(\n\t\tx,\n\t\tc.K\n\t))"].each do |stmt|
      assert errors_of(stmt).any? { |m| m.include?("missing ',' before newline in argument list") }, stmt
    end
    assert_empty errors_of("runar.Assert(runar.Int(\n\t\tx,\n\t) == c.K)")
    assert_empty errors_of("runar.Assert(runar.BigintBigEqual(\n\t\tx,\n\t\tc.K,\n\t))")
    assert_empty errors_of('runar.Assert(runar.Int(x) == c.K)')
    assert errors_of('runar.Assert(runar.Int(x, x) == c.K)').any? { |m| m.include?('runar.Int() expects exactly 1 argument, got 2') }
    assert errors_of('runar.Assert(runar.BigintBigEqual(x))').any? { |m| m.include?('runar.BigintBigEqual() expects exactly 2 arguments, got 1') }
  end
end
