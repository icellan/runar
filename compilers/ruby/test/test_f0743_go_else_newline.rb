# frozen_string_literal: true

# F-0743 (CX-BUG-042): in .runar.go, an `else` that starts on a later line
# than the closing `}` of its `if` block is a syntax error, as in Go (which
# inserts a semicolon at the line break).
#
# Pre-fix this tier attached the `else` to the preceding `if` and compiled
# the conditional, while the Go tier refused it.
#
# What this proves: `else {` and `else if` on the next line (also after a
# trailing line comment) are refused with the shared sentence at the `else`
# (1-based line, 0-based column); `} else {` on one line parses clean.
# What it does not prove: the other tiers
# (conformance/negatives/f0743-go-else-newline-parity.test.ts).

require_relative 'test_helper'

class TestF0743GoElseNewline < Minitest::Test
  FILE = 'A.runar.go'
  MSG = "'else' must directly follow the closing '}' of the if block on the same line in .runar.go source " \
        "(Go ends the if statement at a line break or ';')"
  ELSE_BLOCK = "else {\n\t\ty = x + 1\n\t}"
  ELSE_IF = "else if x > 2 {\n\t\ty = x + 1\n\t}"

  def src(between, tail)
    "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" \
      "type A struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n" \
      "func (c *A) Unlock(x runar.Bigint) {\n\ty := x\n\tif x > 5 {\n\t\ty = x - 1\n\t}" \
      "#{between}#{tail}\n\trunar.Assert(y == c.K)\n}\n"
  end

  def parse(source)
    RunarCompiler.send(:_parse_source, source, FILE)
  end

  def test_else_on_next_line_is_refused
    [["\n\t", ELSE_BLOCK], ["\n\t", ELSE_IF], [" // done\n\t", ELSE_BLOCK]].each do |between, tail|
      assert_includes parse(src(between, tail)).errors.map(&:format_message), "#{FILE}:15:1: #{MSG}", tail
    end
  end

  # Round 3 (review): `}; else if ...` reached the statement parser as an
  # identifier statement `else` followed by a separate if, and was refused only
  # by the type checker ("Undefined variable 'else'"); with a parameter named
  # `else` it compiled. A statement that starts with `else` is now a parse
  # error with the shared sentence.
  def test_else_if_after_explicit_semicolon_is_refused
    assert_includes parse(src('; ', ELSE_IF)).errors.map(&:format_message), "#{FILE}:14:4: #{MSG}"
    with_param = src('; ', ELSE_IF).sub('Unlock(x runar.Bigint)', 'Unlock(x runar.Bigint, else runar.Bigint)')
    assert_includes parse(with_param).errors.map(&:format_message), "#{FILE}:14:4: #{MSG}"
  end

  def test_else_on_same_line_is_accepted
    assert_empty parse(src(' ', ELSE_BLOCK)).errors.map(&:format_message)
  end
end
