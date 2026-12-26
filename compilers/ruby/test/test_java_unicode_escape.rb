# frozen_string_literal: true

# javac decodes a unicode escape before it reads comments; the other lexers do not.
# What this proves, for this tier: an escape is refused at its position in the raw
# text, and an even run of backslashes and a capital U are left alone. The other
# tiers and the emitted script: conformance/negatives/java-unicode-escape-parity.test.ts.

require_relative 'test_helper'
require 'runar_compiler/frontend/parser_java'

class TestJavaUnicodeEscape < Minitest::Test
  REFUSED = {
    '\u0041' => [1, 1],
    "a\n// é\\u000a" => [2, 6],
    "// #{'\\' * 3}u000a" => [1, 6],
    '"\uu0022"' => [1, 2],
    '// c:\users' => [1, 6],
  }.freeze

  ALLOWED = ["// #{'\\' * 2}u000a", "// #{'\\' * 4}u000a", '// \U000a', '/* \*/', '\\'].freeze

  def parse(src)
    RunarCompiler::Frontend.parse_java(src, 'P.runar.java')
  end

  def test_refused
    REFUSED.each do |src, (line, col)|
      result = parse(src)
      want = "unicode escape (\\u) at line #{line}, column #{col} is not allowed in a .runar.java source file; write the character itself"
      assert_equal [want], result.errors.map(&:message), src
      assert_nil result.contract
    end
  end

  def test_allowed
    ALLOWED.each do |src|
      refute parse(src).errors.any? { |e| e.message.include?('unicode escape') }, src
    end
  end
end
