# frozen_string_literal: true

# Shapes a parser must refuse instead of dropping, Ruby tier. The rows are the
# cross-tier ones in conformance/negatives/parser-refusal-cases.json.
#
# Proves: this tier's parser refuses every `refuse` row with the shared text
# and parses every `accept` row without an error.
# Does not prove: the other tiers, or the emitted bytes
# (conformance/negatives/parser-refusal-parity.test.ts).

require 'json'
require_relative 'test_helper'

class ParserRefusalTest < Minitest::Test
  CORPUS = JSON.parse(File.read(
    File.expand_path('../../../conformance/negatives/parser-refusal-cases.json', __dir__), encoding: 'UTF-8'
  ))

  def errors(row)
    RunarCompiler.send(:_parse_source, row['src'], row['file']).errors.map(&:format_message)
  end

  def test_has_rows
    refute_empty CORPUS['refuse']
    refute_empty CORPUS['accept']
  end

  CORPUS['refuse'].each do |row|
    define_method("test_refuses_#{row['item']}_#{row['name']}") do
      got = errors(row).join('; ')
      refute_empty got
      assert_includes got, row['want'].to_s
    end
  end

  CORPUS['accept'].each do |row|
    define_method("test_accepts_#{row['item']}_#{row['name']}") do
      assert_empty errors(row)
    end
  end
end
