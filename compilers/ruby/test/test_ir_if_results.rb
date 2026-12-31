# frozen_string_literal: true

# Rule S5 of ir/ref_scope.rb: compile_from_ir_bytes refuses an `if` whose results do
# not list a property one of its arms writes. Every tier dropped that write and
# compiled a script that accepted the old value.
#
# Proves: each case of conformance/negatives/ir-if-results-cases.json is refused with
# the shared diagnostic and the unedited programs compile. Does not prove cross-tier
# agreement (conformance/negatives/ir-if-results.test.ts does).

require_relative "test_helper"
require "json"
require "runar_compiler/compiler"

class TestIRIfResults < Minitest::Test
  CORPUS = JSON.parse(File.read(File.expand_path("../../../conformance/negatives/ir-if-results-cases.json", __dir__)))

  def test_corpus_is_not_empty
    assert_operator CORPUS["cases"].length, :>=, 7
    assert_operator CORPUS["accept"].length, :>=, 7
  end

  CORPUS["accept"].each do |a|
    define_method("test_compiles_#{a['name'].tr('-', '_')}") do
      RunarCompiler.compile_from_ir_bytes(JSON.generate(a["ir"]))
    end
  end

  CORPUS["cases"].each do |c|
    define_method("test_refuses_#{c['name'].tr('-', '_')}") do
      err = assert_raises(ArgumentError) { RunarCompiler.compile_from_ir_bytes(JSON.generate(c["ir"])) }
      assert_equal c["error"], err.message
    end
  end
end
