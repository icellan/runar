# frozen_string_literal: true

# F-0128: load_ir enforces the @sighash field-usage rules (#123) that the
# source validator applies, with the diagnostics shared by all seven tiers
# (conformance/runner/__tests__/f0128-ir-sighash-usage-cases.json, also driven
# through every tier's CLI by f0128-ir-sighash-usage.test.ts there).
#
# Before: IR declaring sigHashType 0x42 (NONE|FORKID) with extractOutputHash
# or a state continuation, 0xc1 with extractHashPrevouts, 0x43 with two
# add_outputs, ... loaded and compiled, because --ir never runs the validator.
#
# Proves: every refuse case is refused with its exact diagnostic, and the
# sound modes still load. Does not prove: anything about an IR that rebuilds
# extractPrevOutputScript / requireOutputP2PKH under other parameter names, or
# a relaxed check_preimage flag hidden in a private helper of a method that
# declares no sigHashType.

require_relative "test_helper"
require "json"
require "runar_compiler/ir/loader"

class TestF0128IRSighashUsage < Minitest::Test
  CORPUS = JSON.parse(
    File.read(File.expand_path("../../../conformance/runner/__tests__/f0128-ir-sighash-usage-cases.json", __dir__))
  )

  def test_corpus_is_not_empty
    assert_operator CORPUS["refuse"].length, :>=, 9
    assert_operator CORPUS["accept"].length, :>=, 4
  end

  CORPUS["accept"].each do |a|
    define_method("test_accepts_#{a['name'].tr('-', '_')}") do
      RunarCompiler::IR.load_ir(JSON.generate(a["ir"]))
    end
  end

  CORPUS["refuse"].each do |c|
    define_method("test_refuses_#{c['name'].tr('-', '_')}") do
      err = assert_raises(ArgumentError) { RunarCompiler::IR.load_ir(JSON.generate(c["ir"])) }
      assert_equal c["error"], err.message
    end
  end
end
