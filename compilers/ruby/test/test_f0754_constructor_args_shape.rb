# frozen_string_literal: true

require_relative "test_helper"

require "runar_compiler/frontend/ast_nodes"
require "runar_compiler/frontend/diagnostic"
require "runar_compiler/frontend/validator"
require "runar_compiler/frontend/typecheck"
require "runar_compiler/frontend/anf_lower"
require "runar_compiler/frontend/parser_ts"

# F-0754: constructor_args is documented as a name-keyed record (a Hash). Only
# an Array was refused up front. Anything else whose `empty?` answered true
# (the empty string "") took the unchecked placeholder path and baked nothing
# silently, and an object that answered `empty?` false or had no `empty?` at
# all (an Integer) reached `empty?` / `each_key` and raised NoMethodError.
#
# Proves: every non-Hash, non-nil value is refused with a CompilationError that
# names the expected record shape, from both entry points (compile_from_program
# and _apply_constructor_args), and nil / {} keep the placeholder path.
# Does not prove: anything about Hash subclasses or symbol-keyed records.
class TestF0754ConstructorArgsShape < Minitest::Test
  SOURCE = <<~TS
    class HashLock extends SmartContract {
      readonly hashValue: Sha256;

      constructor(hashValue: Sha256) {
        super(hashValue);
        this.hashValue = hashValue;
      }

      public unlock(preimage: ByteString) {
        assert(sha256(preimage) === this.hashValue);
      }
    }
  TS

  def build_program
    parse_result = RunarCompiler.send(:_parse_source, SOURCE, "HashLock.runar.ts")
    assert_empty parse_result.errors.map(&:format_message)
    RunarCompiler::Frontend.lower_to_anf(parse_result.contract)
  end

  BAD_SHAPES = { "empty string" => "", "non-empty string" => "aa", "integer" => 5,
                 "symbol" => :hashValue, "true" => true, "false" => false }.freeze

  def test_compile_from_program_rejects_non_record_with_a_shape_error
    BAD_SHAPES.each do |label, bad|
      err = assert_raises(RunarCompiler::CompilationError, "constructor_args: #{label}") do
        RunarCompiler.compile_from_program(build_program, disable_constant_folding: true, constructor_args: bad)
      end
      assert_match(/record keyed by property name/, err.message, label)
    end
  end

  def test_apply_constructor_args_rejects_non_record_with_a_shape_error
    BAD_SHAPES.each do |label, bad|
      err = assert_raises(RunarCompiler::CompilationError, "constructor_args: #{label}") do
        RunarCompiler.send(:_apply_constructor_args, build_program, bad)
      end
      assert_match(/record keyed by property name/, err.message, label)
    end
  end

  def test_nil_and_empty_record_stay_on_the_placeholder_path
    [nil, {}].each do |ok|
      artifact = RunarCompiler.compile_from_program(build_program, disable_constant_folding: true,
                                                    constructor_args: ok)
      assert_operator artifact.constructor_slots.length, :>=, 1
    end
  end
end
