# frozen_string_literal: true

require "minitest/autorun"
require "json"
require_relative "../lib/runar_compiler"
require_relative "../lib/runar_compiler/cli"

# F-0251 (CL-BUG-072): RunarCompiler.compile_from_program ran one of the IR
# loader's rules (method_call targets), so a caller-built program the loader
# refuses still compiled. Dropping the terminal assert of a public method gave a
# script whose leftover value decides the spend.
#
# Proves: compile_from_program refuses each edited program with the loader's
# exact words and still compiles valid programs, FixedArray state included, to
# the checked-in script; it refuses a constant whose decoded value differs from
# its serialized one.
# Does not prove: D9 (no SigHashPreimage property) and D25 (continuation
# binding) on compile_from_program, which stay unenforced there because
# test_deserialize_state_types.rb and test_f0755_partial_fixed_array_bake.rb
# compile such programs through it; the IR loader's size and nesting bounds; the
# source route; the other tiers.
class TestF0251ProgramEntryRules < Minitest::Test
  FIXTURES = File.expand_path("../../../conformance/tests", __dir__)

  def ir_json(program)
    JSON.generate(RunarCompiler::CLI._anf_to_camel_dict(program), max_nesting: false)
  end

  def fixture(name)
    File.read(File.join(FIXTURES, name, "expected-ir.json"))
  end

  def golden(name)
    File.read(File.join(FIXTURES, name, "expected-script.hex")).strip
  end

  def compile_program(program)
    RunarCompiler.compile_from_program(program, disable_constant_folding: true).script
  end

  # Edit a loaded fixture program; compile_from_program must fail with the
  # words the loader gives for the same program as JSON.
  def assert_refused_as_loader(fixture_name, want)
    program = RunarCompiler::IR.load_ir(fixture(fixture_name))
    yield program
    loader = assert_raises(ArgumentError) { RunarCompiler::IR.load_ir(ir_json(program)) }
    assert_includes loader.message, want
    entry = assert_raises(ArgumentError) { compile_program(program) }
    assert_equal loader.message, entry.message
  end

  def method_of(program, name)
    program.methods.find { |m| m.name == name }
  end

  def value_of(program, method, binding)
    method_of(program, method).body.find { |b| b.name == binding }.value
  end

  def test_refuses_a_public_method_without_a_terminal_assert
    assert_refused_as_loader("oracle-price", "must end with an assert()") do |p|
      method_of(p, "settle").body.pop
    end
  end

  def test_refuses_a_rabin_key_taken_from_a_spending_parameter
    assert_refused_as_loader("oracle-price", "verifyRabinSig public key (4th argument)") do |p|
      value_of(p, "settle", "t6").args[3] = "t4"
    end
  end

  def test_refuses_a_stateful_method_without_its_preimage_prologue
    assert_refused_as_loader("cond-write-multi-field", "IR validation") do |p|
      method_of(p, "bump").body.shift(3)
    end
  end

  def test_refuses_a_reserved_parameter_name
    assert_refused_as_loader("oracle-price", "__param_x") do |p|
      method_of(p, "settle").params << RunarCompiler::IR::ANFParam.new(name: "__param_x", type: "bigint")
    end
  end

  def test_refuses_a_constant_whose_decoded_value_differs
    program = RunarCompiler::IR.load_ir(fixture("oracle-price"))
    const = program.methods.flat_map(&:body).map(&:value).find { |v| v.kind == "load_const" && v.const_big_int }
    const.const_big_int += 1
    const.const_int = const.const_big_int
    err = assert_raises(ArgumentError) { compile_program(program) }
    assert_includes err.message, "does not match its serialized value"
  end

  def test_valid_programs_still_compile_to_the_golden
    %w[oracle-price cond-write-multi-field state-array-set].each do |name|
      assert_equal golden(name), compile_program(RunarCompiler::IR.load_ir(fixture(name))), name
    end
  end
end
