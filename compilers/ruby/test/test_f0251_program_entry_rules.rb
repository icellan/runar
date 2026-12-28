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
# the checked-in script; it refuses a program whose decoded fields (constant,
# assert / update_prop reference, loop start, property initial value) differ from
# the serialized ones the rules read, and it compiles the program it checked, so
# a caller that changes its own program during the call changes nothing.
# Does not prove: the IR loader's size and nesting bounds; the source route; the
# other tiers.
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

  def all_values(program)
    values = []
    program.methods.each { |m| RunarCompiler::IR._each_value(m.body) { |v| values << v } }
    values
  end

  def assert_mismatch(program, field)
    err = assert_raises(ArgumentError) { compile_program(program) }
    assert_includes err.message, "#{field} does not match its serialized value"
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
    assert_includes err.message, "const_big_int does not match its serialized value"
  end

  # An assert whose reference names another binding than its raw value: the
  # rules saw the signature check, codegen asserted the other value.
  def test_refuses_an_assert_reference_that_differs_from_its_raw_value
    program = RunarCompiler::IR.load_ir(fixture("oracle-price"))
    body = method_of(program, "settle").body
    assert_equal "assert", body.last.value.kind
    body.last.value.value_ref = "t10"
    assert_mismatch(program, "value_ref")
  end

  def test_refuses_an_update_prop_reference_that_differs_from_its_raw_value
    program = RunarCompiler::IR.load_ir(fixture("cond-write-multi-field"))
    write = all_values(program).find { |v| v.kind == "update_prop" }
    write.value_ref = "t0"
    assert_mismatch(program, "value_ref")
  end

  def test_refuses_a_loop_start_left_in_its_serialized_form
    program = RunarCompiler::IR.load_ir(fixture("bounded-loop"))
    all_values(program).find { |v| v.kind == "loop" }.start = "0n"
    assert_mismatch(program, "start")
  end

  def test_refuses_an_initial_value_left_in_its_serialized_form
    program = RunarCompiler::IR.load_ir(fixture("property-initializers"))
    prop = program.properties.find { |p| p.initial_value.is_a?(Integer) }
    prop.initial_value = "#{prop.initial_value}n"
    assert_mismatch(program, "initial_value")
  end

  def test_compiles_the_program_it_checked
    program = RunarCompiler::IR.load_ir(fixture("oracle-price"))
    checked = RunarCompiler::IR.checked_program(program)
    method_of(program, "settle").body.last.value.value_ref = "t10"
    method_of(program, "settle").params.first.name << "x"
    assert_equal golden("oracle-price"),
                 RunarCompiler.send(:_compile_from_program, checked, disable_constant_folding: true).script
  end

  # The IR carries neither the source locations nor the @embedAlways mark.
  def test_keeps_what_the_ir_does_not_carry
    program = RunarCompiler.compile_source_to_ir(
      File.expand_path("../../../examples/ts/compiler-directives/EmbedTags.runar.ts", __dir__),
      disable_constant_folding: true
    )
    assert(all_values(program).any?(&:preserve))
    artifact = RunarCompiler.compile_from_program(program, disable_constant_folding: true)
    assert_equal golden("embed-always-fixed-array"), artifact.script
    refute_empty artifact.source_map
  end

  def test_refuses_a_sighash_preimage_property
    assert_refused_as_loader("cond-write-multi-field", "cannot hold a SigHashPreimage") do |p|
      p.properties.first.type = "SigHashPreimage"
    end
  end

  # Without the _spentOutpointHash field no continuation is bound to its input,
  # and one output can satisfy two inputs of the same contract. Lowering adds
  # the field, so the test takes it out of the lowered program.
  def test_refuses_an_unbound_continuation
    source = <<~TS
      import { StatefulSmartContract } from 'runar-lang';
      export class Tally extends StatefulSmartContract {
        n: bigint;
        constructor(n: bigint) { super(n); this.n = n; }
        public add(v: bigint) { this.n = this.n + v; }
      }
    TS
    contract = RunarCompiler.send(:_parse_source, source, "Tally.runar.ts").contract
    program = RunarCompiler::Frontend.lower_to_anf(contract)
    field = "_spentOutpointHash"
    refute_nil program.properties.reject! { |p| p.name == field }
    body = method_of(program, "add").body
    write = body.index { |b| b.value.kind == "update_prop" && b.value.name == field }
    body.slice!(write - 3, 4) # sha256(extractOutpoint(txPreimage)) and the write
    loader = assert_raises(ArgumentError) { RunarCompiler::IR.load_ir(ir_json(program)) }
    assert_includes loader.message, "one that commits its continuation under a SIGHASH_SINGLE base"
    assert_equal loader.message, assert_raises(ArgumentError) { compile_program(program) }.message
  end

  # branched-readonly-len and r1-k1-wallet hold all-digit hex constants, which
  # must not be read as numbers.
  def test_valid_programs_still_compile_to_the_golden
    %w[oracle-price cond-write-multi-field state-array-set branched-readonly-len r1-k1-wallet].each do |name|
      assert_equal golden(name), compile_program(RunarCompiler::IR.load_ir(fixture(name))), name
    end
  end
end
