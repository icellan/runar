# frozen_string_literal: true

# F-0713: JSON nesting cap reachable from every IR entry point.
#
# Ruby's JSON.parse and JSON.pretty_generate default to max_nesting = 100, which
# is below IR::InputLimits::MAX_IR_NESTING (512, the cap every tier shares and
# the loader's own pre-scan enforces). Valid IR deeper than ~100 levels (an
# else-if chain of ~33 arms) was therefore refused by --ir with "nesting of 101
# is too deep", Go-emitted IR of a source Ruby itself compiles included, and the
# Ruby tier crashed with an uncaught JSON::NestingError when it serialised the
# artifact or --emit-ir output for such a source.
#
# Proves: load_ir accepts an IR nested ~450 deep (inside the 512 cap); the full
# --ir compile writes an artifact for it; --emit-ir of a 40-arm else-if source
# succeeds; the over-cap refusal is still the typed IRNestingExceededError.
# Does not prove: parity with the other tiers on the exact accepted depth (the
# shared cap is MAX_IR_NESTING; this test pins Ruby to it, not the others).
require 'open3'
require 'tmpdir'
require_relative 'test_helper'
require 'runar_compiler/ir/input_limits'
require 'runar_compiler/ir/loader'

class TestF0713IrDeepNesting < Minitest::Test
  RUBY_COMPILER_DIR = File.expand_path('..', __dir__)
  RUBY_CLI = File.join(RUBY_COMPILER_DIR, 'bin/runar-compiler-ruby')
  MAX_DEPTH = RunarCompiler::IR::InputLimits::MAX_IR_NESTING

  # An unlock method whose body is `arms` nested `if` bindings (each in the
  # previous one's else branch). Each arm adds three JSON levels (the else
  # array, the binding object, its value object).
  def nested_ir(arms)
    inner = [{ 'name' => 'ta', 'value' => { 'kind' => 'load_const', 'value' => true } }]
    arms.times do |i|
      inner = [
        { 'name' => "c#{i}", 'value' => { 'kind' => 'load_const', 'value' => true } },
        { 'name' => "i#{i}", 'value' => { 'kind' => 'if', 'cond' => "c#{i}", 'then' => [], 'else' => inner } },
      ]
    end
    body = [{ 'name' => 't0', 'value' => { 'kind' => 'load_const', 'value' => true } }] +
           inner +
           [{ 'name' => 'tz', 'value' => { 'kind' => 'assert', 'value' => 't0' } }]
    JSON.generate(
      { 'contractName' => 'Deep', 'properties' => [],
        'methods' => [{ 'name' => 'unlock', 'params' => [], 'isPublic' => true, 'body' => body }] },
      max_nesting: false
    )
  end

  def depth_of(json)
    depth = max = 0
    in_str = esc = false
    json.each_char do |c|
      if in_str
        if esc then esc = false
        elsif c == '\\' then esc = true
        elsif c == '"' then in_str = false
        end
        next
      end
      case c
      when '"' then in_str = true
      when '{', '[' then depth += 1; max = depth if depth > max
      when '}', ']' then depth -= 1
      end
    end
    max
  end

  def test_load_ir_accepts_depth_inside_the_shared_cap
    json = nested_ir(150)
    d = depth_of(json)
    assert_operator d, :>, 400, "fixture must be far deeper than the JSON default of 100 (got #{d})"
    assert_operator d, :<=, MAX_DEPTH
    program = RunarCompiler::IR.load_ir(json)
    assert_equal 'Deep', program.contract_name
  end

  def test_load_ir_still_refuses_depth_over_the_cap
    json = nested_ir(180)
    assert_operator depth_of(json), :>, MAX_DEPTH
    assert_raises(RunarCompiler::IR::InputLimits::IRNestingExceededError) do
      RunarCompiler::IR.load_ir(json)
    end
  end

  def test_cli_ir_compile_writes_artifact_for_deep_ir
    Dir.mktmpdir('f0713') do |dir|
      path = File.join(dir, 'deep.json')
      File.write(path, nested_ir(150))
      _out, err, status = Open3.capture3('ruby', RUBY_CLI, '--ir', path, '--output', File.join(dir, 'a.json'),
                                         chdir: RUBY_COMPILER_DIR)
      assert status.success?, "--ir of a depth-#{depth_of(File.read(path))} IR failed: #{err}"
    end
  end

  def test_cli_emit_ir_survives_a_40_arm_else_if_chain
    arms = (0...40).map { |i| "if (x === #{i}n) { y = #{i}n; }" }.join(' else ')
    src = <<~TS
      import { SmartContract, assert } from 'runar-lang';
      class Chain extends SmartContract {
        constructor() { super(); }
        public unlock(x: bigint) {
          let y = 0n;
          #{arms}
          assert(y >= 0n);
        }
      }
    TS
    Dir.mktmpdir('f0713') do |dir|
      path = File.join(dir, 'Chain.runar.ts')
      File.write(path, src)
      out, err, status = Open3.capture3('ruby', RUBY_CLI, '--source', path, '--emit-ir', chdir: RUBY_COMPILER_DIR)
      assert status.success?, "--emit-ir of a 40-arm else-if failed: #{err}"
      assert_operator depth_of(out), :>, 100
    end
  end
  # compiler-pipeline-a-133: a stateful 40-arm else-if chain made the artifact
  # carry an anf nested past 100, and artifact_to_json died with an uncaught
  # JSON::NestingError.
  def test_cli_artifact_survives_a_stateful_40_arm_else_if_chain
    arms = (0...40).map { |i| "if (x === #{i}n) { this.y = #{i}n; }" }.join(' else ')
    src = <<~TS
      import { StatefulSmartContract, assert } from 'runar-lang';
      class Chain2 extends StatefulSmartContract {
        y: bigint;
        constructor(y: bigint) { super(y); this.y = y; }
        public unlock(x: bigint) {
          #{arms}
          assert(this.y >= 0n);
        }
      }
    TS
    Dir.mktmpdir('f0713') do |dir|
      path = File.join(dir, 'Chain2.runar.ts')
      File.write(path, src)
      out, err, status = Open3.capture3('ruby', RUBY_CLI, '--source', path, chdir: RUBY_COMPILER_DIR)
      assert status.success?, "artifact of a stateful 40-arm else-if failed: #{err}"
      artifact = JSON.parse(out, max_nesting: false)
      assert_operator depth_of(out), :>, 100
      assert_equal 'Chain2', artifact['contractName']
    end
  end
end
