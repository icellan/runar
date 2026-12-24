# frozen_string_literal: true

# F-0091: a ByteString load_const whose hex is also JSON number text must stay
# a JSON string in the artifact's +anf+ on the --ir path.
#
# The source path stores +raw_value+ as JSON text (anf_lower.rb
# +_make_load_const_string+: +JSON.generate("3030")+ is +"\"3030\""+). The IR
# loader stores the already-decoded JSON value (types.rb
# +_anf_value_from_hash+: +"3030"+), and +decode_constants+ copies it into
# +const_string+. +_serialize_anf_program+ ran +JSON.parse+ on every String
# +raw_value+, so on the --ir path the hex "3030" became the Integer 3030,
# "87" the Integer 87 and "1e10" the Float 1.0e10. The script was unaffected
# (codegen reads +const_string+), but the +anf+ field is what the SDK ANF
# interpreters execute to derive the next state. Go, which keeps the raw JSON
# verbatim, emits "3030".
#
# Proves: an IR program compiled with +compile_from_ir_bytes+ /
# +compile_from_ir+ serializes every ByteString load_const as the same JSON
# string the IR carried (all-digit, exponent-shaped and leading-zero hex plus a
# non-digit control), including the conformance golden that exposed it
# (branched-readonly-len, binding t24), and a Ruby --emit-ir -> --ir round
# trip keeps the string constants in the artifact anf. Pins (passed before the
# fix): the script hex equals the Go tier's for the same IR, both directly and
# after the round trip, and --emit-ir itself writes the constants as strings.
#
# Does not prove: a caller-built program handed to +compile_from_program+
# without +IR.decode_constants+ (no +const_string+ twin, so its bare string
# +raw_value+ is still re-parsed; the Ruby object-path validation is the open
# F-0090 Ruby item), or the SDK interpreters' handling of a non-String const.

require_relative "test_helper"
require "json"
require "open3"
require "tmpdir"

class TestF0091IRDigitHexConstANF < Minitest::Test
  RUBY_COMPILER_DIR = File.expand_path("..", __dir__)
  RUBY_CLI = File.join(RUBY_COMPILER_DIR, "bin/runar-compiler-ruby")
  REPO_ROOT = File.expand_path("../..", RUBY_COMPILER_DIR)

  # IR emitted by the Go compiler (--emit-ir --disable-constant-folding,
  # sourceLoc dropped) for DIGIT_HEX_TS below. The artifact carries +anf+ only
  # for a stateful contract, hence StatefulSmartContract.
  IR_FIXTURE = File.join(__dir__, "fixtures/f0091_digit_hex_ir.json")
  # Go tier: runar-go --ir <IR_FIXTURE> --hex (same bytes as --source, fold off).
  GO_HEX = File.read(File.join(__dir__, "fixtures/f0091_digit_hex_go.hex")).strip

  # Binding -> ByteString hex in IR_FIXTURE (Go --ir artifact anf has these
  # exact strings). "3030"/"87" parse as JSON integers, "1e10" as a JSON
  # float; "001234" (leading zero) and "ab12" do not parse and are controls.
  CONSTS = { "t11" => "001234", "t14" => "3030", "t15" => "87", "t17" => "1e10", "t19" => "ab12" }.freeze

  DIGIT_HEX_TS = <<~TS
    import { StatefulSmartContract, assert, ByteString, toByteString, cat } from 'runar-lang';

    class DigitHex extends StatefulSmartContract {
      tag: ByteString;

      constructor(tag: ByteString) {
        super(tag);
        this.tag = tag;
      }

      public step(x: ByteString) {
        assert(x != toByteString('001234'));
        this.tag = cat(cat(cat(toByteString('3030'), toByteString('87')), toByteString('1e10')), toByteString('ab12'));
      }
    }
  TS

  def load_consts(anf, method_name)
    m = anf["methods"].find { |mm| mm["name"] == method_name }
    out = {}
    walk = lambda do |bindings|
      (bindings || []).each do |b|
        v = b["value"]
        out[b["name"]] = v["value"] if v["kind"] == "load_const"
        %w[then else body].each { |k| walk.call(v[k]) }
      end
    end
    walk.call(m["body"])
    out
  end

  def test_ir_path_anf_keeps_bytestring_constants_as_strings
    artifact = RunarCompiler.compile_from_ir(IR_FIXTURE)
    anf = JSON.parse(RunarCompiler.artifact_to_json(artifact))["anf"]
    got = load_consts(anf, "step")
    CONSTS.each do |name, hex|
      assert_equal hex, got[name],
                   "binding #{name}: the --ir artifact anf must carry the ByteString #{hex.inspect} " \
                   "as a JSON string, got #{got[name].inspect}"
    end
  end

  def test_conformance_golden_branched_readonly_len_t24_stays_a_string
    ir_path = File.join(REPO_ROOT, "conformance/tests/branched-readonly-len/expected-ir.json")
    artifact = RunarCompiler.compile_from_ir(ir_path)
    anf = JSON.parse(RunarCompiler.artifact_to_json(artifact))["anf"]
    found = []
    anf["methods"].each { |m| found << load_consts(anf, m["name"])["t24"] }
    assert_includes found, "3030", "branched-readonly-len t24 must serialize as the string \"3030\"; got #{found.compact.inspect}"
  end

  # Pin: script hex was never affected; it matches the Go tier.
  def test_ir_path_script_matches_go
    assert_equal GO_HEX, RunarCompiler.compile_from_ir(IR_FIXTURE).script
  end

  # Pin (AG-BUG-038's scenario): Ruby --emit-ir -> --ir keeps the Go hex and
  # the string constants.
  def test_emit_ir_then_ir_round_trip
    Dir.mktmpdir do |dir|
      src = File.join(dir, "DigitHex.runar.ts")
      File.write(src, DIGIT_HEX_TS)
      ir, err, st = Open3.capture3("ruby", RUBY_CLI, "--source", src, "--emit-ir", "--disable-constant-folding")
      assert st.success?, err
      got_emit = load_consts(JSON.parse(ir), "step")
      CONSTS.each { |name, hex| assert_equal hex, got_emit[name] }

      artifact = RunarCompiler.compile_from_ir_bytes(ir)
      assert_equal GO_HEX, artifact.script
      got = load_consts(JSON.parse(RunarCompiler.artifact_to_json(artifact))["anf"], "step")
      CONSTS.each { |name, hex| assert_equal hex, got[name] }
    end
  end
end
