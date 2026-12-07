# frozen_string_literal: true

# F-0164 (part A): S1 (unique property names) and S2 (def-before-use;
# parameters are always in scope; the method_call object is not checked;
# F-0164 R2 is KNOWN OPEN and not asserted here) through RunarCompiler.compile_from_ir_bytes.
# Each case mutates the oracle-price golden IR.
#
# Proves: the IR entry point refuses each hostile shape with the shared
# diagnostic, and the golden, an unshadowed bare-parameter ref and a
# method_call with an unbound object still compile. Does not prove anything
# about F-0164 R1 / R3 / R4 (conformance/negatives/ir-def-before-use.test.ts
# covers the cross-tier corpus).

require_relative "test_helper"
require "json"
require "runar_compiler"
require "runar_compiler/ir/ref_scope"

class TestF0164RefScope < Minitest::Test
  REPO_ROOT = File.expand_path("../../..", __dir__)
  RS = RunarCompiler::IR::RefScope

  def golden
    JSON.parse(File.read(File.join(REPO_ROOT, "conformance", "tests", "oracle-price", "expected-ir.json")))
  end

  def settle(p)
    p["methods"].find { |m| m["name"] == "settle" }
  end

  def index_of(m, name)
    m["body"].index { |b| b["name"] == name }
  end

  def refused(p)
    RunarCompiler.compile_from_ir_bytes(JSON.generate(p))
    flunk "accepted"
  rescue ArgumentError => e
    e.message
  end

  def test_forward_reference_is_refused
    p = golden
    s = settle(p)
    s["body"][index_of(s, "t10")]["value"]["left"] = "t12"
    assert_equal RS.undefined_ref_message("settle", "t10", "t12"), refused(p)
  end

  def test_duplicate_property_is_refused
    p = golden
    p["properties"] << { "name" => "receiver", "type" => "PubKey", "readonly" => true }
    assert_equal RS.duplicate_property_message("receiver"), refused(p)
  end

  def test_controls_still_compile
    RunarCompiler.compile_from_ir_bytes(JSON.generate(golden))
    p = golden
    s = settle(p)
    s["body"][index_of(s, "t10")]["value"]["left"] = "price"
    RunarCompiler.compile_from_ir_bytes(JSON.generate(p))
    p = golden
    s = settle(p)
    i = index_of(s, "t11")
    s["body"].insert(i + 1,
                     { "name" => "hc", "value" => { "kind" => "method_call", "object" => "c", "method" => "h", "args" => ["t10"] } },
                     { "name" => "ha", "value" => { "kind" => "assert", "value" => "hc" } })
    p["methods"] << { "name" => "h", "params" => [{ "name" => "q", "type" => "boolean" }], "isPublic" => false,
                      "body" => [{ "name" => "r", "value" => { "kind" => "load_param", "name" => "q" } }] }
    RunarCompiler.compile_from_ir_bytes(JSON.generate(p))
  end
end
