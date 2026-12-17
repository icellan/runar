# frozen_string_literal: true

# R-034 / CL-BUG-028 -- `ec-add-negate-cancel-reversed` was a Go-only rule.
#
#     optimizer/ec-rules.json:
#       ec-add-negate-cancel           ecAdd($x, ecNegate($x))  -> INFINITY
#       ec-add-negate-cancel-reversed  ecAdd(ecNegate($x), $x)  -> INFINITY
#
# Neither carries a "supported" tag, so both are required in every tier. The Go
# engine is data-driven off that JSON and performed both; the six hand-ported
# tiers -- Ruby among them -- implemented only the forward direction, so the same
# ANF compiled to a 1808-byte script in Go and a 26140-byte one here.
#
# Note this rule is unreachable from SOURCE in every tier: pass 04 gives each
# occurrence of a variable its own load_param/load_prop binding, so $x binds to
# two different names and no matcher unifies them. The divergence is reachable
# through the `--ir` path, which accepts arbitrary ANF -- the same surface as
# test_repeated_operand_consume.rb.

require_relative "test_helper"
require "runar_compiler/frontend/anf_optimize"

class TestR034ECAddNegateCancelReversed < Minitest::Test
  POINT_HEX = "ab" * 64
  OTHER_POINT_HEX = "cd" * 64
  INFINITY_HEX = "0" * 128

  def load_const_hex(name, hex)
    v = RunarCompiler::IR::ANFValue.new(kind: "load_const")
    v.const_string = hex
    v.raw_value = hex
    RunarCompiler::IR::ANFBinding.new(name: name, value: v)
  end

  def call_binding(name, func, args)
    v = RunarCompiler::IR::ANFValue.new(kind: "call")
    v.func = func
    v.args = args
    RunarCompiler::IR::ANFBinding.new(name: name, value: v)
  end

  def optimize(bindings)
    program = RunarCompiler::IR::ANFProgram.new(
      contract_name: "Test",
      properties: [],
      methods: [
        RunarCompiler::IR::ANFMethod.new(name: "test", params: [], is_public: true, body: bindings)
      ]
    )
    RunarCompiler::Frontend::ANFOptimize.optimize_ec(program).methods[0].body
  end


  # F-0372: the fold to INFINITY is only sound because the optimizer first
  # emits the neg-cancel gate: an assert that the operand `x` is a valid
  # (non-zero) point, built from ecPointX/ecPointY of x itself. A rewrite that
  # dropped the gate for a load_const operand would still turn t2 into the
  # INFINITY load_const, so pin the gate bindings, their order (before t2),
  # and that they test the cancelled operand t0 -- not the ecNegate result t1.
  def assert_neg_cancel_gate(body)
    names = body.map(&:name)
    gate = %w[t2_px t2_py t2_zero t2_pxz t2_pynz t2_ok t2_gate]
    assert_equal gate, names.select { |n| gate.include?(n) },
                 "neg-cancel gate bindings missing or reordered: #{names.inspect}"
    assert_operator names.index("t2_gate"), :<, names.index("t2"),
                    "the gate must come before the folded t2 binding"

    by = body.to_h { |b| [b.name, b.value] }
    assert_equal ["ecPointX", ["t0"]], [by["t2_px"].func, by["t2_px"].args]
    assert_equal ["ecPointY", ["t0"]], [by["t2_py"].func, by["t2_py"].args]
    assert_equal "load_const", by["t2_zero"].kind
    assert_equal 0, by["t2_zero"].const_big_int
    assert_equal ["bin_op", "===", "t2_px", "t2_zero"],
                 [by["t2_pxz"].kind, by["t2_pxz"].op, by["t2_pxz"].left, by["t2_pxz"].right]
    assert_equal ["bin_op", "!==", "t2_py", "t2_zero"],
                 [by["t2_pynz"].kind, by["t2_pynz"].op, by["t2_pynz"].left, by["t2_pynz"].right]
    assert_equal ["bin_op", "||", "t2_pxz", "t2_pynz"],
                 [by["t2_ok"].kind, by["t2_ok"].op, by["t2_ok"].left, by["t2_ok"].right]
    assert_equal ["assert", "t2_ok"], [by["t2_gate"].kind, by["t2_gate"].value_ref]
  end

  # Control: the already-implemented sibling. If this ever goes red the port
  # below broke rule ordering rather than the rule itself.
  def test_forward_direction_still_cancels
    body = optimize([
                      load_const_hex("t0", POINT_HEX),
                      call_binding("t1", "ecNegate", ["t0"]),
                      call_binding("t2", "ecAdd", %w[t0 t1]),
                      call_binding("t3", "assert", ["t2"])
                    ])
    t2 = body.find { |b| b.name == "t2" }
    assert_equal "load_const", t2.value.kind
    assert_equal INFINITY_HEX, t2.value.const_string
    assert_neg_cancel_gate(body)
  end

  def test_reversed_direction_cancels
    body = optimize([
                      load_const_hex("t0", POINT_HEX),
                      call_binding("t1", "ecNegate", ["t0"]),
                      call_binding("t2", "ecAdd", %w[t1 t0]),
                      call_binding("t3", "assert", ["t2"])
                    ])
    t2 = body.find { |b| b.name == "t2" }
    assert_equal "load_const", t2.value.kind,
                 "ecAdd(ecNegate(x), x) must fold to the point at infinity"
    assert_equal INFINITY_HEX, t2.value.const_string
    assert_neg_cancel_gate(body)
  end

  # CONTROL: distinct points must NOT cancel. Folding this would be a wrong
  # answer, not a faster one.
  def test_distinct_points_do_not_cancel
    body = optimize([
                      load_const_hex("p", POINT_HEX),
                      load_const_hex("q", OTHER_POINT_HEX),
                      call_binding("neg", "ecNegate", ["q"]),
                      call_binding("t0", "ecAdd", %w[neg p]),
                      call_binding("t1", "assert", ["t0"])
                    ])
    t0 = body.find { |b| b.name == "t0" }
    assert_equal "call", t0.value.kind
    assert_equal "ecAdd", t0.value.func
  end
end
