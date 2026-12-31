# frozen_string_literal: true

# F-0529: lowering and push encoding answered what they could not handle with a
# silent default.
#
# encode_push_value returned OP_0 for an unknown kind and for a bigint or bytes
# push with no value. ANF lowering turned a missing expression into the number
# 0, lowered an assignment to anything but a local or a property as a read
# (dropping the write), and skipped a statement of an unknown kind. Each now
# raises.
#
# Source never gets here: the parsers build no such node and the type checker
# refuses a non-lvalue target (F-0034). A caller of the Ruby API can.
#
# Proves: each shape raises and names itself; the same AST without it lowers,
# and a zero, an empty byte string and false still encode as they did. Does not
# prove: anything about `x++` on a non-lvalue operand, which still drops the
# write here and is refused only by the type checker.

require_relative "test_helper"

require "runar_compiler"
require "runar_compiler/codegen/emit"
require "runar_compiler/frontend/anf_lower"

class TestF0529FailClosedDefaults < Minitest::Test
  F = RunarCompiler::Frontend
  E = RunarCompiler::Codegen

  SOURCE = <<~TS
    import { SmartContract, assert } from 'runar-lang';
    class C extends SmartContract {
      constructor() { super(); }
      public unlock(x: bigint) { assert(x === 7n); }
    }
  TS

  def seven
    F::BigIntLiteral.new(value: 7)
  end

  def lower_with(stmt)
    contract = RunarCompiler.send(:_parse_source, SOURCE, "C.runar.ts").contract
    contract.methods[0].body.unshift(stmt)
    F.lower_to_anf(contract)
  end

  def test_push_without_a_usable_value_is_refused
    [{ kind: "" }, { kind: "made_up" }, {}, { kind: "bigint" }, { kind: "bytes" }].each do |value|
      err = assert_raises(ArgumentError, value.inspect) { E.encode_push_value(value) }
      assert_includes err.message, "refusing to emit a silent OP_0"
    end
  end

  def test_real_zero_pushes_still_encode
    assert_equal %w[00 OP_0], E.encode_push_value({ kind: "bigint", big_int: 0 })
    assert_equal %w[00 OP_0], E.encode_push_value({ kind: "bytes", bytes_val: "".b })
    assert_equal %w[00 OP_FALSE], E.encode_push_value({ kind: "bool", bool_val: false })
  end

  def test_an_ordinary_statement_lowers
    refute_nil lower_with(F::VariableDeclStmt.new(name: "a", init: seven))
  end

  def test_lowering_refuses_what_it_cannot_lower
    {
      F::VariableDeclStmt.new(name: "a") => "cannot lower an expression",
      F::AssignmentStmt.new(target: seven, value: seven) => "cannot assign to a target",
      seven => "cannot lower a statement"
    }.each do |stmt, message|
      err = assert_raises(ArgumentError, message) { lower_with(stmt) }
      assert_includes err.message, message
    end
  end
end
