# frozen_string_literal: true

require_relative "test_helper"

require "runar_compiler/frontend/ast_nodes"
require "runar_compiler/frontend/diagnostic"
require "runar_compiler/frontend/validator"
require "runar_compiler/frontend/typecheck"
require "runar_compiler/frontend/parser_ts"

# F-0530 (CL-BUG-071): `SigHash.<name>` used to type as bigint for ANY name,
# so a misspelt flag passed typecheck and was refused only later, by IR
# validation, with a message about a `method_call` the author never wrote.
# The typechecker now accepts only the five members ANF lowering knows and
# refuses any other with the Rust tier's sentence, naming the member.
#
# What this proves: typecheck refuses SigHash.FOOBAR and the wrong-case
# SigHash.All with "SigHash has no member '<name>'", and still accepts the
# five real flags. What it does not prove: anything about the other tiers'
# messages, which differ (see the F-0530 report).
class TestF0530SighashUnknownMember < Minitest::Test
  SRC = <<~TS
    import { SmartContract, assert, SigHash } from 'runar-lang';

    class SigHashTypo extends SmartContract {
      constructor() { super(); }
      public check(x: bigint) {
        assert(x == SigHash.%s);
      }
    }
  TS

  def typecheck_errors(member)
    source = format(SRC, member)
    parse_result = RunarCompiler.send(:_parse_source, source, "SigHashTypo.runar.ts")
    assert_empty parse_result.errors.map(&:format_message), "unexpected parse errors"
    RunarCompiler::Frontend.type_check(parse_result.contract).errors.map(&:format_message)
  end

  def test_unknown_member_is_refused_at_typecheck
    errors = typecheck_errors("FOOBAR")
    assert(errors.any? { |e| e.include?("SigHash has no member 'FOOBAR'") }, errors.inspect)
  end

  def test_wrong_case_member_is_refused_at_typecheck
    errors = typecheck_errors("All")
    assert(errors.any? { |e| e.include?("SigHash has no member 'All'") }, errors.inspect)
  end

  def test_known_members_typecheck
    %w[ALL NONE SINGLE FORKID ANYONECANPAY].each do |m|
      assert_empty typecheck_errors(m), m
    end
  end
end
