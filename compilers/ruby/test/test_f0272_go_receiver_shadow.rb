# frozen_string_literal: true

# F-0272 (CX-BUG-039) -- a .runar.go parameter or local whose camelCase name
# equals the method receiver's is refused at the binding.
#
# Selector resolution compares against one method-wide receiver set, so
# `c := a + 1; runar.Assert(c.K == 2)` inside a branch compiled as a read of
# the contract property K.
#
# What this proves: every binding form (`:=`, `var`, `for` initializer,
# parameter, the case-folded spelling `C`) is refused by the Ruby .runar.go
# parser with the shared sentence; a renamed binding is not.
# What it does NOT prove: other tiers (see
# conformance/negatives/f0272-go-receiver-shadow-parity.test.ts).

require_relative 'test_helper'
require 'runar_compiler/frontend/input_limits'
require 'runar_compiler/compiler'
require 'runar_compiler/frontend/parser_go'

class TestF0272GoReceiverShadow < Minitest::Test
  def src(sig, body)
    "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" \
      "type Shadow struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n" \
      "func (c *Shadow) Unlock(#{sig}) {\n#{body}\n\trunar.Assert(c.K == a)\n}\n"
  end

  def messages(sig, body)
    RunarCompiler::Frontend.parse_go(src(sig, body), 'Shadow.runar.go').errors.map(&:message)
  end

  def msg(name)
    "'#{name}' shadows the method receiver 'c' (names are compared after camelCase conversion); " \
      'shadowing the receiver is not supported in .runar.go source, rename it'
  end

  def test_receiver_shadow_is_refused
    failures = []
    [
      ['a runar.Bigint', "\tif a > 0 {\n\t\tc := a + 1\n\t\trunar.Assert(c.K == 2)\n\t}", 'c'],
      ['a runar.Bigint', "\tif a > 0 {\n\t\tC := a + 1\n\t\trunar.Assert(C == 2)\n\t}", 'C'],
      ['a runar.Bigint', "\tif a > 0 {\n\t\tvar c runar.Bigint = a\n\t\trunar.Assert(c == 2)\n\t}", 'c'],
      ['a runar.Bigint', "\tfor c := 0; c < 2; c++ {\n\t\trunar.Assert(a == a)\n\t}", 'c'],
      ['a runar.Bigint, C runar.Bigint', "\trunar.Assert(C == 2)", 'C']
    ].each do |sig, body, bound|
      got = messages(sig, body)
      failures << "#{body.inspect}: got #{got.inspect}" unless got.include?(msg(bound))
    end
    assert_empty failures, failures.join("\n")
  end

  def test_renamed_binding_is_accepted
    assert_empty messages('a runar.Bigint', "\tif a > 0 {\n\t\tx := a + 1\n\t\trunar.Assert(x == 2)\n\t}")
  end
end
