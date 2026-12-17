# frozen_string_literal: true

# F-0274 (CX-BUG-045) -- a .runar.go binding spelled `true` or `false` is
# refused with the shared sentence. In Go those are predeclared constants, not
# keywords, so the binding is legal Go; this tier accepted it and then read
# every later `true` / `false` as the literal.
#
# What this proves: each binding form is refused by the Ruby .runar.go parser
# with the shared sentence; a parameter spelled `True` is an ordinary name.
# What it does NOT prove: other tiers (see
# conformance/negatives/f0274-go-predeclared-bool-shadow-parity.test.ts).

require_relative 'test_helper'
require 'runar_compiler/frontend/input_limits'
require 'runar_compiler/compiler'
require 'runar_compiler/frontend/parser_go'

class TestF0274GoPredeclaredBoolShadow < Minitest::Test
  def src(helper, body)
    "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" \
      "type B struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n" \
      "#{helper}\nfunc (c *B) Unlock(a runar.Bigint, b runar.Bool) {\n#{body}\n\trunar.Assert(a == c.K)\n}\n"
  end

  def messages(helper, body)
    RunarCompiler::Frontend.parse_go(src(helper, body), 'B.runar.go').errors.map(&:message)
  end

  def msg(name)
    "'#{name}' shadows the predeclared constant '#{name}'; " \
      'shadowing true or false is not supported in .runar.go source, rename it'
  end

  def test_predeclared_binding_is_refused
    failures = []
    [
      ["\nfunc pick(true runar.Bool) runar.Bool {\n\treturn true\n}\n", "\trunar.Assert(pick(b))", 'true'],
      ['', "\tfalse := b\n\trunar.Assert(false)", 'false'],
      ['', "\tvar true runar.Bool = b\n\trunar.Assert(true)", 'true'],
      ['', "\tfor true := 0; true < 2; true++ {\n\t\trunar.Assert(b)\n\t}", 'true']
    ].each do |helper, body, bound|
      got = messages(helper, body)
      failures << "#{body.inspect}: got #{got.inspect}" unless got.include?(msg(bound))
    end
    assert_empty failures, failures.join("\n")
  end

  def test_capitalised_true_is_an_ordinary_name
    assert_empty messages("\nfunc pick(True runar.Bool) runar.Bool {\n\treturn True\n}\n", "\trunar.Assert(pick(b))")
  end

  # F-0274 round 2 (review): a package-scope const, var or func spelled
  # `true` / `false` shadows the predeclared constant for the whole file. The
  # parser skipped package-scope const/var, so `const true = false` compiled
  # with every later `true` read as the literal.
  def pkg(decl, body)
    "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n#{decl}\n\n" \
      "type B struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n" \
      "func (c *B) Unlock(a runar.Bigint, b runar.Bool) {\n#{body}\n\trunar.Assert(a == c.K)\n}\n"
  end

  def test_package_scope_predeclared_is_refused
    failures = []
    [
      ['const true = false', "\trunar.Assert(true == b)", 'true'],
      ['var false = true', "\trunar.Assert(false == b)", 'false'],
      ["const (\n\tx    = 1\n\ttrue = false\n)", "\trunar.Assert(true == b)", 'true'],
      ["func true() runar.Bool {\n\treturn false\n}", "\trunar.Assert(b)", 'true']
    ].each do |decl, body, bound|
      got = RunarCompiler::Frontend.parse_go(pkg(decl, body), 'B.runar.go').errors.map(&:message)
      failures << "#{decl.inspect}: got #{got.inspect}" unless got.include?(msg(bound))
    end
    assert_empty failures, failures.join("\n")
  end
end
