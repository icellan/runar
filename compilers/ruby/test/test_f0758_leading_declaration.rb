# frozen_string_literal: true

require_relative "test_helper"

# F-0758 (review fixes): a .runar.java file declares exactly one class, and
# nothing may come BEFORE it either.
#
# The Ruby tier's top-level loop skipped every token it did not recognise
# before `class`, so `interface H {}`, `enum M { A }`, `@interface Q {}` or
# `record R(int x) {}` ahead of the contract was silently discarded and the
# contract compiled. TS, Go, Rust, Python and Java refuse those inputs.
#
# What this proves: each of those leading declarations is refused with
# "expected class declaration", and a contract with only package, imports,
# annotations and modifiers ahead of `class` still parses. What it does NOT
# prove: the other tiers (gated by
# conformance/negatives/f0758-java-extra-top-level-class-parity.test.ts).
class TestF0758LeadingDeclaration < Minitest::Test
  require "runar_compiler/frontend/parser_java"

  def parse(source)
    RunarCompiler.send(:_parse_source, source, "Probe.runar.java")
  end

  HEADER = <<~JAVA
    import runar.lang.SmartContract;
    import runar.lang.annotations.Public;
    import runar.lang.annotations.Readonly;
    import runar.lang.types.PubKey;
    import runar.lang.types.Sig;
    import static runar.lang.Builtins.assertThat;
    import static runar.lang.Builtins.checkSig;
  JAVA

  CONTRACT = <<~JAVA
    public final class Probe extends SmartContract {
        @Readonly PubKey pk;
        Probe(PubKey pk) { super(pk); this.pk = pk; }
        @Public
        void unlock(Sig sig) { assertThat(checkSig(sig, pk)); }
    }
  JAVA

  def test_leading_declarations_are_refused
    ["interface H {}\n", "enum M { A }\n", "@interface Q {}\n", "record R(int x) {}\n"].each do |lead|
      result = parse(HEADER + lead + CONTRACT)
      refute_empty result.errors, "#{lead.strip}: a leading declaration was silently skipped"
      assert result.errors.any? { |d| d.message.include?("expected class declaration") },
             "#{lead.strip}: wrong diagnostic: #{result.errors.map(&:message)}"
    end
  end

  def test_contract_alone_still_parses
    result = parse(HEADER + CONTRACT)
    assert_empty result.errors.map(&:message)
  end
end
