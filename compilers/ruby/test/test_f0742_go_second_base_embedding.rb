# frozen_string_literal: true

# F-0742 (CX-BUG-041): a .runar.go struct that embeds a second Rúnar base is
# refused at that embedding, in every tier with one sentence.
#
# Pre-fix this tier kept StatefulSmartContract once seen (and so did TS),
# while the other five took the last base, so `runar.StatefulSmartContract`
# then `runar.SmartContract` compiled stateful here and stateless there.
#
# What this proves: each two-base order (the same base twice included) is
# refused with the shared sentence at the second embedding (1-based line,
# 0-based column); a single base parses clean.
# What it does not prove: the other tiers
# (conformance/negatives/f0742-go-second-base-embedding-parity.test.ts), or
# anything about pointer embeddings or named base fields (F-0273).

require_relative 'test_helper'

class TestF0742GoSecondBaseEmbedding < Minitest::Test
  FILE = 'A.runar.go'

  def src(*bases)
    body = bases.map { |b| "\trunar.#{b}\n" }.join
    "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\n" \
      "type A struct {\n#{body}\tK runar.Bigint `runar:\"readonly\"`\n}\n\n" \
      "func (c *A) Unlock(x runar.Bigint) {\n\trunar.Assert(x == c.K)\n}\n"
  end

  def errors_of(*bases)
    RunarCompiler.send(:_parse_source, src(*bases), FILE).errors.map(&:format_message)
  end

  def test_second_base_embedding_is_refused
    [%w[SmartContract StatefulSmartContract], %w[StatefulSmartContract SmartContract],
     %w[SmartContract UnsafeSmartContract], %w[SmartContract SmartContract]].each do |a, b|
      want = "#{FILE}:7:1: a second Rúnar base embedding 'runar.#{b}' (after 'runar.#{a}'); " \
             'a contract struct embeds exactly one of runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract'
      assert_includes errors_of(a, b), want, "#{a} then #{b}"
    end
  end

  def test_single_base_is_accepted
    assert_empty errors_of('StatefulSmartContract')
  end
end
