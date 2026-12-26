# frozen_string_literal: true

# F-0466: on .runar.py `self` is the receiver, never a local or a loop
# variable. This tier took it as a loop variable.
#
# What this proves, for this tier: each binding of `self` is refused by the
# parser or the type checker, and the same method with another name is accepted.
# What it does not prove: the other tiers and the emitted script
# (conformance/negatives/f0466-self-not-receiver-parity.test.ts).

require_relative 'test_helper'

class TestF0466PySelfBinding < Minitest::Test
  SRC = <<~'RUNAR'
    from runar import StatefulSmartContract, Bigint, public

    class P(StatefulSmartContract):
        count: Bigint

        def __init__(self, count: Bigint):
            super().__init__(count)
            self.count = count

        @public
        def go(self, x: Bigint):
            BODY
  RUNAR

  def accepted?(body)
    result = RunarCompiler.send(:_parse_source, SRC.sub('BODY') { body }, 'P.runar.py')
    result.errors.empty? && RunarCompiler::Frontend.type_check(result.contract).errors.empty?
  end

  def test_self_is_not_a_local
    {
      "self = x\n        self.count = self + 1" => "q = x\n        self.count = q + 1",
      "self: Bigint = x\n        self.count = self" => "q: Bigint = x\n        self.count = q",
      "for self in range(3):\n            self.count = x" => "for q in range(3):\n            self.count = x",
    }.each do |refused, twin|
      refute accepted?(refused), refused
      assert accepted?(twin), twin
    end
  end
end
