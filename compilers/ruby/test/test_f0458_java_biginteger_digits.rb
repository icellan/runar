# frozen_string_literal: true

# F-0458 (CL-BUG-374): the string of a .runar.java `new BigInteger(str[, radix])` is
# one optional sign and one or more ASCII digits of the radix, as
# java.math.BigInteger reads it (which also takes non-ASCII digits; no tier does).
# This tier used Integer(), which also takes white space, `_` and a prefix that
# matches the radix.
#
# What this proves, for this tier: the listed strings are refused with a `cannot
# parse` diagnostic, and signed, upper-case and leading-zero strings keep their
# value. What it does not prove: the other tiers and the emitted script
# (conformance/negatives/f0458-java-biginteger-string-digits-parity.test.ts).

require_relative 'test_helper'

class TestF0458JavaBigIntegerDigits < Minitest::Test
  SRC = <<~'RUNAR'
    import runar.lang.SmartContract;
    import runar.lang.annotations.Public;
    import java.math.BigInteger;
    import static runar.lang.Builtins.assertThat;
    class Probe extends SmartContract {
        @Public
        void unlock(BigInteger r) { assertThat(r == new BigInteger(ARGS)); }
    }
  RUNAR

  REFUSED = [
    '"0x10"',
    '"0b11"',
    '"0o17"',
    '"12L"',
    '""',
    '" 16 "',
    '"1_6"',
    '"_5"',
    '"5_"',
    '"0x1f", 16',
    '"0b101", 2',
    '"0o17", 8',
    '"f_f", 16',
    "\"\u0661\u0662\"",
    "\"\uff11\uff12\", 16",
    '"\\u0031", 36',
    '"\\b1", 16',
  ].freeze

  ACCEPTED = {
    '"16"' => 16,
    '"012"' => 12,
    '"+5"' => 5,
    '"-5"' => -5,
    '"FF", 16' => 255,
    '"0b1", 16' => 177,
    '"-ff", 16' => -255,
    '"-101", 2' => -5,
    '"-z", 36' => -35,
    '"-123456789012345678901234567890"' => -123456789012345678901234567890,
  }.freeze

  def parse(args)
    RunarCompiler.send(:_parse_source, SRC.sub('ARGS') { args }, 'Probe.runar.java')
  end

  def test_refused
    REFUSED.each do |args|
      messages = parse(args).errors.map(&:message)
      assert messages.any? { |m| m.include?("cannot parse 'new BigInteger(") }, "#{args}: #{messages}"
    end
  end

  def test_accepted
    ACCEPTED.each do |args, value|
      result = parse(args)
      assert_empty result.errors, args
      assert_equal value, result.contract.methods[0].body[0].expr.args[0].right.value, args
    end
  end
end
