# frozen_string_literal: true

require 'json'
require 'spec_helper'
require 'runar/sdk'

# X-0044 round 2, review finding B1: where the compiled script ABORTS, the SDK
# ANF interpreter must abort too.
#
# verifyRabinSig used to answer false for padding >= 65536 and sig >= n
# (n = 0 included). The compiled script aborts there, at two OP_VERIFY gates
# (measured on the real Spend engine by
# conformance/anf-interpreter/rabin-verdict-abort.test.ts), so a consumer such
# as assert(!verifyRabinSig(..)) or the any-of-N || pattern reported a spend
# valid that the chain rejects.
#
# Proves: on the conformance probe the abort inputs raise with the shared
# diagnostic in lenient and strict mode, the in-range controls still answer,
# and an operand type the arm does not recognise is refused.
# Does not prove: anything about the compiled script (the conformance suite
# checks that).
# rubocop:disable RSpec/DescribeClass
RSpec.describe 'X-0044: verifyRabinSig aborts where the script aborts' do
  # rubocop:enable RSpec/DescribeClass
  let(:mod) { Runar::SDK::ANFInterpreter }
  let(:anf) do
    JSON.parse(File.read(File.expand_path(
                           '../../../../conformance/anf-interpreter/programs/rabin-verdict-probe.anf.json', __dir__
                         )))
  end

  n = 1_852_673_427_797_059_126_777_135_760_139_020_137_744_618_460_251_467_317_973_768_694_675_137_031_965_589
  sig = 1_011_159_305_375_618_200_267_677_620_818_782_366_501_514_136_804_506_503_535_747_769_708_739_280_075_305
  msg = '582d3030343420726162696e20766572646963742070726f6265'
  other = '582d3030343420726162696e2070726f6265'
  pad_abort = 'verifyRabinSig: padding >= 65536, the script aborts here (OP_VERIFY)'
  sig_abort = 'verifyRabinSig: sig >= n, the script aborts here (OP_VERIFY)'
  args = ->(**kw) { { 'msg' => msg, 'sig' => sig, 'padding' => '0400', 'otherMsg' => other }.merge(kw.transform_keys(&:to_s)) }
  state = { 'okValid' => false, 'okInvalid' => true }

  [
    ['sig = n', n, args.call(sig: n), sig_abort],
    ['sig = sig + n', n, args.call(sig: sig + n), sig_abort],
    ['padding 65536', n, args.call(padding: '000001'), pad_abort],
    ['n = 0, sig = 0, empty padding', 0, args.call(sig: 0, padding: ''), sig_abort]
  ].each do |name, pk, a, diag|
    it "aborts on #{name} (lenient)" do
      expect { mod.compute_new_state_and_data_outputs(anf, 'probe', state, a, constructor_args: [pk, false, true]) }
        .to raise_error(RuntimeError, Regexp.new(Regexp.escape(diag)))
    end

    it "aborts on #{name} (strict)" do
      expect { mod.execute_strict(anf, 'probe', state, a, [pk, false, true]) }
        .to raise_error(RuntimeError, Regexp.new(Regexp.escape(diag)))
    end
  end

  it 'still answers in range: the valid vector and padding 65535' do
    s, = mod.compute_new_state_and_data_outputs(anf, 'probe', state, args.call, constructor_args: [n, false, true])
    expect([s['okValid'], s['okInvalid']]).to eq([true, false])
    s, = mod.compute_new_state_and_data_outputs(anf, 'probe', state, args.call(padding: 'ffff'), constructor_args: [n, false, true])
    expect(s['okValid']).to be(false)
  end

  it 'refuses an operand type it does not recognise' do
    expect { mod.compute_new_state_and_data_outputs(anf, 'probe', state, args.call(padding: [4, 0]), constructor_args: [n, false, true]) }
      .to raise_error(RuntimeError, /unsupported operand/)
  end
end
