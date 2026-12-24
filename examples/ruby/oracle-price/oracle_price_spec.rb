# frozen_string_literal: true

require_relative '../spec_helper'
require_relative 'OraclePriceFeed.runar'

RSpec.describe OraclePriceFeed do
  # Rabin test keypair (same primes as the Python / TypeScript reference).
  # p = 1361129467683753853853498429727072846227 (130-bit, 3 mod 4)
  # q = 1361129467683753853853498429727082846007 (130-bit, 3 mod 4)
  # n = p * q  (little-endian hex below)
  RABIN_N    = '950b36f00000000000000000000000002863620200000000000000000000000010'
  # Pre-computed Rabin signature for price=60000 (num2bin(60000,8) = 60ea000000000000)
  # Satisfies: (sig^2 + padding) mod n == SHA256(msg) mod n
  RABIN_SIG  = '35f75f63384cae3c1f874e64d0d4692ea1cb595df52fe14930745c43e16f6eb001'
  RABIN_PAD  = '040000000000000000000000000000000000000000000000000000000000000000'

  it 'settles with valid oracle signature and price above threshold' do
    c = OraclePriceFeed.new(RABIN_N, mock_pub_key)
    expect { c.settle(60_000, RABIN_SIG, RABIN_PAD, mock_sig) }.not_to raise_error
  end

  # Pre-computed Rabin signature for price=50000 (num2bin(50000,8) = 50c3000000000000),
  # the threshold itself. Satisfies (sig^2 + padding) mod n == SHA256(msg) mod n,
  # so the oracle layer passes and only the strict `price > 50_000` comparison can
  # reject it (F-0499; the 60000 proof does NOT satisfy the equation for 50000).
  RABIN_SIG_50000 = '60de12b98ed790be19c8dc1993570a577501167f2a22d5c5797ae03e88095adc02'
  RABIN_PAD_50000 = '010000000000000000000000000000000000000000000000000000000000000000'

  # Proves the threshold layer is what rejects: the Rabin check returns true for
  # this proof, settle raises, and the receiver-signature layer that follows the
  # threshold is never reached. Host run only; says nothing about the script.
  it 'rejects a price below the threshold' do
    c = OraclePriceFeed.new(RABIN_N, mock_pub_key)
    rabin_results = []
    allow(c).to receive(:verify_rabin_sig).and_wrap_original do |original, *args|
      original.call(*args).tap { |result| rabin_results << result }
    end
    expect(c).not_to receive(:check_sig)

    expect { c.settle(50_000, RABIN_SIG_50000, RABIN_PAD_50000, mock_sig) }
      .to raise_error(RuntimeError, /assertion failed/)
    expect(rabin_results).to eq([true])
  end

  it 'does not accept the 60000 proof as a proof for 50000' do
    c = OraclePriceFeed.new(RABIN_N, mock_pub_key)
    msg = '50c3000000000000' # num2bin(50000, 8)
    expect(c.send(:verify_rabin_sig, msg, RABIN_SIG, RABIN_PAD, RABIN_N)).to be(false)
    expect(c.send(:verify_rabin_sig, msg, RABIN_SIG_50000, RABIN_PAD_50000, RABIN_N)).to be(true)
  end
end
