# frozen_string_literal: true

require 'spec_helper'
require 'runar/slh_dsa'

# F-0324 (CL-BUG-242, AG-BUG-083, coverage-closure E-SLICE-19+26 #4):
# Runar::SLHDSA.keygen already refused a seed whose decoded length was not 3n,
# but accepted non-hex seed text (pack('H*') maps any character to a nibble).
# Runar::SLHDSA.sign accepted a secret key of ANY length: byteslice past the end
# returns a short or empty string, so a 3n-byte key (no PK.root) signed
# silently and produced a signature that never verifies, and an over-long key
# signed with its first 4n bytes.
#
# Proves: sign refuses an sk that is not exactly 4n bytes, keygen and sign
# refuse non-hex input, all with ArgumentError naming the problem; exact
# lengths still sign and verify.
RSpec.describe 'F-0324: SLH-DSA keygen/sign validate seed and sk' do
  params = Runar::SLHDSA::PARAM_SETS[:sha2_128f] # n = 16: seed 48 bytes, sk 64 bytes

  it 'refuses an sk that is not 4n bytes' do
    kp = Runar::SLHDSA.keygen(params, '00' * 48)
    [kp[:sk][0, 96], kp[:sk] + '00', ''].each do |sk|
      expect { Runar::SLHDSA.sign(params, '01', sk) }
        .to raise_error(ArgumentError, /sk must be 64 bytes/)
    end
  end

  it 'refuses non-hex seed and sk text' do
    expect { Runar::SLHDSA.keygen(params, 'zz' * 48) }.to raise_error(ArgumentError, /hex/)
    expect { Runar::SLHDSA.sign(params, '01', 'zz' * 64) }.to raise_error(ArgumentError, /hex/)
  end

  it 'still signs and verifies with exact lengths' do
    kp = Runar::SLHDSA.keygen(params, '00' * 48)
    sig = Runar::SLHDSA.sign(params, '01', kp[:sk])
    expect(Runar::SLHDSA.verify(params, '01', sig, kp[:pk])).to be(true)
  end
end
