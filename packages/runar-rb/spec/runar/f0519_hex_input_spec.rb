# frozen_string_literal: true

require 'spec_helper'

# F-0519: a ByteString is a hex String here. `pack('H*')` pads an odd digit with
# 0 and maps any other character to a nibble, so a typo gave a plausible digest
# for bytes no script can hold.
RSpec.describe 'F-0519: the byte builtins refuse a String that is not hex' do
  let(:ctx) { Object.new.extend(Runar::Builtins) }
  let(:state) { '6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19' }

  bad = { 'odd length' => '0' * 63, 'not hex' => 'zz' * 32, 'a trailing newline' => "#{'00' * 32}\n" }

  bad.each do |what, value|
    {
      'sha256_compress state' => ->(c, v, _s) { c.sha256_compress(v, '00' * 64) },
      'sha256_compress block' => ->(c, v, s) { c.sha256_compress(s, v + v) },
      'sha256_finalize remaining' => ->(c, v, s) { c.sha256_finalize(s, v, 256) },
      'blake3_compress' => ->(c, v, _s) { c.blake3_compress(v, '00' * 64) },
      'blake3_hash' => ->(c, v, _s) { c.blake3_hash(v) },
      'sha256' => ->(c, v, _s) { c.sha256(v) },
      'ripemd160' => ->(c, v, _s) { c.ripemd160(v) },
      'hash160' => ->(c, v, _s) { c.hash160(v) },
      'hash256' => ->(c, v, _s) { c.hash256(v) },
      'reverse_bytes' => ->(c, v, _s) { c.reverse_bytes(v) },
      'bin2num' => ->(c, v, _s) { c.bin2num(v) }
    }.each do |name, call|
      # Two odd halves make an even block, so that row checks nothing about parity.
      next if name == 'sha256_compress block' && what == 'odd length'

      it "#{name} refuses #{what}" do
        expect { call.call(ctx, value, state) }.to raise_error(ArgumentError, /hex/)
      end
    end
  end

  it 'accepts upper-case hex and gives the same digest' do
    expect(ctx.sha256('ABCD')).to eq(ctx.sha256('abcd'))
    expect(ctx.sha256_compress(state.upcase, '00' * 64)).to eq(ctx.sha256_compress(state, '00' * 64))
  end
end
