# frozen_string_literal: true

require_relative '../spec_helper'
require_relative 'Blake3Test.runar'

RSpec.describe Blake3Test do
  include Runar::Builtins

  describe '#verify_compress' do
    it 'passes when expected matches the real BLAKE3 output' do
      cv    = '00' * 32
      block = '00' * 64
      c = Blake3Test.new(blake3_compress(cv, block))
      expect { c.verify_compress(cv, block) }.not_to raise_error
    end

    it 'fails when expected does not match the real output' do
      c = Blake3Test.new('ff' * 32)
      expect { c.verify_compress('00' * 32, '00' * 64) }.to raise_error(RuntimeError)
    end
  end

  describe '#verify_hash' do
    it 'passes for empty input with the pinned reference hash' do
      c = Blake3Test.new('af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262')
      expect { c.verify_hash('') }.not_to raise_error
    end

    # F-1032: the digest is the standard BLAKE3 hash of 32 zero bytes (block_len = the
    # actual length 32), reproduced with an independent implementation
    # (lukechampine.com/blake3 v1.4.1) and pinned by the Go and Rust example tests. It is
    # NOT the digest of the zero-padded 64-byte block (4d006976...6ab6a55, block_len 64),
    # so messages that pad to the same block but differ in length must not collide.
    it 'passes for 32 zero bytes with the pinned standard digest and rejects 33 zero bytes' do
      c = Blake3Test.new('2ada83c1819a5372dae1238fc1ded123c8104fdaa15862aaee69428a1820fcda')
      expect { c.verify_hash('00' * 32) }.not_to raise_error
      expect { c.verify_hash('00' * 33) }.to raise_error(RuntimeError)
      d = Blake3Test.new('4d006976636a8696d909a630a4081aad4d7c50f81afdee04020bf05086ab6a55')
      expect { d.verify_hash('00' * 64) }.not_to raise_error
      expect { d.verify_hash('00' * 32) }.to raise_error(RuntimeError)
    end

    it 'fails when expected does not match the real hash' do
      c = Blake3Test.new('ff' * 32)
      expect { c.verify_hash('00' * 32) }.to raise_error(RuntimeError)
    end

    it 'accepts arbitrary input when expected is recomputed from the runtime' do
      msg = 'deadbeef'
      c = Blake3Test.new(blake3_hash(msg))
      expect { c.verify_hash(msg) }.not_to raise_error
    end
  end
end
