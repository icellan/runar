# frozen_string_literal: true

require_relative '../spec_helper'
require_relative 'CrossCovenantRef.runar'
require 'digest'

def hash256_for_test(hex)
  first = Digest::SHA256.hexdigest([hex].pack('H*'))
  Digest::SHA256.hexdigest([first].pack('H*'))
end

RSpec.describe CrossCovenantRef do
  # Simulate a referenced output: some bytes with an embedded state root
  # Layout: 16 bytes prefix + 32 bytes state root + 8 bytes suffix
  let(:prefix) { 'aabbccddee0011223344556677889900' }
  let(:state_root) { 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef' }
  let(:suffix) { '0102030405060708' }
  let(:referenced_output) { prefix + state_root + suffix }

  # Hash of the referenced output
  let(:output_hash) { hash256_for_test(referenced_output) }

  describe 'verify_and_extract' do
    it 'accepts valid output with correct state root' do
      c = CrossCovenantRef.new(output_hash, mock_pub_key)
      expect { c.verify_and_extract(mock_sig, referenced_output, state_root, 16) }.not_to raise_error
    end

    it 'rejects a signature by another key, with every public value valid (F-0201)' do
      c = CrossCovenantRef.new(output_hash, mock_pub_key)
      expect { c.verify_and_extract(Runar::TestKeys::BOB.test_sig, referenced_output, state_root, 16) }
        .to raise_error(RuntimeError, 'runar: assertion failed')
    end

    # F-1252: each row mismatches exactly ONE of the two conditions the contract
    # checks (the hash256 digest, the extracted root) and keeps the other valid,
    # established here from the bytes. Both raise 'runar: assertion failed', so the
    # message pins the contract assertion (a bare RuntimeError matches any other
    # runtime error) and the preconditions pin which condition is broken.
    it 'rejects tampered output (wrong hash)' do
      c = CrossCovenantRef.new(output_hash, mock_pub_key)
      tampered = 'ff' + referenced_output[2..]
      expect(hash256_for_test(tampered)).not_to eq(output_hash)
      expect(tampered[32, 64]).to eq(state_root)
      expect { c.verify_and_extract(mock_sig, tampered, state_root, 16) }
        .to raise_error(RuntimeError, 'runar: assertion failed')
    end

    it 'rejects wrong state root expectation' do
      c = CrossCovenantRef.new(output_hash, mock_pub_key)
      wrong_root = '0000000000000000000000000000000000000000000000000000000000000000'
      expect(hash256_for_test(referenced_output)).to eq(output_hash)
      expect(referenced_output[32, 64]).not_to eq(wrong_root)
      expect { c.verify_and_extract(mock_sig, referenced_output, wrong_root, 16) }
        .to raise_error(RuntimeError, 'runar: assertion failed')
    end
  end
end
