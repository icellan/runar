# frozen_string_literal: true

require_relative '../spec_helper'
require_relative 'BSV21Token.runar'

RSpec.describe BSV21Token do
  it 'unlocks with the matching public key' do
    pk = mock_pub_key
    c = BSV21Token.new(hash160(pk))
    expect { c.unlock(mock_sig, pk) }.not_to raise_error
  end

  it 'fails to unlock with a wrong public key' do
    pk = mock_pub_key
    wrong_pk = '03' + '00' * 32
    c = BSV21Token.new(hash160(pk))
    expect { c.unlock(mock_sig, wrong_pk) }.to raise_error(RuntimeError)
  end

  # F-1036: each authorization condition gets its own oracle. A non-owner key with its
  # OWN valid signature would pass check_sig, so only the pub_key_hash assertion can
  # reject it; the owner key with another key's signature passes the hash check, so
  # only check_sig can reject it.
  it 'rejects a non-owner key even with its own valid signature' do
    bob = Runar::TestKeys::BOB
    c = BSV21Token.new(hash160(mock_pub_key))
    expect { c.unlock(bob.test_sig, bob.pub_key) }.to raise_error(RuntimeError)
  end

  it 'rejects an unrelated signature while the owner key stays fixed' do
    bob = Runar::TestKeys::BOB
    pk = mock_pub_key
    c = BSV21Token.new(hash160(pk))
    expect { c.unlock(bob.test_sig, pk) }.to raise_error(RuntimeError)
  end
end
