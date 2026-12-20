# frozen_string_literal: true

require_relative '../spec_helper'
require_relative 'P2PKH.runar'

RSpec.describe P2PKH do
  it 'unlocks with valid signature' do
    pk = mock_pub_key
    c = P2PKH.new(hash160(pk))
    expect { c.unlock(mock_sig, pk) }.not_to raise_error
  end

  it 'fails with wrong public key' do
    pk = mock_pub_key
    wrong_pk = '03' + '00' * 32
    c = P2PKH.new(hash160(pk))
    expect { c.unlock(mock_sig, wrong_pk) }.to raise_error(RuntimeError)
  end

  # F-0845: 'fails with wrong public key' above is rejected by the hash160
  # assert before check_sig is ever reached, so it stays green with the
  # check_sig line deleted. Here the pubkey hash MATCHES and only the signature
  # is wrong (Bob's signature, Alice's committed key), so only check_sig can
  # reject. Deleting `assert check_sig(sig, pub_key)` from P2PKH.runar.rb makes
  # this example fail.
  it 'fails with a valid-looking signature from a different key under the committed public key' do
    pk = mock_pub_key
    c = P2PKH.new(hash160(pk))
    bob_sig = Runar::TestKeys::BOB.test_sig

    expect(hash160(pk)).to eq(c.pub_key_hash)
    expect(check_sig(bob_sig, pk)).to be(false)
    expect { c.unlock(bob_sig, pk) }.to raise_error(RuntimeError, 'runar: assertion failed')
  end
end
