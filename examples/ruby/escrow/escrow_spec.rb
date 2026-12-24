# frozen_string_literal: true

require_relative '../spec_helper'
require_relative 'Escrow.runar'

# These examples run release and refund with mock keys and signatures (one mock key stands in
# for all three roles). They do not check any payout: the contract has no output predicate,
# so the signers build and verify the payout transaction.

RSpec.describe Escrow do
  it 'releases funds to seller' do
    c = Escrow.new(mock_pub_key, mock_pub_key, mock_pub_key)
    expect { c.release(mock_sig, mock_sig) }.not_to raise_error
  end

  it 'refunds funds to buyer' do
    c = Escrow.new(mock_pub_key, mock_pub_key, mock_pub_key)
    expect { c.refund(mock_sig, mock_sig) }.not_to raise_error
  end
end
