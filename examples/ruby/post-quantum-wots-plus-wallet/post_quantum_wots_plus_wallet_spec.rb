# frozen_string_literal: true

require_relative '../spec_helper'
require 'runar/test_keys'
require 'digest'
require_relative 'PostQuantumWOTSPlusWallet.runar'

# PostQuantumWOTSPlusWallet: ECDSA binds the spend to the transaction; an
# RFC 8391 WOTS+ key (verify_wots_plus, XMSS-leaf public key) signs SHA-256 of
# the ECDSA signature. Mirrors the Go / Python twins.
RSpec.describe PostQuantumWOTSPlusWallet do
  let(:alice)     { Runar::TestKeys::ALICE }
  let(:keypair) do
    Runar::WOTSPlus.keygen(sk_seed_hex: '42' * 32, pub_seed_hex: '13' * 32,
                           ots_address_hex: "#{'00' * 19}03",
                           ltree_address_hex: "#{'00' * 15}01#{'00' * 3}03")
  end
  let(:ecdsa_sig) { Runar::ECDSA.sign_test_message(alice.priv_key) }
  let(:digest)    { Digest::SHA256.hexdigest([ecdsa_sig].pack('H*')) }
  let(:wots_sig)  { Runar::WOTSPlus.sign(digest, keypair) }
  let(:wallet)    { PostQuantumWOTSPlusWallet.new(alice.pub_key_hash, sha256(keypair[:pub_key])) }

  it 'spends with a valid RFC 8391 WOTS+ signature over sha256(ecdsaSig)' do
    expect { wallet.spend(wots_sig, keypair[:pub_key], ecdsa_sig, alice.pub_key) }.not_to raise_error
  end

  it 'rejects a tampered WOTS+ signature' do
    bad = wots_sig.dup
    bad[200] = bad[200] == '0' ? '1' : '0'
    expect { wallet.spend(bad, keypair[:pub_key], ecdsa_sig, alice.pub_key) }
      .to raise_error(RuntimeError, /assertion failed/)
  end

  it 'rejects WOTS+ signed over a different digest' do
    other = Runar::WOTSPlus.sign('77' * 32, keypair)
    expect { wallet.spend(other, keypair[:pub_key], ecdsa_sig, alice.pub_key) }
      .to raise_error(RuntimeError, /assertion failed/)
  end
end
