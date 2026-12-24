# frozen_string_literal: true

# F-0153 (AG-BUG-052 part 4): RPCProvider#get_fee_rate returned the constant
# 1 sat/KB. RunarContract#deploy and #call read the provider's rate and hand
# it to the fee estimator, so every transaction built through RPCProvider
# paid 1 sat/KB: a hundredth of the 100 sat/KB BSV relay default that the
# TS, Go, Rust, Zig and Java RPC providers and the Ruby WoC/GorillaPool
# providers all return. A node enforcing that minimum rejects such a
# transaction or leaves it unconfirmed.
#
# Proves: RPCProvider#get_fee_rate returns 100 (sat/KB, the TS reference
# value); a deploy transaction built by build_deploy_transaction at that
# rate, sized as it will be once its P2PKH inputs are signed, pays at least
# ceil(size * 100 / 1000) sats.
# Does NOT prove: that 100 sat/KB clears any particular live node's
# minrelaytxfee (it is a fixed default, not read from the node), nor
# anything about the call-path fee estimator beyond sharing the rate.

require 'spec_helper'
require 'runar/sdk'

RSpec.describe 'F-0153 RPCProvider fee rate' do
  let(:relay_min_sat_per_kb) { 100 }
  # Signed P2PKH scriptSig: push(sig<=72+sighash) + push(33-byte pubkey).
  let(:signed_scriptsig_bytes) { 107 }

  let(:provider) { Runar::SDK::RPCProvider.regtest }

  it 'returns the 100 sat/KB BSV relay default' do
    expect(provider.get_fee_rate).to eq(100)
  end

  it 'funds a real-size deploy tx at or above the relay minimum' do
    locking_script = '51' * 1500 # 1500-byte contract script
    utxos = [
      Runar::SDK::Utxo.new(txid: 'aa' * 32, output_index: 0, satoshis: 50_000, script: '76a914' + '11' * 20 + '88ac'),
      Runar::SDK::Utxo.new(txid: 'bb' * 32, output_index: 1, satoshis: 50_000, script: '76a914' + '11' * 20 + '88ac')
    ]
    satoshis = 1_000
    change_address = '22' * 20

    tx_hex, = Runar::SDK.build_deploy_transaction(
      locking_script, utxos, satoshis, change_address, '',
      fee_rate: provider.get_fee_rate
    )

    # Each unsigned input carries a 1-byte empty scriptSig; signing replaces
    # it with a 1-byte varint + 107-byte scriptSig.
    signed_size = tx_hex.length / 2 + utxos.length * signed_scriptsig_bytes
    total_out = satoshis + change_output_value(tx_hex)
    fee = utxos.sum(&:satoshis) - total_out
    required = (signed_size * relay_min_sat_per_kb + 999) / 1000

    expect(fee).to be >= required
  end

  # Change is the last output; its value is the 8 LE bytes before the final
  # P2PKH output's 1-byte length + 25-byte script + 4-byte locktime.
  def change_output_value(tx_hex)
    tail = tx_hex[-((8 + 1 + 25 + 4) * 2)..]
    [tail[0, 16]].pack('H*').unpack1('Q<')
  end
end
