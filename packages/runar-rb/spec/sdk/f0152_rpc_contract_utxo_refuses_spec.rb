# frozen_string_literal: true

# F-0152: RPCProvider#get_contract_utxo sent scantxoutset ["start",
# ["raw(<script_hash>)"]]. A raw() descriptor takes the full locking-script
# hex, but the Provider interface hands get_contract_utxo a script HASH
# (WoC-style reversed sha256 of the script), so the node scanned for an
# output whose script is literally those 32 bytes: it never finds the
# contract UTXO, and whatever it did match came back as a raw Hash rather
# than a Utxo. A node that answered with no match produced nil, which the
# caller reads as "the contract has no UTXO" when the lookup never looked.
#
# A script hash cannot be turned back into a script, so no node RPC can look
# a contract UTXO up from it. The fix refuses the call without contacting the
# node, as the Go RPCProvider does (TS/Python/Rust/Zig return nil instead).
#
# Proves, with Net::HTTP.start stubbed to a node that answers scantxoutset
# successfully: get_contract_utxo raises NotImplementedError naming
# RPCProvider#get_contract_utxo whether the node would report one match or
# none, and makes no RPC request at all (so no raw(<hash>) descriptor and no
# Hash return can reach the caller).
# Does NOT prove: anything about a live node, nor any script-hex based
# lookup (none exists; the interface does not carry the script).

require 'spec_helper'
require 'runar/sdk'
require 'json'

RSpec.describe Runar::SDK::RPCProvider do
  let(:script_hash) { 'ab' * 32 }
  let(:requests) { [] }

  # A node that answers every request with the given scantxoutset result.
  def stub_node(result)
    reqs = requests
    fake = Object.new
    fake.define_singleton_method(:request) do |req|
      reqs << JSON.parse(req.body)
      resp = Net::HTTPOK.new('1.1', '200', 'OK')
      resp.instance_variable_set(:@read, true)
      resp.instance_variable_set(:@body, JSON.generate(result: result, error: nil, id: 'runar'))
      resp
    end
    allow(Net::HTTP).to receive(:start).and_yield(fake)
  end

  it 'refuses without sending raw(<script_hash>) when the node would report a match' do
    stub_node(
      'success' => true,
      'unspents' => [
        { 'txid' => 'cd' * 32, 'vout' => 0, 'scriptPubKey' => '51', 'amount' => 0.00010000, 'height' => 1 }
      ]
    )
    provider = described_class.regtest
    expect { provider.get_contract_utxo(script_hash) }
      .to raise_error(NotImplementedError, /RPCProvider#get_contract_utxo/)
    expect(requests).to eq([])
  end

  it 'refuses instead of reporting "no UTXO" when the node would report no match' do
    stub_node('success' => true, 'unspents' => [])
    provider = described_class.regtest
    expect { provider.get_contract_utxo(script_hash) }
      .to raise_error(NotImplementedError, /RPCProvider#get_contract_utxo/)
    expect(requests).to eq([])
  end
end
