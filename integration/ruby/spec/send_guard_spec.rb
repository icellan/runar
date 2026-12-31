# frozen_string_literal: true

# F-1960: fund_address and create_funded_wallet must read the chain
# themselves, not rely on the before(:suite) check. rpc_call is stubbed, so
# these examples never send anything. It proves the guard's decision from
# getblockchaininfo, not anything about a real node's reply.

require 'spec_helper'

RSpec.describe 'F-1960 regtest guard on funding helpers' do # rubocop:disable RSpec/DescribeClass
  def stub_chain(chain)
    seen = []
    allow(IntegrationHelpers).to receive(:rpc_call) do |method, *_params|
      seen << method
      method == 'getblockchaininfo' ? { 'chain' => chain } : 'txid'
    end
    seen
  end

  funders = {
    'fund_address' => -> { IntegrationHelpers.fund_address('mxyz', 1.0) },
    'create_funded_wallet' => -> { IntegrationHelpers.create_funded_wallet(nil) }
  }

  funders.each do |name, fund|
    ['main', 'test', nil].each do |chain|
      it "#{name} does not send on chain #{chain.inspect}" do
        seen = stub_chain(chain)
        expect { fund.call }.to raise_error(/not regtest/)
        expect(seen).not_to include('sendtoaddress')
      end
    end

    it "#{name} sends on regtest" do
      seen = stub_chain('regtest')
      fund.call
      expect(seen).to include('sendtoaddress')
    end
  end
end
