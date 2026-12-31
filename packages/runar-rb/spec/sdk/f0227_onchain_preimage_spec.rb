# frozen_string_literal: true

require 'json'
require 'spec_helper'
require 'runar/sdk'

# F-0227: execute_on_chain_authoritative over compiled stateful methods, from
# the cross-SDK vectors in conformance/sdk-preimage (made and validated with
# @bsv/sdk Spend by the TypeScript suite).
#
# Proves: the preimage of a real terminal spend is accepted, with the state
# unchanged; one that hashes to the given sighash but carries another state,
# sighash type or field is refused; a method with a continuation is refused.
# rubocop:disable RSpec/DescribeClass
RSpec.describe 'F-0227: execute_on_chain_authoritative over a compiled stateful method' do
  # rubocop:enable RSpec/DescribeClass
  revive = lambda do |v|
    case v
    when String then v.match?(/\A-?\d+n\z/) ? v.chomp('n').to_i : v
    when Array then v.map(&revive)
    when Hash then v.transform_values(&revive)
    else v
    end
  end
  doc = JSON.parse(File.read(File.expand_path('../../../../conformance/sdk-preimage/vectors.json', __dir__)))
  ctor_args = revive.call(doc['constructorArgs'])

  doc['cases'].each do |c|
    it "#{c['method']}: #{c['name']}: #{c['refused'] ? "refused (#{c['refused']})" : 'accepted'}" do
      state = revive.call(c['state'])
      run = lambda do
        Runar::SDK::ANFInterpreter.execute_on_chain_authoritative(
          doc['anf'], c['method'], state, revive.call(c['args']), ctor_args,
          Runar::SDK::OnChainCryptoContext.new(c['sighash'])
        )
      end
      case c['refused']
      when nil then expect(run.call[0]).to eq(state)
      when 'assert' then expect(&run).to raise_error(Runar::SDK::AssertionFailureError, /assert failed/)
      when 'abort' then expect(&run).to raise_error(RuntimeError, /abort/)
      when 'state'
        expect(&run).to raise_error(Runar::SDK::OnChainUnverifiableError, /does not carry the state/)
      when 'continuation'
        expect(&run).to raise_error(Runar::SDK::OnChainUnverifiableError, /cannot be rebuilt off-chain/)
      else raise "unknown verdict #{c['refused']}"
      end
    end
  end
end
