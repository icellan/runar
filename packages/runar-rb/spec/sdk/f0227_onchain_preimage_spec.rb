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
# sighash type, field or script is refused, and so is any preimage without the
# artifact; a method with a continuation is refused.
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

  [doc, doc['stateless'], doc['asm']].each do |program|
    ctor_args = revive.call(program['constructorArgs'])

    program['cases'].each do |c|
      it "#{c['method']}: #{c['name']}: #{c['refused'] ? "refused (#{c['refused']})" : 'accepted'}" do
        state = revive.call(c['state'])
        artifact = Runar::SDK::RunarArtifact.from_hash(program['artifact'].merge(c.slice('scriptCodeParams')))
        run = lambda do |with = artifact|
          Runar::SDK::ANFInterpreter.execute_on_chain_authoritative(
            program['anf'], c['method'], state, revive.call(c['args']), ctor_args,
            Runar::SDK::OnChainCryptoContext.new(c['sighash'], artifact: with)
          )
        end
        unverifiable = Runar::SDK::OnChainUnverifiableError
        case c['refused']
        when nil
          expect(run.call[0]).to eq(state)
          expect { run.call(nil) }.to raise_error(unverifiable, /the artifact is needed/)
        when 'assert' then expect { run.call }.to raise_error(Runar::SDK::AssertionFailureError, /assert failed/)
        when 'abort' then expect { run.call }.to raise_error(RuntimeError, /abort/)
        when 'state' then expect { run.call }.to raise_error(unverifiable, /does not carry the state/)
        when 'continuation' then expect { run.call }.to raise_error(unverifiable, /cannot be rebuilt off-chain/)
        when 'script' then expect { run.call }.to raise_error(unverifiable, /is not the script of this contract/)
        when 'build' then expect { run.call }.to raise_error(unverifiable, /script cannot be built/)
        when 'argument' then expect { run.call }.to raise_error(unverifiable, /is not a SigHashPreimage argument of the method/)
        when 'recompile' then expect { run.call }.to raise_error(unverifiable, /compile the contract again with a current compiler/)
        when 'digest' then expect { run.call }.to raise_error(unverifiable, /covers another digest than the supplied sighash/)
        when 'version' then expect { run.call }.to raise_error(unverifiable, /needs a transaction with nVersion greater than 1/)
        when 'asm' then expect { run.call }.to raise_error(unverifiable, /asm\(\) span of the method cannot be checked off-chain/)
        else raise "unknown verdict #{c['refused']}"
        end
      end
    end
  end
end
