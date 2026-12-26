# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'

# F-0447: a bigint initialValue that is not an integer is refused, never
# partially parsed (String#to_i turned "12x3n" into 12).
#
# Proves: construction refuses such a value (scalar and FixedArray leaf), a
# restore does not seed it, and well-formed values are revived exactly.
# Does not cover deploy or call.
RSpec.describe 'F-0447 bigint initialValue' do
  def artifact(init, type: 'bigint', fixed: false)
    field = { 'name' => 'n', 'type' => type, 'index' => 0, 'initialValue' => init }
    if fixed
      field['fixedArray'] = { 'elementType' => 'bigint', 'length' => 2, 'syntheticNames' => %w[n__0 n__1] }
    end
    Runar::SDK::RunarArtifact.from_hash(
      'contractName' => 'Big', 'script' => '51', 'stateFields' => [field],
      'abi' => { 'constructor' => { 'params' => [] }, 'methods' => [] }
    )
  end

  ['12x3n', 'xn', 'n', '', '+5n', '12nn', '1_000n', " 12n", "12n\n", 1.5, true].each do |init|
    it "refuses #{init.inspect}" do
      expect { Runar::SDK::RunarContract.new(artifact(init), []) }
        .to raise_error(ArgumentError, /state field 'n' of Big has an initialValue that is not an integer/)
      expect(Runar::SDK::RunarContract.new(artifact(init), [], restoring: true).get_state).not_to have_key('n')
    end
  end

  it 'refuses a malformed FixedArray leaf' do
    art = artifact(%w[0n 12x3n], type: 'FixedArray<bigint, 2>', fixed: true)
    expect { Runar::SDK::RunarContract.new(art, []) }.to raise_error(ArgumentError, /is not an integer/)
  end

  it 'revives well-formed values exactly' do
    { '0n' => 0, '-42n' => -42, '18446744073709551616n' => 2**64, '7' => 7, 9_007_199_254_740_993 => 9_007_199_254_740_993 }
      .each do |init, want|
        expect(Runar::SDK::RunarContract.new(artifact(init), []).get_state['n']).to eq(want)
      end
    art = artifact(['9007199254740993n', -5], type: 'FixedArray<bigint, 2>', fixed: true)
    expect(Runar::SDK::RunarContract.new(art, []).get_state['n']).to eq([9_007_199_254_740_993, -5])
  end

  %w[int RabinSig RabinPubKey].each do |type|
    it "applies the bigint rule to #{type}" do
      expect { Runar::SDK::RunarContract.new(artifact('12x3n', type: type), []) }
        .to raise_error(ArgumentError, /is not an integer/)
      art = artifact(%w[0n 12x3n], type: "FixedArray<#{type}, 2>", fixed: true)
      expect { Runar::SDK::RunarContract.new(art, []) }.to raise_error(ArgumentError, /is not an integer/)
      big = artifact('9007199254740993n', type: type)
      expect(Runar::SDK::RunarContract.new(big, []).get_state['n']).to eq(9_007_199_254_740_993)
    end
  end
end
