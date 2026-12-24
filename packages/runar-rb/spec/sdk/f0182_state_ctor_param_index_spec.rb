# frozen_string_literal: true

require 'spec_helper'
require 'json'
require 'runar/sdk'

# F-0182 (CL-BUG-125): state fields are seeded from
# constructor_args[ctorParamIndex].
#
# stateFields[].index is the declaration position among ALL properties
# (initialized ones included), so it is not a constructor-argument position
# once an initialized property precedes the field; a name match is not one
# either (the parameter may be renamed, `this.count = c`, or cross another
# property, `this.limit = count; this.count = x`). Before the fix this SDK
# matched by name and fell back to index: the renamed contract deployed
# count = 99 for args (1, 99), the crossed one count = 99 for args (99, 1).
#
# The artifacts in spec/fixtures/f0182/ were produced by the Ruby compiler
# (compilers/ruby/bin/runar-compiler-ruby --source <Name>.runar.ts) from the
# sources in packages/runar-go/sdk_f0182_state_ctor_param_index_test.go.
#
# Proves: the Ruby SDK seeds state and the deployed locking script from
# ctorParamIndex for the four reviewer shapes, an initializer overridden by a
# constructor parameter and a FixedArray field preceding the seeded field; it
# refuses a field with neither initialValue nor a valid ctorParamIndex, and
# still restores such an artifact from a UTXO. Does not prove: other SDKs, or
# anything on a node.
#
# rubocop:disable RSpec/DescribeClass
RSpec.describe 'F-0182 state fields seeded from ctorParamIndex' do
  # rubocop:enable RSpec/DescribeClass
  key_a = "02#{'11' * 32}"
  key_b = "03#{'22' * 32}"
  count_one_tail = '6a0100000000000000'

  def raw(name)
    JSON.parse(File.read(File.join(__dir__, '..', 'fixtures', 'f0182', "#{name}.json")))
  end

  def art(name)
    h = raw(name)
    yield h['stateFields'] if block_given?
    Runar::SDK::RunarArtifact.from_hash(h)
  end

  it 'the compiler declares ctorParamIndex from the deploy-time property list' do
    want = {
      'Idx' => { 'count' => [1, 0] },
      'Own' => { 'owner' => [1, 0], 'n' => [3, nil] },
      'Ren' => { 'count' => [1, 0] },
      'Crs' => { 'count' => [1, 1] },
      'Dflt' => { 'count' => [1, 0] },
      'Arr' => { 'slots' => [0, nil], 'count' => [2, 0] }
    }
    want.each do |name, fields|
      got = raw(name)['stateFields'].to_h { |f| [f['name'], [f['index'], f['ctorParamIndex']]] }
      expect(got).to eq(fields), name
    end
  end

  [
    ['Idx', [1, 99], count_one_tail],
    ['Ren', [1, 99], count_one_tail],
    # Crossed: parameter "count" seeds limit, parameter "x" seeds count.
    ['Crs', [99, 1], count_one_tail],
    ['Dflt', [1, 99], count_one_tail],
    # State order: slots[0], slots[1], count.
    ['Arr', [1, 99], "6a#{'00' * 16}0100000000000000"],
    # PubKey state is serialized raw; n = 0 follows it.
    ['Own', [key_a, key_b], "6a#{key_a}0000000000000000"]
  ].each do |name, args, tail|
    it "#{name} #{args.inspect} deploys the right state" do
      c = Runar::SDK::RunarContract.new(art(name), args)
      expect(c.get_locking_script).to end_with(tail)
    end
  end

  it 'refuses a legacy field with neither initialValue nor ctorParamIndex' do
    a = art('Idx') { |f| f[0].delete('ctorParamIndex') }
    expect { Runar::SDK::RunarContract.new(a, [1, 99]) }
      .to raise_error(ArgumentError, /state field 'count' of Idx has neither initialValue nor ctorParamIndex/)
  end

  [-1, 2, 1.5, '0', true].each do |bad|
    it "refuses ctorParamIndex #{bad.inspect}" do
      a = art('Idx') { |f| f[0]['ctorParamIndex'] = bad }
      expect { Runar::SDK::RunarContract.new(a, [1, 99]) }
        .to raise_error(ArgumentError, /not a constructor argument position/)
    end
  end

  it 'refuses a field carrying both initialValue and ctorParamIndex' do
    a = art('Idx') { |f| f[0]['initialValue'] = 0 }
    expect { Runar::SDK::RunarContract.new(a, [1, 99]) }
      .to raise_error(ArgumentError, /carries both initialValue and ctorParamIndex/)
  end

  it 'refuses a FixedArray state field carrying both initialValue and ctorParamIndex' do
    a = art('Arr') { |f| f[0]['ctorParamIndex'] = 0 }
    expect { Runar::SDK::RunarContract.new(a, [1, 99]) }
      .to raise_error(ArgumentError, /state field 'slots' of Arr carries both initialValue and ctorParamIndex/)
  end

  it 'refuses a FixedArray state field with no initialValue' do
    a = art('Arr') { |f| f[0].delete('initialValue') }
    expect { Runar::SDK::RunarContract.new(a, [1, 99]) }
      .to raise_error(ArgumentError, /FixedArray state field 'slots' of Arr has no array initialValue/)
  end

  it 'still restores a legacy artifact from a UTXO' do
    deployed = Runar::SDK::RunarContract.new(art('Idx'), [1, 99]).get_locking_script
    legacy = art('Idx') { |f| f[0].delete('ctorParamIndex') }
    utxo = Runar::SDK::Utxo.new(txid: '00' * 32, output_index: 0, satoshis: 1000, script: deployed)
    expect(Runar::SDK::RunarContract.from_utxo(legacy, utxo).get_state['count']).to eq(1)
  end
end

# The cross-SDK fixtures carry TS-compiled artifacts, whose ABI names the
# constructor parameters from the constructor signature (`c`, `l`; `count`,
# `x`). The Ruby compiler names them after the properties, which hides the
# name-match defect for the renamed and crossed shapes above, so the fixtures
# are replayed here too: the deployed script must equal the golden.
#
# rubocop:disable RSpec/DescribeClass
RSpec.describe 'F-0182 cross-SDK state-index fixtures' do
  # rubocop:enable RSpec/DescribeClass
  sdk_output = File.expand_path('../../../../conformance/sdk-output/tests', __dir__)

  %w[state-index-after-initializer state-index-owner-backup state-index-renamed-param
     state-index-crossed-param].each do |name|
    it "#{name} deploys the golden locking script" do
      d = JSON.parse(File.read(File.join(sdk_output, name, 'input.json')))
      args = d['constructorArgs'].map { |a| a['type'] == 'bigint' ? Integer(a['value']) : a['value'] }
      c = Runar::SDK::RunarContract.new(Runar::SDK::RunarArtifact.from_hash(d['artifact']), args)
      expect(c.get_locking_script).to eq(File.read(File.join(sdk_output, name, 'expected-locking.hex')).strip)
    end
  end
end
