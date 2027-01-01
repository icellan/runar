# frozen_string_literal: true

require 'spec_helper'

# F-0977: the native intent intrinsics returned an empty value or did nothing, so a
# contract that relies on them passed any native test. They make the assertion of
# the compiled script now, on the witnesses a test sets.
#
# Does not prove: the binding of the outputs to hashOutputs, which needs a
# preimage; the compiled script makes it.
RSpec.describe 'F-0977: intent intrinsics in the native runtime' do
  mocks = %i[mock_prev_output_scripts mock_serialised_outputs mock_locktime mock_sequence]
  around do |example|
    saved = mocks.map { |m| Runar::Builtins.public_send(m) }
    example.run
  ensure
    mocks.zip(saved) { |m, v| Runar::Builtins.public_send(:"#{m}=", v) }
  end

  let(:ctx) { Object.new.extend(Runar::Builtins) }
  let(:script) { '76a988ac' }
  let(:pkh) { '11' * 20 }
  let(:output) { "8813000000000000" + "1976a914#{pkh}88ac" }

  it 'extract_prev_output_script checks the hash of the script' do
    hash = ctx.hash256(script)
    expect { ctx.extract_prev_output_script(2, hash) }.to raise_error(/assertion failed/)
    Runar::Builtins.mock_prev_output_scripts = { 2 => script }
    expect(ctx.extract_prev_output_script(2, hash)).to eq(script)
    expect { ctx.extract_prev_output_script(1, hash) }.to raise_error(/assertion failed/)
    expect { ctx.extract_prev_output_script(2, ctx.hash256("#{script}00")) }.to raise_error(/assertion failed/)

    prefix_hash = ctx.hash256(script[0, 6])
    expect(ctx.extract_prev_output_script(2, prefix_hash, 3)).to eq(script)
    expect { ctx.extract_prev_output_script(2, prefix_hash, 4) }.to raise_error(/assertion failed/)
    expect { ctx.extract_prev_output_script(2, hash, 5) }.to raise_error(ArgumentError)
  end

  it 'require_output_p2pkh checks output 0' do
    expect { ctx.require_output_p2pkh(0, pkh, 5000) }.to raise_error(/assertion failed/)
    [output, "#{output}00"].each do |outputs|
      Runar::Builtins.mock_serialised_outputs = outputs
      ctx.require_output_p2pkh(0, pkh, 5000)
      ctx.requireOutputP2PKH(0, pkh, 5000)
      [[1, pkh, 5000], [0, pkh, 5001], [0, '22' * 20, 5000], [0, pkh[2..], 5000]].each do |args|
        expect { ctx.require_output_p2pkh(*args) }.to raise_error(/assertion failed/)
      end
    end
    Runar::Builtins.mock_serialised_outputs = "00#{output}"
    expect { ctx.require_output_p2pkh(0, pkh, 5000) }.to raise_error(/assertion failed/)
  end

  it 'reads the locktime and the sequence a test sets' do
    expect([ctx.extract_locktime(''), ctx.extract_sequence('')]).to eq([0, 0xFFFFFFFE])
    Runar::Builtins.mock_locktime = 499_999_999
    Runar::Builtins.mock_sequence = 0xFFFFFFFF
    expect(ctx.extract_locktime('')).to eq(499_999_999)
    expect(ctx.current_block_height).to eq(499_999_999)
    expect(ctx.extract_sequence('')).to eq(0xFFFFFFFF)
    Runar::Builtins.mock_locktime = 500_000_000
    expect { ctx.current_block_height }.to raise_error(/assertion failed/)
  end
end
