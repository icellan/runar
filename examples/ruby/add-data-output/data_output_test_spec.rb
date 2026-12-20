# frozen_string_literal: true

require_relative '../spec_helper'
require_relative 'DataOutputTest.runar'

RSpec.describe DataOutputTest do
  it 'increments the counter and emits a data output' do
    c = DataOutputTest.new(0)
    expect { c.publish('68656c6c6f') }.not_to raise_error
    expect(c.count).to eq(1)
    # F-1022: the title claims emission, so read the emitted record: exactly one
    # data output, zero satoshis, the byte-exact payload, and no state/raw output.
    expect(c.data_outputs).to eq([{ satoshis: 0, script_bytes: '68656c6c6f' }])
    expect(c.outputs).to eq([])
    expect(c.raw_outputs).to eq([])
  end
end
