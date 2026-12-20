# frozen_string_literal: true

require_relative '../spec_helper'
require_relative 'RawOutputTest.runar'

RSpec.describe RawOutputTest do
  it 'emits a raw output and bumps the counter' do
    c = RawOutputTest.new(0)
    # Standard P2PKH locking script bytes (ZeroAddr: 76a914 + 20 zero bytes + 88ac)
    script = '76a914' + ('00' * 20) + '88ac'
    expect { c.send_to_script(script) }.not_to raise_error
    expect(c.count).to eq(1)
  end

  # F-1025: read the emitted records, separately from the live counter. From
  # count 4 one call must emit exactly one raw output (1000 sat, the caller's
  # bytes) and exactly one state continuation (0 sat, the incremented count 5),
  # and no data output. The Ruby base class keeps raw and state outputs in
  # separate lists, so the relative order of the two kinds is not observable here;
  # order is covered by the Go/Python/Java native tests and the Script-level suite.
  # Proves the Ruby mock's output bookkeeping only, not compiled-Script enforcement.
  it 'records one raw output and one zero-satoshi continuation carrying the new count' do
    c = RawOutputTest.new(4)
    script = '76a914' + ('00' * 20) + '88ac'
    c.send_to_script(script)
    expect(c.count).to eq(5)
    expect(c.raw_outputs).to eq([{ satoshis: 1000, script_bytes: script }])
    expect(c.outputs).to eq([{ satoshis: 0, values: [5] }])
    expect(c.data_outputs).to eq([])
  end
end
