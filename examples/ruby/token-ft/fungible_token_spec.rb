# frozen_string_literal: true

require_relative '../spec_helper'
require_relative 'FungibleTokenExample.runar'

RSpec.describe FungibleToken do
  it 'transfers tokens' do
    c = FungibleToken.new(mock_pub_key, 1000, 0, 'ab' * 16)
    recipient = '03' + '01' * 32
    c.transfer(mock_sig, recipient, 300, 546)
    expect(c.outputs.length).to eq(2)
  end

  it 'fails to transfer more than balance' do
    c = FungibleToken.new(mock_pub_key, 100, 0, 'ab' * 16)
    expect { c.transfer(mock_sig, mock_pub_key, 200, 546) }.to raise_error(RuntimeError)
  end

  it 'sends all tokens' do
    c = FungibleToken.new(mock_pub_key, 1000, 0, 'ab' * 16)
    recipient = '03' + '01' * 32
    c.send(mock_sig, recipient, 546)
    expect(c.outputs.length).to eq(1)
  end

  # F-0848: an honest merge. The preimage extractors in the runtime return fixed
  # values, so these cases stub the three that merge reads with the values of one
  # described transaction. Two independent token UTXOs, each carried as output 0
  # of its own parent: 30 + 0 and 50 + 20.
  # Proves: the shipped Ruby contract emits one continuation with both totals in
  # input order, and stops at the balance guard when other_balance is off by one.
  # Does not prove: signature checks (mocked here) or anything about the script.
  describe 'merge' do
    first = [30, 0]
    second = [50, 20]

    def le64(value)
      [value].pack('q<').unpack1('H*')
    end

    # 204 code bytes, then the 49-byte (owner, balance, merge_balance) tail.
    def body(state)
      "#{'51' * 204}#{mock_pub_key}#{le64(state[0])}#{le64(state[1])}"
    end

    # One empty-script input; output 0 carries OP_NOP OP_CODESEPARATOR + body.
    def parent(state)
      "0100000001#{'00' * 36}00ffffffff01#{le64(1)}fdff0061ab#{body(state)}00000000"
    end

    def outpoint(state)
      "#{hash256(parent(state))}00000000"
    end

    def run_merge(mine, other, mine_first, delta = 0)
      prevouts = mine_first ? outpoint(mine) + outpoint(other) : outpoint(other) + outpoint(mine)
      c = FungibleToken.new(mock_pub_key, mine[0], mine[1], 'ab' * 16)
      allow(c).to receive(:extract_hash_prevouts).and_return(hash256(prevouts))
      allow(c).to receive(:extract_outpoint).and_return(outpoint(mine))
      allow(c).to receive(:extract_script_code).and_return("fdfd00#{body(mine)}")
      c.merge(mock_sig, other.sum + delta, prevouts, parent(other), 546)
      c.outputs
    end

    it 'emits one output with both totals in input order, from either input' do
      want = [{ satoshis: 546, values: [mock_pub_key, 30, 70] }]
      expect(run_merge(first, second, true)).to eq(want)
      expect(run_merge(second, first, false)).to eq(want)
    end

    it 'refuses an other_balance that is off by one at the balance guard' do
      source = File.join(__dir__, 'FungibleTokenExample.runar.rb')
      guard_line = File.readlines(source).index { |l| l.include?('other_primary + other_merge == other_balance') } + 1
      [-1, 1].each do |delta|
        expect { run_merge(first, second, true, delta) }.to raise_error(RuntimeError) { |e|
          raised_at = e.backtrace_locations.find { |l| l.path.end_with?('FungibleTokenExample.runar.rb') }
          expect(raised_at.lineno).to eq(guard_line)
        }
      end
    end
  end
end
