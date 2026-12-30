# frozen_string_literal: true

# F-1420: `data[i]` on a ByteString in a contract method is the unsigned value of
# one byte, and raises where the script fails.
#
# A ByteString is a hex String here, so Ruby's own `data[0]` is one hex digit and
# `data[-1]` the last one. The SDK's ANF interpreter, which used to refuse the
# read, is held to the same vectors.
#
# Does not prove: the compiled script, see
# conformance/negatives/f1420-bytestring-index-parity.test.ts.

require 'spec_helper'
require 'runar/sdk'

class F1420Bytes < Runar::StatefulSmartContract
  prop :cells, [Bigint, 2]

  def initialize(cells)
    super(cells)
    @cells = cells
  end

  def at(data, i)
    data[i]
  end

  def at_raw(data)
    data[1 >> 1]
  end

  def nested(data)
    data[@cells[0]]
  end

  def digits(data)
    [data[0, 2], data[2..3]]
  end

  def store(i, v)
    @cells[i] = v
    @cells[i] += 1
  end
end

class F1420Guard < Runar::SmartContract
  runar_public data: ByteString
  def verify(data)
    assert data[0] < 100
  end
end

RSpec.describe 'F-1420: ByteString index in a contract method' do
  let(:contract) { F1420Bytes.new([1, 3]) }
  let(:data) { '007f80ff' }

  it 'reads the byte unsigned' do
    expect((0..3).map { |i| contract.at(data, i) }).to eq([0, 127, 128, 255])
    expect(contract.nested(data)).to eq(127)
    interpreted = (0..3).map { |i| Runar::SDK::ANFInterpreter.eval_call('__array_access', [data, i]) }
    expect(interpreted).to eq([0, 127, 128, 255])
  end

  [['007f80ff', 4], ['007f80ff', 5], ['007f80ff', -1], ['007f80ff', 2**32], ['', 0]].each do |bytes, i|
    it "raises for index #{i} of #{bytes.length / 2} bytes" do
      message = "index #{i} is outside a ByteString of #{bytes.length / 2} bytes"
      expect { contract.at(bytes, i) }.to raise_error(message)
      expect { Runar::SDK::ANFInterpreter.eval_call('__array_access', [bytes, i]) }.to raise_error(message)
    end
  end

  it 'refuses a raw number as an index' do
    expect { contract.at_raw(data) }.to raise_error(/non-minimally encoded script number/)
  end

  it 'fails a guard on a high byte' do
    expect { F1420Guard.new.verify('63') }.not_to raise_error
    expect { F1420Guard.new.verify('c8') }.to raise_error(/assert/i)
  end

  it 'keeps the elements of a FixedArray' do
    contract.store(1, 5)
    expect(contract.cells).to eq([1, 6])
  end

  it "keeps Ruby's other forms of String#[]" do
    expect(contract.digits(data)).to eq(%w[00 7f])
  end

  it "keeps Ruby's String#[] outside contract methods" do
    expect(data[1]).to eq('0')
  end
end
