# frozen_string_literal: true

require 'spec_helper'
require 'json'
require 'runar/sdk'

# F-0248: a Ruby Hash can hold "k" and :k, or "é" in two encodings. JSON has
# one key for each pair, so one of the two values was dropped and the rest was
# signed, or the key was written twice.
#
# What this proves: canonical_json and sign_envelope refuse such a Hash at any
# depth, before the signer is called, and a Hash with only Symbol keys or only
# String keys keeps its bytes.
# What it does not prove: the other tiers. Their map types hold string keys
# only, so one map cannot hold two keys with the same JSON form.
RSpec.describe 'F-0248 object keys with the same JSON form' do
  let(:envelope) { Runar::SDK::Envelope }

  {
    'String and Symbol' => { 'amount' => 1, amount: 2 },
    'Symbol and String' => { amount: 2, 'amount' => 1 },
    'equal values' => { 'amount' => 1, amount: 1 },
    'a false value' => { 'active' => false, active: true },
    'two encodings' => { 'é' => 1, 'é'.encode('UTF-16LE') => 2 }
  }.each do |name, value|
    it "canonical_json refuses #{name}, also when nested" do
      [value, { 'data' => value }, [value]].each do |v|
        expect { envelope.canonical_json(v) }.to raise_error(ArgumentError, /duplicate object key/)
      end
    end

    it "sign_envelope refuses #{name} without calling the signer" do
      signer = ->(_digest) { raise 'signer was called' }
      [value, { 'data' => value }].each do |v|
        expect { envelope.sign_envelope(data: v, signer: signer, pubkey: '02', now_ms: 1) }
          .to raise_error(ArgumentError, /duplicate object key/)
      end
    end
  end

  it 'writes Symbol keys and String keys as the same bytes' do
    expect(envelope.canonical_json({ b: 1, a: { c: nil } })).to eq('{"a":{"c":null},"b":1}')
    expect(envelope.canonical_json({ 'b' => 1, a: { 'c' => nil } })).to eq('{"a":{"c":null},"b":1}')
  end

  it 'still refuses a key that is not a String or Symbol' do
    expect { envelope.canonical_json({ 1 => 2 }) }.to raise_error(KeyError)
  end

  [nil, false].each do |key|
    it "refuses the key #{key.inspect}, also when nested" do
      [{ key => 1 }, { 'a' => { key => 1, 'b' => 2 } }, [{ key => 1 }]].each do |v|
        expect { envelope.canonical_json(v) }.to raise_error(KeyError)
      end
    end

    it "sign_envelope refuses a nested key #{key.inspect} without calling the signer" do
      signer = ->(_digest) { raise 'signer was called' }
      expect { envelope.sign_envelope(data: { 'a' => { key => 1 } }, signer: signer, pubkey: '02', now_ms: 1) }
        .to raise_error(KeyError)
    end
  end
end
