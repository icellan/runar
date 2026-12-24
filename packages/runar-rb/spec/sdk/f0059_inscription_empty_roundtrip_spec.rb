# frozen_string_literal: true

# F-0059: an inscription envelope with empty data or an empty content type
# must parse back.
#
# build_inscription_envelope emits OP_0 (0x00) for an empty field; the reader
# only understood 0x01..0x4e, so parse_inscription_envelope returned nil and
# strip_inscription_envelope left the envelope in the script.
#
# Proves: empty data, empty content type, both empty, and data lengths at each
# push-opcode boundary (1, 75, 76, 255, 256, 65535, 65536 bytes) are found,
# parsed back and stripped, also when embedded between other opcodes.
# Does not prove: 1-byte payloads 0x01..0x10 / 0x81 (F-0060, a separate item);
# the 1-byte case here uses 0xff / 0xab. Builder bytes are unchanged.

require 'spec_helper'
require 'runar/sdk'

RSpec.describe 'F-0059 inscription envelopes with empty fields' do
  ord = Runar::SDK::Ordinals

  def self.round_trip(ord, content_type, data)
    envelope = ord.build_inscription_envelope(content_type, data)
    [envelope, "51#{envelope}52"].each do |script|
      got = ord.parse_inscription_envelope(script)
      raise "nil parse for ct=#{content_type.inspect} len=#{data.length / 2}" if got.nil?
      raise 'content type mismatch' unless got.content_type == content_type
      raise 'data mismatch' unless got.data == data
    end
    stripped = ord.strip_inscription_envelope("51#{envelope}52")
    raise "strip left #{stripped.length} hex chars" unless stripped == '5152'
  end

  it 'round-trips empty data' do
    expect(ord.build_inscription_envelope('text/plain', '')).to eq('0063036f7264510a746578742f706c61696e000068')
    expect { self.class.round_trip(ord, 'text/plain', '') }.not_to raise_error
  end

  it 'round-trips an empty content type' do
    expect(ord.build_inscription_envelope('', '0a0b')).to eq('0063036f726451000002' + '0a0b68')
    expect { self.class.round_trip(ord, '', '0a0b') }.not_to raise_error
  end

  it 'round-trips both empty' do
    expect(ord.build_inscription_envelope('', '')).to eq('0063036f72645100000068')
    expect { self.class.round_trip(ord, '', '') }.not_to raise_error
  end

  [1, 75, 76, 255, 256, 65_535, 65_536].each do |n|
    it "round-trips #{n}-byte data at a push boundary" do
      expect { self.class.round_trip(ord, 'application/octet-stream', 'ff' * n) }.not_to raise_error
      expect { self.class.round_trip(ord, '', 'ab' * n) }.not_to raise_error
    end
  end

  # F-0059 negative: a push opcode that is not two hex digits is not OP_0.
  # 'zz'.to_i(16), '0z'.to_i(16), ' 0'.to_i(16) and '+0'.to_i(16) are all 0.
  # Proves: an envelope whose content-type or data push byte is non-hex is not
  # found or parsed and strip returns the input unchanged. Does not prove:
  # non-hex bytes in PUSHDATA length fields are rejected.
  %w[0063036f726451zz00zz68 0063036f7264510z000068].push(
    '0063036f726451 0000068', '0063036f726451+0000068'
  ).each do |s|
    it "does not parse non-hex push opcode #{s.inspect}" do
      expect(ord.parse_inscription_envelope(s)).to be_nil
      expect(ord.strip_inscription_envelope(s)).to eq(s)
    end
  end
end
