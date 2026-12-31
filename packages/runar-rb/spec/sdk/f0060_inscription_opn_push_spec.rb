# frozen_string_literal: true

# F-0060: a 1-byte inscription field is built as `01 <byte>` in all seven SDKs
# and read back in that form and as OP_1..OP_16 / OP_1NEGATE.
#
# The Go, Java and Zig builders used to write a 1-byte value in
# {0x01..0x10, 0x81} with the MINIMALDATA opcode (0x51..0x60 / 0x4f).
# Envelopes with that form stay readable.
#
# Proves: for each of the 17 values, an envelope whose data field or content
# type field is the OP_N opcode parses to exactly what the direct-push form
# parses to and is stripped cleanly; OP_RESERVED (0x50) and OP_NOP (0x61) are
# still not pushes; every 1-byte value 0x00..0xff this tier builds
# round-trips; the builder writes `01 <byte>` for each of the 17 values. Does
# not prove: the other six SDKs (each asserts the same bytes). from_utxo is not
# exercised here (it keeps the chain script verbatim and calls the same
# parser; the TS and Go tests cover that path).

require 'spec_helper'
require 'runar/sdk'

RSpec.describe 'F-0060 inscription fields pushed as OP_1..OP_16 / OP_1NEGATE' do
  ord = Runar::SDK::Ordinals
  head = '0063036f726451' # OP_FALSE OP_IF PUSH3 "ord" OP_1
  ct = '0a746578742f706c61696e' # PUSH10 "text/plain"
  payload = '026869' # PUSH2 "hi"
  opn = (1..16).map { |n| [format('%02x', 0x50 + n), format('%02x', n)] } + [%w[4f 81]]

  opn.each do |op, b|
    it "data field #{op} == push #{b}" do
      opn_script = "#{head}#{ct}00#{op}68"
      direct = "#{head}#{ct}0001#{b}68"
      [direct, opn_script].each do |s|
        got = ord.parse_inscription_envelope(s)
        expect(got).not_to be_nil
        expect([got.content_type, got.data]).to eq(['text/plain', b])
      end
      expect(ord.strip_inscription_envelope("51#{opn_script}52")).to eq('5152')
    end

    it "content-type field #{op} == push #{b}" do
      opn_script = "#{head}#{op}00#{payload}68"
      want = ord.parse_inscription_envelope("#{head}01#{b}00#{payload}68")
      expect(want).not_to be_nil
      got = ord.parse_inscription_envelope(opn_script)
      expect(got).not_to be_nil
      expect([got.content_type.b, got.data]).to eq([want.content_type.b, want.data])
      expect(ord.strip_inscription_envelope("51#{opn_script}52")).to eq('5152')
    end
  end

  %w[50 61].each do |op|
    it "#{op} is not a push" do
      ["#{head}#{ct}00#{op}68", "#{head}#{op}00#{payload}68"].each do |s|
        expect(ord.parse_inscription_envelope(s)).to be_nil
        expect(ord.strip_inscription_envelope(s)).to eq(s)
      end
    end
  end

  it 'every 1-byte value this tier builds round-trips' do
    (0..255).each do |i|
      b = format('%02x', i)
      got = ord.parse_inscription_envelope(ord.build_inscription_envelope('text/plain', b))
      expect(got).not_to be_nil
      expect([got.content_type, got.data]).to eq(['text/plain', b])
    end
  end

  opn.each do |_op, b|
    it "the builder writes 01 #{b}" do
      expect(ord.build_inscription_envelope('text/plain', b)).to eq("#{head}#{ct}0001#{b}68")
      next if b == '81' # not a UTF-8 string, so not a content type

      expect(ord.build_inscription_envelope(b.to_i(16).chr, '6869')).to eq("#{head}01#{b}00#{payload}68")
    end
  end
end
