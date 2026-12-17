# frozen_string_literal: true

require 'spec_helper'
require 'json'
require 'runar/sdk'

# F-0247 (AG-BUG-073): canonical_json must refuse ill-formed UTF-8 and emit
# well-formed multi-byte sequences verbatim. The Go and Zig tiers accepted
# overlong and above-U+10FFFF sequences; this pins that the Ruby tier, whose
# String can also hold arbitrary bytes, agrees with the shared vectors in
# conformance/sdk-envelope/canonical-json-utf8-vectors.json.
#
# What this proves: every "reject" vector is refused as a string value and as
# an object key, whether the String is tagged UTF-8 or BINARY, and every
# "accept" vector is emitted verbatim in both positions.
# What it does not prove: the other tiers (Go and Zig carry their own tests).
RSpec.describe 'F-0247 canonical_json UTF-8 well-formedness' do
  vectors_path = File.expand_path('../../../../../conformance/sdk-envelope/canonical-json-utf8-vectors.json', __dir__)
  vectors = JSON.parse(File.read(vectors_path))

  def canon(value)
    Runar::SDK::Envelope.canonical_json(value)
  end

  vectors.fetch('reject').each do |vec|
    [Encoding::UTF_8, Encoding::BINARY].each do |enc|
      it "refuses #{vec['name']} (#{enc})" do
        s = [vec['hex']].pack('H*').force_encoding(enc)
        expect { canon(s) }.to raise_error(StandardError)
        expect { canon({ s => 1 }) }.to raise_error(StandardError)
      end
    end
  end

  vectors.fetch('accept').each do |vec|
    it "keeps #{vec['name']} verbatim" do
      s = [vec['hex']].pack('H*').force_encoding(Encoding::UTF_8)
      expect(canon(s).b).to eq("\"#{s}\"".b)
      expect(canon({ s => 1 }).b).to eq("{\"#{s}\":1}".b)
    end
  end
end
