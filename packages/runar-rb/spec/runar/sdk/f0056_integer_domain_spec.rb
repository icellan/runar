# frozen_string_literal: true

require 'spec_helper'
require 'json'
require 'runar/sdk'

# F-0056: an integer outside -(2^53-1)..2^53-1 is refused on the envelope wire,
# by canonical_json when it writes and by verify_envelope when it reads.
#
# Test proves: this SDK gives the answer in the shared vectors. Every envelope
# in the file is validly signed, so a missing check shows as ok.
# Test does not prove: the other six SDKs (each replays the same file).
RSpec.describe 'F-0056 integers past 2^53-1 on the envelope wire' do
  path = File.expand_path('../../../../../conformance/sdk-envelope/integer-domain-vectors.json', __dir__)
  vectors = JSON.parse(File.read(path))

  vectors.fetch('canonical_json').each do |v|
    it "canonical_json #{v['_vector_id']}" do
      value = JSON.parse(v['input_text'])
      if v['expect_refused']
        expect { Runar::SDK::Envelope.canonical_json(value) }.to raise_error(ArgumentError, /2\^53/)
      else
        expect(Runar::SDK::Envelope.canonical_json(value)).to eq(v.fetch('expected'))
      end
    end
  end

  it 'canonical_json refuses a very large Integer' do
    [10**21, -(10**30)].each do |n|
      expect { Runar::SDK::Envelope.canonical_json({ 'n' => n }) }.to raise_error(ArgumentError, /2\^53/)
    end
  end

  vectors.fetch('verify').each do |v|
    it "verify_envelope #{v['_vector_id']}" do
      e = v['envelope']
      env = Runar::SDK::Envelope::SignedEnvelope.new(e['payload'], e['sig'], e['pubkey'], e['nonce'], e['expiresAt'])
      r = Runar::SDK::Envelope.verify_envelope(envelope: env, now_ms: vectors['verify_now_ms'])
      expect([r[:ok], r[:reason]]).to eq([v['expect_ok'], v['reason']])
    end
  end
end
