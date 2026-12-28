# frozen_string_literal: true

require 'spec_helper'
require 'json'
require 'runar/sdk'

# F-0061: an outer envelope field with a wrong type is refused.
#
# Test proves: from_h followed by verify_envelope gives the answer in the shared
# vectors and never raises, and so does an envelope built without from_h. Every
# signature is valid for the value a converting SDK would read, so a conversion
# shows as ok.
# Test does not prove: the other SDKs (each replays the same file, except Zig).
RSpec.describe 'F-0061 wrong-typed outer envelope fields' do
  path = File.expand_path('../../../../../conformance/sdk-envelope/outer-type-vectors.json', __dir__)
  file = JSON.parse(File.read(path))

  file.fetch('vectors').each do |v|
    it v['_vector_id'] do
      env = Runar::SDK::Envelope::SignedEnvelope.from_h(JSON.parse(v['wire_text']))
      r = Runar::SDK::Envelope.verify_envelope(envelope: env, now_ms: file['verify_now_ms'])
      expect([r[:ok], r[:reason]]).to eq([v['expect_ok'], v['reason']])
    end
  end

  [Float::NAN, Float::INFINITY, 10**400, '1700000000000', true, nil].each do |n|
    it "an envelope built directly with nonce #{n.inspect[0, 20]}" do
      good = JSON.parse(file['vectors'][0]['wire_text'])
      env = Runar::SDK::Envelope::SignedEnvelope.new(good['payload'], good['sig'], good['pubkey'], n, good['expiresAt'])
      r = Runar::SDK::Envelope.verify_envelope(envelope: env, now_ms: file['verify_now_ms'])
      expect(r[:reason]).to eq('missing-fields')
    end
  end
end
