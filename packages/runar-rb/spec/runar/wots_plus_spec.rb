# frozen_string_literal: true

require 'spec_helper'
require 'json'

# RFC 8391 WOTS+ against bytes emitted by the RFC reference implementation
# (xmss-reference 171ccbd): tests/vectors/wots-rfc8391/.
RSpec.describe Runar::WOTSPlus do
  vectors = JSON.parse(File.read(File.expand_path('../../../../tests/vectors/wots-rfc8391/xmss-reference-vectors.json', __dir__)))
  let(:ctx) { Object.new.extend(Runar::Builtins) }

  it 'has the five reference vectors' do
    expect(vectors.length).to eq(5)
  end

  vectors.each do |v|
    it "matches the reference byte for byte: #{v['name']}" do
      ots = v['otsAddr'][0, 40]
      lt = v['ltreeAddr'][0, 40]
      expect(described_class.pk_gen_hex(v['skSeed'], v['pubSeed'], ots)).to eq(v['pk'])
      expect(described_class.ltree_hex(v['pk'], v['pubSeed'], lt)).to eq(v['leaf'])
      kp = described_class.keygen(sk_seed_hex: v['skSeed'], pub_seed_hex: v['pubSeed'],
                                  ots_address_hex: ots, ltree_address_hex: lt)
      expect(kp[:pub_key][144, 64]).to eq(v['leaf'])
      expect(described_class.sign(v['msg'], kp)).to eq(v['sig'])
      expect(ctx.verify_wots_plus(v['msg'], v['sig'], kp[:pub_key])).to be true
    end
  end

  random = JSON.parse(File.read(File.expand_path('../../../../tests/vectors/wots-rfc8391/xmss-reference-random-vectors.json', __dir__)))
  it 'matches all 24 random reference vectors byte for byte' do
    expect(random.length).to eq(24)
    random.each do |v|
      ots = v['otsAddr'][0, 40]
      lt = v['ltreeAddr'][0, 40]
      expect(described_class.pk_gen_hex(v['skSeed'], v['pubSeed'], ots)).to eq(v['pk']), v['name']
      kp = described_class.keygen(sk_seed_hex: v['skSeed'], pub_seed_hex: v['pubSeed'],
                                  ots_address_hex: ots, ltree_address_hex: lt)
      expect(kp[:pub_key][144, 64]).to eq(v['leaf']), v['name']
      expect(described_class.sign(v['msg'], kp)).to eq(v['sig']), v['name']
      expect(ctx.verify_wots_plus(v['msg'], v['sig'], kp[:pub_key])).to be(true), v['name']
    end
  end

  it 'refuses non-hex input when signing' do
    kp = described_class.keygen(sk_seed_hex: '07' * 32, pub_seed_hex: '09' * 32,
                                ots_address_hex: '00' * 20, ltree_address_hex: '00' * 20)
    expect { described_class.sign("zz#{'42' * 31}", kp) }.to raise_error(ArgumentError)
  end

  it 'rejects tamper and wrong lengths' do
    kp = described_class.keygen(sk_seed_hex: '07' * 32, pub_seed_hex: '09' * 32,
                                ots_address_hex: '00' * 20, ltree_address_hex: '00' * 20)
    msg = '42' * 32
    sig = described_class.sign(msg, kp)
    pk = kp[:pub_key]
    expect(ctx.verify_wots_plus(msg, sig, pk)).to be true
    bad = sig.dup
    bad[200] = bad[200] == '0' ? '1' : '0'
    expect(ctx.verify_wots_plus(msg, bad, pk)).to be false
    expect(ctx.verify_wots_plus('43' * 32, sig, pk)).to be false
    expect(ctx.verify_wots_plus("#{msg}00", sig, pk)).to be false
    expect(ctx.verify_wots_plus(msg[0, 62], sig, pk)).to be false
    expect(ctx.verify_wots_plus(msg, "#{sig}00", pk)).to be false
    expect(ctx.verify_wots_plus(msg, sig, pk[0, 206])).to be false
  end
end
