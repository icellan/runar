# frozen_string_literal: true

require 'json'
require 'pathname'
require 'spec_helper'

# These specs exercise the real SLH-DSA verifier exposed through
# Runar::Builtins#verify_slh_dsa_sha2_*. They start from the observation that
# the mocked implementations returned true for _every_ input, including
# obvious garbage. A real verifier must reject invalid signatures.
#
# Full keygen + sign + verify for the 's' parameter sets of SLH-DSA is slow
# (tens of seconds in pure Ruby). We use the 'f' ('fast') 128-bit variant
# for round-trip tests; the remaining parameter sets get reject-only checks
# which run in milliseconds.

RSpec.describe 'SLH-DSA verification via Runar::Builtins' do
  let(:ctx) { Object.new.extend(Runar::Builtins) }

  ALL_METHODS = %i[
    verify_slh_dsa_sha2_128s verify_slh_dsa_sha2_128f
    verify_slh_dsa_sha2_192s verify_slh_dsa_sha2_192f
    verify_slh_dsa_sha2_256s verify_slh_dsa_sha2_256f
  ].freeze

  describe 'rejection of obviously invalid signatures (was the mock bug)' do
    # Core TDD guard: the mocked impl returned true for every one of these.
    # A real verifier must return false.
    ALL_METHODS.each do |m|
      it "#{m} returns false for short-hex garbage" do
        expect(ctx.send(m, 'a', 'b', 'c')).to be false
      end

      it "#{m} returns false when pk is the wrong length" do
        expect(ctx.send(m, '00' * 32, '00' * 100, '00' * 2)).to be false
      end

      it "#{m} returns false for a signature of plausible but wrong length" do
        # pk of the right length but sig is all zeros
        # e.g. verify_slh_dsa_sha2_128s -> :sha2_128s
        param_key = m.to_s.sub('verify_slh_dsa_', '').to_sym
        params = Runar::SLHDSA::PARAM_SETS[param_key]
        pk_hex = '00' * (2 * params[:n])
        expect(ctx.send(m, '00' * 32, '00' * 10, pk_hex)).to be false
      end
    end
  end

  describe 'round-trip: sign-then-verify using SLH-DSA-SHA2-128f' do
    # This is the fastest parameter set — ~0.5s for a full keygen + sign + verify
    # in pure Ruby. Don't try 's' variants here; they take a minute each.

    let(:params) { Runar::SLHDSA::PARAM_SETS[:sha2_128f] }
    let(:seed_hex) do
      # 3 * n = 48 bytes
      '42' * (3 * params[:n])
    end
    let(:msg_hex) { '68656c6c6f20534c482d445341' } # "hello SLH-DSA"

    it 'accepts a signature it produced' do
      kp = Runar::SLHDSA.keygen(params, seed_hex)
      sig = Runar::SLHDSA.sign(params, msg_hex, kp[:sk])
      expect(ctx.verify_slh_dsa_sha2_128f(msg_hex, sig, kp[:pk])).to be true
    end

    it 'rejects a tampered message' do
      kp = Runar::SLHDSA.keygen(params, seed_hex)
      sig = Runar::SLHDSA.sign(params, msg_hex, kp[:sk])
      # flip the first byte of the message
      tampered_hex = (msg_hex[0, 2].to_i(16) ^ 0xff).to_s(16).rjust(2, '0') + msg_hex[2..]
      expect(ctx.verify_slh_dsa_sha2_128f(tampered_hex, sig, kp[:pk])).to be false
    end

    it 'rejects a signature verified under a different public key' do
      kp1 = Runar::SLHDSA.keygen(params, seed_hex)
      kp2 = Runar::SLHDSA.keygen(params, '01' * (3 * params[:n]))
      sig = Runar::SLHDSA.sign(params, msg_hex, kp1[:sk])
      expect(ctx.verify_slh_dsa_sha2_128f(msg_hex, sig, kp2[:pk])).to be false
    end

    it 'rejects a signature with a flipped byte' do
      kp = Runar::SLHDSA.keygen(params, seed_hex)
      sig = Runar::SLHDSA.sign(params, msg_hex, kp[:sk])
      # Flip the first byte of the signature
      bad_sig = (sig[0, 2].to_i(16) ^ 0xff).to_s(16).rjust(2, '0') + sig[2..]
      expect(ctx.verify_slh_dsa_sha2_128f(msg_hex, bad_sig, kp[:pk])).to be false
    end
  end
end

RSpec.describe Runar::SLHDSA do
  describe '.PARAM_SETS' do
    it 'defines all 6 SHA-2 parameter sets with the expected n values' do
      expect(described_class::PARAM_SETS[:sha2_128s][:n]).to eq(16)
      expect(described_class::PARAM_SETS[:sha2_128f][:n]).to eq(16)
      expect(described_class::PARAM_SETS[:sha2_192s][:n]).to eq(24)
      expect(described_class::PARAM_SETS[:sha2_192f][:n]).to eq(24)
      expect(described_class::PARAM_SETS[:sha2_256s][:n]).to eq(32)
      expect(described_class::PARAM_SETS[:sha2_256f][:n]).to eq(32)
    end

    it 'computes the correct WOTS chain count (len) per FIPS 205' do
      # For w=16, len = 2*n + 3
      expect(described_class::PARAM_SETS[:sha2_128s][:len]).to eq(35)
      expect(described_class::PARAM_SETS[:sha2_192s][:len]).to eq(51)
      expect(described_class::PARAM_SETS[:sha2_256s][:len]).to eq(67)
    end
  end

  describe 'keygen produces correct sizes' do
    it 'sk is 4*n bytes and pk is 2*n bytes' do
      params = described_class::PARAM_SETS[:sha2_128f]
      kp = described_class.keygen(params, '42' * (3 * params[:n]))
      expect(kp[:sk].length).to eq(4 * params[:n] * 2) # hex chars
      expect(kp[:pk].length).to eq(2 * params[:n] * 2) # hex chars
      # pk should be the last 2n bytes of sk
      expect(kp[:pk]).to eq(kp[:sk][2 * params[:n] * 2, 2 * params[:n] * 2])
    end
  end
end

# F-232 / F-240: SLHDSA.verify must accept ONLY a signature of the parameter
# set's exact FIPS 205 length n + k*(1+a)*n + d*(len+h')*n, the same length the
# on-chain verifier enforces with OP_SIZE <len> OP_EQUALVERIFY.
#
# Proves: for SLH-DSA-SHA2-128s (official NIST ACVP vector) and
# SLH-DSA-SHA2-128f (self-signed), the honest signature verifies while the
# same signature with one appended 0x00 byte, 32 appended bytes, or its last
# byte removed is rejected. Before F-232 every length guard was a lower bound,
# so the appended variants verified true.
# Does not prove: anything about the 192/256 parameter sets beyond sharing the
# same guard, nor anything about the on-chain script.
RSpec.describe 'Runar::SLHDSA.verify exact signature length (F-232)' do
  def self.acvp_128s_vector
    here = Pathname.new(__FILE__).realpath
    here.ascend do |dir|
      candidate = dir.join('conformance', 'runtime-vectors', 'slh-dsa-acvp-kat.json')
      next unless candidate.file?

      vecs = JSON.parse(candidate.read)['slh_dsa_acvp']
      return vecs.find { |v| v['param_set'] == 'SLH-DSA-SHA2-128s' }
    end
    raise "could not locate conformance/runtime-vectors/slh-dsa-acvp-kat.json walking up from #{__FILE__}"
  end

  tail32 = (0...32).map { |i| format('%02x', (0xA5 ^ (i * 37)) & 0xff) }.join

  cases = {
    '128s-acvp' => lambda {
      v = acvp_128s_vector
      [Runar::SLHDSA::PARAM_SETS[:sha2_128s], v['message'], v['signature'], v['pk']]
    },
    '128f-self' => lambda {
      params = Runar::SLHDSA::PARAM_SETS[:sha2_128f]
      kp = Runar::SLHDSA.keygen(params, '42' * (3 * params[:n]))
      msg = '46323332' # "F232"
      [params, msg, Runar::SLHDSA.sign(params, msg, kp[:sk]), kp[:pk]]
    }
  }

  cases.each do |label, build|
    context label do
      before(:all) { @params, @msg, @sig, @pk = build.call }

      it 'accepts the honest signature' do
        expect(Runar::SLHDSA.verify(@params, @msg, @sig, @pk)).to be true
      end

      it 'rejects sig || 0x00' do
        expect(Runar::SLHDSA.verify(@params, @msg, "#{@sig}00", @pk)).to be false
      end

      it 'rejects sig || 32 trailing bytes' do
        expect(Runar::SLHDSA.verify(@params, @msg, @sig + tail32, @pk)).to be false
      end

      it 'rejects a signature truncated by one byte' do
        expect(Runar::SLHDSA.verify(@params, @msg, @sig[0...-2], @pk)).to be false
      end
    end
  end
end

# F-0002: SLHDSA.keygen with no seed used to expand the public label
# 'slh-dsa-default-seed-for-keygen' into SK.seed || SK.prf || PK.seed, so
# every caller on every machine got the same keypair and anyone could
# recompute the secret key.
#
# Proves: a seedless key is not the label-derived key (the attacker's
# signature made with that key is rejected) and two seedless keys differ.
# Does not prove: the quality of the entropy source (that rests on
# SecureRandom); exercises sha2_128f only -- the seed path is shared by all
# parameter sets, the others are just slow.
RSpec.describe 'SLH-DSA seedless keygen' do
  let(:params) { Runar::SLHDSA::PARAM_SETS[:sha2_128f] }

  it 'does not return the keypair derived from the public default label' do
    n = params[:n]
    victim = Runar::SLHDSA.keygen(params)

    # Attacker: rebuild the pre-fix default seed from the public label.
    h = Digest::SHA256.digest('slh-dsa-default-seed-for-keygen')
    buf = String.new.b
    while buf.bytesize < 3 * n
      block = Digest::SHA256.digest(h + [buf.bytesize].pack('N'))
      buf << block.byteslice(0, [32, 3 * n - buf.bytesize].min)
    end
    attacker = Runar::SLHDSA.keygen(params, buf.unpack1('H*'))

    msg_hex = '61747461636b6572207370656e6473' # "attacker spends"
    forged = Runar::SLHDSA.sign(params, msg_hex, attacker[:sk])
    expect(Runar::SLHDSA.verify(params, msg_hex, forged, victim[:pk])).to be false
    expect(victim[:sk]).not_to eq(attacker[:sk])
  end

  it 'returns a different keypair on every seedless call' do
    a = Runar::SLHDSA.keygen(params)
    b = Runar::SLHDSA.keygen(params)
    expect(a[:sk]).not_to eq(b[:sk])
    expect(a[:pk]).not_to eq(b[:pk])
  end
end
