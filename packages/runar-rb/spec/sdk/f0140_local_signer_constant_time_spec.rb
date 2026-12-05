# frozen_string_literal: true

require 'spec_helper'
require 'openssl'
require 'runar/sdk'
require 'runar/ecdsa'
require 'runar/ec'

# F-0140 (AG-BUG-042 part 4): LocalSigner computed k*G for the RFC 6979 nonce
# and d*G for the public key with Runar::ECPrimitives.point_mul, a pure-Ruby
# double-and-add whose running time depends on the scalar's bits and length
# (the Minerva class of nonce leak), and inverted the nonce with the
# recursive pure-Ruby extended Euclid in ECPrimitives.mod_inv.
#
# What this spec proves:
#   * Structural: neither LocalSigner.new nor LocalSigner#sign (nor
#     ECDSA.ecdsa_sign) passes ANY scalar to ECPrimitives.point_mul or
#     ECPrimitives.mod_inv. Those routines stay for verification, where every
#     operand is public. The secret scalar multiplications now go through
#     OpenSSL's EC_POINT_mul on a single point, which OpenSSL (1.1.1+) routes to
#     its Montgomery-ladder scalar multiplication; the nonce inverse is
#     Fermat's k^(n-2) mod n via BN#mod_exp, never BN#mod_inverse (Euclid).
#   * Behaviour: signatures are byte-identical to the previous pure-Ruby
#     RFC 6979 signer (recomputed here from public test keys with the old
#     routines), so the cross-tier deterministic vectors (ecdsa_spec
#     ALICE_SIG_HEX, test_keys_spec) and conformance signature bytes cannot
#     move; they are low-S, strict DER, and verify under both the Ruby verifier
#     and OpenSSL's own ECDSA verify.
#
# What this spec does NOT prove:
#   * That anything is constant-time. A timing test is not feasible in CI. The
#     private key and nonce still live in Ruby Integers, RFC 6979 runs in Ruby
#     (HMAC is OpenSSL; the candidate range compare is Ruby), and the
#     Integer <-> OpenSSL::BN conversions and the final low-S compare are
#     variable-time Ruby code, and BN_mod_mul / BN_mod_add are not
#     guaranteed constant-time. Whether OpenSSL routes to its ladder, and
#     whether BN_FLG_CONSTTIME can be set at all (openssl gem >= 3.0.0 only),
#     depends on the linked OpenSSL and the installed gem.
RSpec.describe 'F-0140: LocalSigner keeps secret scalars out of the pure-Ruby EC routines' do
  n = Runar::ECPrimitives::SECP256K1_N
  g = [Runar::ECPrimitives::SECP256K1_GX, Runar::ECPrimitives::SECP256K1_GY]

  # The signer as it was before F-0140, built from the public routines. Used
  # only on public test keys, to pin byte-identical output.
  reference_sign = lambda do |priv, digest|
    z = digest.unpack1('H*').to_i(16)
    k = Runar::ECDSA.rfc6979_k(priv, digest)
    r = Runar::ECPrimitives.point_mul(k, g)[0] % n
    s = (Runar::ECPrimitives.mod_inv(k, n) * (z + r * priv)) % n
    s = n - s if s > n / 2
    Runar::ECDSA.encode_der_signature(r, s)
  end

  reference_pub = lambda do |priv|
    x, y = Runar::ECPrimitives.point_mul(priv, g)
    format('%<p>02x%<x>064x', p: y.even? ? 2 : 3, x: x)
  end

  keys = [
    '0000000000000000000000000000000000000000000000000000000000000001',
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2',
    (n - 1).to_s(16).rjust(64, '0')
  ]
  digests = [
    Runar::ECDSA::TEST_MESSAGE_DIGEST,
    "\x00".b * 32,
    "\xff".b * 32,
    Digest::SHA256.digest('f0140')
  ]

  tx_hex = '0100000001' \
           'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' \
           '00000000' '00' 'ffffffff' '01' '50c3000000000000' '19' \
           '76a914bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb88ac' '00000000'
  subscript = '76a914bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb88ac'

  before { stub_const('Runar::SDK::LocalSigner::BSV_SDK_AVAILABLE', false) }

  describe 'structural: no secret reaches the variable-time pure-Ruby routines' do
    # Both pure-Ruby secp256k1 implementations are watched: Runar::ECPrimitives
    # (used by ECDSA) and Runar::EC (the contract-runtime ec* builtins, whose
    # point_mul / modinv are private singleton methods). A signer that moved its
    # secret arithmetic from one to the other would otherwise pass unnoticed.
    before do
      allow(Runar::ECPrimitives).to receive(:point_mul).and_call_original
      allow(Runar::ECPrimitives).to receive(:mod_inv).and_call_original
      allow(Runar::EC).to receive(:point_mul).and_call_original
      allow(Runar::EC).to receive(:modinv).and_call_original
      allow(Runar::EC).to receive(:ec_mul).and_call_original
      allow(Runar::EC).to receive(:ec_mul_gen).and_call_original
      allow(Runar::ECDSA).to receive(:secret_generator_mul).and_call_original
      allow(Runar::ECDSA).to receive(:secret_sign_s).and_call_original
    end

    def expect_no_pure_ruby_ec
      expect(Runar::ECPrimitives).not_to have_received(:point_mul)
      expect(Runar::ECPrimitives).not_to have_received(:mod_inv)
      expect(Runar::EC).not_to have_received(:point_mul)
      expect(Runar::EC).not_to have_received(:modinv)
      expect(Runar::EC).not_to have_received(:ec_mul)
      expect(Runar::EC).not_to have_received(:ec_mul_gen)
    end

    it 'LocalSigner.new and #sign use the OpenSSL helpers and no pure-Ruby EC routine' do
      keys.each do |key|
        signer = Runar::SDK::LocalSigner.new(key)
        signer.sign(tx_hex, 0, subscript, 50_000)
      end

      expect_no_pure_ruby_ec
      # One d*G per key at construction plus one k*G per signature.
      expect(Runar::ECDSA).to have_received(:secret_generator_mul).exactly(keys.length * 2).times
      expect(Runar::ECDSA).to have_received(:secret_sign_s).exactly(keys.length).times
    end

    it 'ECDSA.ecdsa_sign uses the OpenSSL helpers and no pure-Ruby EC routine' do
      pairs = keys.product(digests)
      pairs.each { |key, digest| Runar::ECDSA.ecdsa_sign(key.to_i(16), digest) }

      expect_no_pure_ruby_ec
      expect(Runar::ECDSA).to have_received(:secret_generator_mul).exactly(pairs.length).times
      expect(Runar::ECDSA).to have_received(:secret_sign_s).exactly(pairs.length).times
    end

    it 'ECDSA.pub_key_from_priv_key uses the OpenSSL helper and no pure-Ruby EC routine' do
      keys.each { |key| Runar::ECDSA.pub_key_from_priv_key(key) }

      expect_no_pure_ruby_ec
      expect(Runar::ECDSA).to have_received(:secret_generator_mul).exactly(keys.length).times
    end

    # BN_mod_inverse is Euclid: its iteration count depends on the operand even
    # on the BN_FLG_CONSTTIME "no-branch" path, and that flag does not exist on
    # openssl gems before 3.0.0. The nonce inverse must be Fermat (k^(n-2) mod n
    # via BN#mod_exp), as in OpenSSL's own ECDSA signer.
    it 'never inverts the nonce with OpenSSL::BN#mod_inverse' do
      expect_any_instance_of(OpenSSL::BN).not_to receive(:mod_inverse)

      keys.product(digests).each { |key, digest| Runar::ECDSA.ecdsa_sign(key.to_i(16), digest) }
      keys.each { |key| Runar::SDK::LocalSigner.new(key).sign(tx_hex, 0, subscript, 50_000) }
    end
  end

  describe 'behaviour: output unchanged and valid' do
    it 'derives the same compressed public key as the pure-Ruby routine' do
      keys.each do |key|
        expect(Runar::SDK::LocalSigner.new(key).get_public_key).to eq(reference_pub.call(key.to_i(16)))
      end
    end

    it 'produces byte-identical RFC 6979 low-S DER signatures that verify in Ruby and OpenSSL' do
      group = OpenSSL::PKey::EC::Group.new('secp256k1')
      keys.product(digests).each do |key, digest|
        priv = key.to_i(16)
        der = Runar::ECDSA.ecdsa_sign(priv, digest)
        expect(der).to eq(reference_sign.call(priv, digest))

        _, s = Runar::ECDSA.parse_der_signature_bytes(der, sighash_byte: false)
        expect(s).to be <= n / 2

        pub = [reference_pub.call(priv)].pack('H*')
        expect(Runar::ECDSA.ecdsa_verify(der, pub, digest, sighash_byte: false)).to be(true)

        point = OpenSSL::PKey::EC::Point.new(group, OpenSSL::BN.new(pub, 2))
        expect(point.on_curve?).to be(true)
        spki = OpenSSL::ASN1::Sequence([
                                         OpenSSL::ASN1::Sequence([
                                                                   OpenSSL::ASN1::ObjectId('id-ecPublicKey'),
                                                                   OpenSSL::ASN1::ObjectId('secp256k1')
                                                                 ]),
                                         OpenSSL::ASN1::BitString(pub)
                                       ])
        ossl_key = OpenSSL::PKey::EC.new(spki.to_der)
        expect(ossl_key.dsa_verify_asn1(digest, der)).to be(true)
      end
    end
  end
end
