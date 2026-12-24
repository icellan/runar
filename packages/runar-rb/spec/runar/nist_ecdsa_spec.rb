# frozen_string_literal: true

require 'spec_helper'
require 'openssl'

# The message digest these helpers commit to is a WIRE-PROTOCOL fact, not a
# style choice: `Runar::NistECDSA.pNNN_sign` exists to produce signatures that
# the compiled `verifyECDSA_PNNN` Bitcoin Script verifier will accept, and that
# verifier hashes with `OP_SHA256` on BOTH curves.
#
# P-384 normally pairs with SHA-384, and this module used to follow that
# convention -- so it signed SHA-384(msg) while the deployed script verified
# SHA-256(msg). Because `p384_verify` hashed the same wrong way, the Ruby
# example suite agreed with itself and passed; only the chain disagreed. Every
# P-384 signature the Ruby SDK produced was unspendable.
#
# SHA-384 is not available on-chain at all: it is SHA-512-based and 64-bit word
# arithmetic is not expressible in Bitcoin Script (issue #137). So the fix is
# the signer, not the verifier.
#
# These specs pin the digest against a hand-built OpenSSL verification that
# names the digest explicitly, rather than against `pNNN_verify` -- which would
# just reproduce whatever the signer did.
RSpec.describe Runar::NistECDSA do
  # Verify a raw r||s signature against an explicitly-named digest, without
  # going through this module's own verify path.
  def openssl_verify_raw(curve, msg_hex, sig_hex, pk_hex, digest, coord_len)
    group = OpenSSL::PKey::EC::Group.new(curve)
    point = OpenSSL::PKey::EC::Point.new(group, OpenSSL::BN.new(pk_hex, 16))
    asn1 = OpenSSL::ASN1::Sequence([
      OpenSSL::ASN1::Sequence([
        OpenSSL::ASN1::ObjectId('id-ecPublicKey'),
        OpenSSL::ASN1::ObjectId(curve)
      ]),
      OpenSSL::ASN1::BitString(point.to_octet_string(:uncompressed))
    ])
    key = OpenSSL::PKey::EC.new(asn1.to_der)

    sig = [sig_hex].pack('H*')
    r = OpenSSL::BN.new(sig[0, coord_len].unpack1('H*'), 16)
    s = OpenSSL::BN.new(sig[coord_len, coord_len].unpack1('H*'), 16)
    der = OpenSSL::ASN1::Sequence([OpenSSL::ASN1::Integer(r),
                                   OpenSSL::ASN1::Integer(s)]).to_der

    key.verify(digest.new, der, [msg_hex].pack('H*'))
  end

  let(:msg_hex) { '52c3ad6172206d657373616765' } # "Runar message"

  describe 'P-256' do
    let(:kp) { described_class.p256_keygen }
    let(:sig) { described_class.p256_sign(msg_hex, kp[:sk]) }

    it 'signs the SHA-256 digest the on-chain verifier commits to' do
      expect(openssl_verify_raw('prime256v1', msg_hex, sig, kp[:pk_compressed],
                                OpenSSL::Digest::SHA256, 32)).to be(true)
    end

    it 'produces a 64-byte raw r||s signature' do
      expect(sig.length).to eq(128)
    end
  end

  describe 'P-384' do
    let(:kp) { described_class.p384_keygen }
    let(:sig) { described_class.p384_sign(msg_hex, kp[:sk]) }

    it 'signs the SHA-256 digest the on-chain verifier commits to, NOT SHA-384' do
      expect(openssl_verify_raw('secp384r1', msg_hex, sig, kp[:pk_compressed],
                                OpenSSL::Digest::SHA256, 48)).to be(true)
    end

    it 'does not sign a SHA-384 digest' do
      expect(openssl_verify_raw('secp384r1', msg_hex, sig, kp[:pk_compressed],
                                OpenSSL::Digest::SHA384, 48)).to be(false)
    end

    it 'produces a 96-byte raw r||s signature' do
      expect(sig.length).to eq(192)
    end

    it 'round-trips through its own verifier' do
      expect(described_class.p384_verify(msg_hex, sig, kp[:pk_compressed])).to be(true)
    end
  end
  # ---------------------------------------------------------------------------
  # F-0139: strict public-key encoding and explicit message handling.
  #
  # The compiled `verifyECDSA_PNNN` script (decompressPubKey in
  # p256-p384-codegen.ts) and the Go / Python SDK verifiers accept ONLY a SEC1
  # compressed key: exactly 33 (P-256) / 49 (P-384) bytes, prefix 0x02/0x03,
  # x < p. This module used to hand the hex straight to OpenSSL::BN, so it also
  # accepted the 65/97-byte uncompressed (04) and hybrid (06/07) encodings and
  # any number of leading 00 bytes (BN drops them) -- keys the chain refuses.
  # A malformed key made it RAISE (Point::Error / BNError) instead of answering
  # false.
  #
  # Messages: `hex_to_bytes` guessed. A binary-encoded String whose bytes all
  # happened to be ASCII hex digits was hex-DECODED, so `"deadbeef".b` was
  # signed as 0xdeadbeef instead of its eight ASCII bytes; a non-hex text
  # String was silently `pack('H*')`ed into garbage and signed. The rule now:
  # a binary (ASCII-8BIT) String is raw bytes, always; any other String must be
  # strict even-length hex; the `*_hex` entries take hex regardless of the
  # String's encoding (that is the path contract ByteStrings use).
  #
  # Proves: the encodings above are refused (false, never a raise) on both
  # curves; raw ASCII-hex-digit bytes are what gets hashed, checked against a
  # digest-explicit OpenSSL sign/verify in BOTH directions, not against this
  # module's own other half. Does NOT prove: r/s range or low-S behaviour
  # (deliberately untouched -- AG-BUG-031 is a pending decision), or anything
  # about the compiled script itself.
  # ---------------------------------------------------------------------------
  def spki_key(curve, point)
    OpenSSL::PKey::EC.new(OpenSSL::ASN1::Sequence([
      OpenSSL::ASN1::Sequence([OpenSSL::ASN1::ObjectId('id-ecPublicKey'),
                               OpenSSL::ASN1::ObjectId(curve)]),
      OpenSSL::ASN1::BitString(point.to_octet_string(:uncompressed))
    ]).to_der)
  end

  def raw_to_der(sig_hex, coord_len)
    sig = [sig_hex].pack('H*')
    OpenSSL::ASN1::Sequence([
      OpenSSL::ASN1::Integer(OpenSSL::BN.new(sig[0, coord_len], 2)),
      OpenSSL::ASN1::Integer(OpenSSL::BN.new(sig[coord_len, coord_len], 2))
    ]).to_der
  end

  def der_to_raw_hex(der, coord_len)
    seq = OpenSSL::ASN1.decode(der)
    seq.value.map { |i| i.value.to_i.to_s(16).rjust(coord_len * 2, '0') }.join
  end

  [
    ['P-256', 'prime256v1', :p256, 32,
     'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff'],
    ['P-384', 'secp384r1', :p384, 48,
     'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe' \
     'ffffffff0000000000000000ffffffff']
  ].each do |label, curve, c, coord_len, p_hex|
    describe "#{label} strict compressed public keys (F-0139)" do
      let(:kp) { described_class.public_send("#{c}_keygen") }
      let(:sig) { described_class.public_send("#{c}_sign", msg_hex, kp[:sk]) }
      let(:point) do
        group = OpenSSL::PKey::EC::Group.new(curve)
        OpenSSL::PKey::EC::Point.new(group, [kp[:pk_compressed]].pack('H*'))
      end
      let(:x_hex) { kp[:pk_compressed][2..] }

      def verify(c, msg, sig, pk)
        described_class.public_send("#{c}_verify", msg, sig, pk)
      end

      it 'accepts the honest compressed key' do
        expect(verify(c, msg_hex, sig, kp[:pk_compressed])).to be(true)
      end

      # RED at HEAD: these four returned true.
      it 'refuses the uncompressed (04) encoding of the same key' do
        unc = point.to_octet_string(:uncompressed).unpack1('H*')
        expect(unc.length).to eq((2 * coord_len + 1) * 2)
        expect(verify(c, msg_hex, sig, unc)).to be(false)
      end

      it 'refuses the hybrid (06/07) encoding of the same key' do
        hyb = point.to_octet_string(:hybrid).unpack1('H*')
        expect(%w[06 07]).to include(hyb[0, 2])
        expect(verify(c, msg_hex, sig, hyb)).to be(false)
      end

      it 'refuses the compressed key with one leading 00 byte' do
        expect(verify(c, msg_hex, sig, "00#{kp[:pk_compressed]}")).to be(false)
      end

      it 'refuses the compressed key with two leading 00 bytes' do
        expect(verify(c, msg_hex, sig, "0000#{kp[:pk_compressed]}")).to be(false)
      end

      # RED at HEAD: these raised OpenSSL::PKey::EC::Point::Error / BNError
      # instead of answering false.
      {
        'wrong-parity hybrid' => ->(pt, _x, _pk) {
          h = pt.to_octet_string(:hybrid).unpack1('H*')
          (h[0, 2] == '06' ? '07' : '06') + h[2..]
        },
        '00 prefix'   => ->(_pt, x, _pk) { "00#{x}" },
        '04 prefix on a 33/49-byte key' => ->(_pt, x, _pk) { "04#{x}" },
        '05 prefix'   => ->(_pt, x, _pk) { "05#{x}" },
        '06 prefix on a 33/49-byte key' => ->(_pt, x, _pk) { "06#{x}" },
        '08 prefix'   => ->(_pt, x, _pk) { "08#{x}" },
        'one byte short' => ->(_pt, _x, pk) { pk[0..-3] },
        'one byte long'  => ->(_pt, _x, pk) { "#{pk}00" },
        'empty'          => ->(_pt, _x, _pk) { '' },
        'odd-length hex' => ->(_pt, _x, pk) { "#{pk}0" },
        'non-hex text'   => ->(_pt, x, _pk) { "zz#{x}" }
      }.each do |name, build|
        it "returns false (does not raise) for a #{name} key" do
          pk = build.call(point, x_hex, kp[:pk_compressed])
          expect { verify(c, msg_hex, sig, pk) }.not_to raise_error
          expect(verify(c, msg_hex, sig, pk)).to be(false)
        end
      end

      it 'returns false for x == p (non-canonical x)' do
        expect(verify(c, msg_hex, sig, "02#{p_hex}")).to be(false)
      end
    end

    describe "#{label} message bytes are never guessed (F-0139)" do
      let(:kp) { described_class.public_send("#{c}_keygen") }
      let(:pt) do
        group = OpenSSL::PKey::EC::Group.new(curve)
        OpenSSL::PKey::EC::Point.new(group, [kp[:pk_compressed]].pack('H*'))
      end
      let(:ossl) { spki_key(curve, pt) }
      # Eight raw bytes that happen to all be ASCII hex digits.
      let(:raw_msg) { 'deadbeef'.b }
      let(:decoded) { "\xde\xad\xbe\xef".b }

      # RED at HEAD: the signature was over 0xdeadbeef.
      it 'signs a binary String as its raw bytes (checked by OpenSSL)' do
        sig = described_class.public_send("#{c}_sign", raw_msg, kp[:sk])
        der = raw_to_der(sig, coord_len)
        expect(ossl.verify('SHA256', der, 'deadbeef'.b)).to be(true)
        expect(ossl.verify('SHA256', der, decoded)).to be(false)
      end

      it 'verifies an OpenSSL signature over the raw bytes, not the decoded ones' do
        priv = OpenSSL::PKey::EC.generate(curve)
        pk_hex = priv.public_key.to_octet_string(:compressed).unpack1('H*')
        over_raw = der_to_raw_hex(priv.sign('SHA256', 'deadbeef'.b), coord_len)
        over_decoded = der_to_raw_hex(priv.sign('SHA256', decoded), coord_len)
        expect(described_class.public_send("#{c}_verify", raw_msg, over_raw, pk_hex)).to be(true)
        expect(described_class.public_send("#{c}_verify", raw_msg, over_decoded, pk_hex)).to be(false)
      end

      it 'still treats a text hex String as hex (the documented API)' do
        sig = described_class.public_send("#{c}_sign", 'deadbeef', kp[:sk])
        expect(ossl.verify('SHA256', raw_to_der(sig, coord_len), decoded)).to be(true)
      end

      it '*_hex decodes hex even when the String is binary-encoded' do
        sig = described_class.public_send("#{c}_sign_hex", 'deadbeef'.b, kp[:sk])
        expect(ossl.verify('SHA256', raw_to_der(sig, coord_len), decoded)).to be(true)
        expect(described_class.public_send("#{c}_verify_hex", 'deadbeef'.b, sig,
                                           kp[:pk_compressed])).to be(true)
      end

      # RED at HEAD: 'hello' was pack('H*')ed into unrelated bytes and signed.
      it 'refuses to sign a text String that is not strict hex' do
        expect { described_class.public_send("#{c}_sign", 'hello', kp[:sk]) }
          .to raise_error(ArgumentError)
        expect { described_class.public_send("#{c}_sign", 'abc', kp[:sk]) }
          .to raise_error(ArgumentError)
      end

      it 'answers false when verifying against a text String that is not strict hex' do
        sig = described_class.public_send("#{c}_sign", '00', kp[:sk])
        expect(described_class.public_send("#{c}_verify", 'hello', sig, kp[:pk_compressed])).to be(false)
      end

      it 'signs binary messages (32 non-hex bytes, all 256 byte values) as raw bytes' do
        [OpenSSL::Digest::SHA256.digest('x'), (0..255).to_a.pack('C*')].each do |m|
          sig = described_class.public_send("#{c}_sign", m, kp[:sk])
          expect(ossl.verify('SHA256', raw_to_der(sig, coord_len), m)).to be(true)
          expect(described_class.public_send("#{c}_verify", m, sig, kp[:pk_compressed])).to be(true)
        end
      end

      it 'signs and verifies the empty message' do
        sig = described_class.public_send("#{c}_sign", '', kp[:sk])
        expect(ossl.verify('SHA256', raw_to_der(sig, coord_len), '')).to be(true)
        expect(described_class.public_send("#{c}_verify", ''.b, sig, kp[:pk_compressed])).to be(true)
      end
    end
  end
end
