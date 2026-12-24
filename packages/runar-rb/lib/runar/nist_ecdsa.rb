# frozen_string_literal: true

require 'openssl'

# Real NIST P-256 / P-384 ECDSA signing and verification, used by the
# hybrid P256Wallet / P384Wallet contract examples.
#
# Wraps OpenSSL::PKey::EC with the on-wire formats Runar contracts use:
#   - Public keys are 33-byte (P-256) / 49-byte (P-384) compressed points,
#     hex-encoded.
#   - Signatures are raw r || s concatenations (64 / 96 bytes), hex-encoded —
#     NOT DER. This matches the input shape that the compiled `verifyECDSA_P256`
#     / `verifyECDSA_P384` Bitcoin Script verifier expects on the stack.
#
# The compiled verifier hashes the message with SHA-256 on BOTH curves, so
# this module does too. P-384 conventionally pairs with SHA-384, and this
# module used to follow that convention -- which made every P-384 signature it
# produced UNSPENDABLE, because `p384_verify` hashed the same wrong way and so
# the Ruby example suite agreed with itself while only the chain disagreed.
# SHA-384 is not available on-chain at all: it is SHA-512-based, and 64-bit
# word arithmetic is not expressible in Bitcoin Script (issue #137).
# Pinned by spec/runar/nist_ecdsa_spec.rb against a digest-explicit OpenSSL
# verification, not against this module's own verify path.
#
# Byte inputs (message, signature, public key) are never guessed from their
# content (F-0139). A binary (ASCII-8BIT) String is raw bytes, always. Any
# other String must be strict even-length hex; anything else is refused
# (ArgumentError from sign, false from verify). The `*_hex` entries decode hex
# whatever the String's encoding -- that is the path contract ByteStrings take
# (Runar::Builtins#verify_ecdsa_p256 / #verify_ecdsa_p384).
#
# Public keys are accepted ONLY in the encoding the compiled verifier accepts:
# SEC1 compressed, exactly 33 / 49 bytes, prefix 0x02 / 0x03, x < p. The
# uncompressed (04) and hybrid (06/07) encodings and leading-zero-padded keys
# are refused, and a malformed key answers false rather than raising.
module Runar
  module NistECDSA
    module_function

    # ----- P-256 (prime256v1) -------------------------------------------------

    # Generate a fresh P-256 key pair.
    # @return [Hash] { sk: <hex priv key>, pk_compressed: <33-byte hex> }
    def p256_keygen
      keygen('prime256v1', 32)
    end

    # Sign `msg` with a P-256 private key. A binary (ASCII-8BIT) `msg` is raw
    # bytes; any other String must be strict hex (see the module comment).
    # The verifier hashes with SHA-256, so we sign SHA-256(msg).
    # Returns 64-byte raw r||s as a hex string.
    def p256_sign(msg, sk_hex)
      sign('prime256v1', sk_hex, msg, OpenSSL::Digest::SHA256, 32)
    end

    # Verify a P-256 signature.
    # @param msg [String]      raw bytes if binary-encoded, else strict hex
    #                          (verifier hashes SHA-256)
    # @param sig_hex [String]  hex-encoded 64-byte raw r||s signature
    # @param pk_hex [String]   hex-encoded 33-byte compressed public key
    def p256_verify(msg, sig_hex, pk_hex)
      verify_raw('prime256v1', msg, sig_hex, pk_hex, OpenSSL::Digest::SHA256, 32)
    end

    # Explicit-hex forms: every byte argument is hex-decoded whatever its
    # String encoding.
    def p256_sign_hex(msg_hex, sk_hex)
      p256_sign(strict_hex_to_bytes(msg_hex), sk_hex)
    end

    def p256_verify_hex(msg_hex, sig_hex, pk_hex)
      p256_verify(strict_hex_to_bytes(msg_hex), strict_hex_to_bytes(sig_hex),
                  strict_hex_to_bytes(pk_hex))
    rescue ArgumentError
      false
    end

    # ----- P-384 (secp384r1) --------------------------------------------------

    # Generate a fresh P-384 key pair.
    # @return [Hash] { sk: <hex priv key>, pk_compressed: <49-byte hex> }
    def p384_keygen
      keygen('secp384r1', 48)
    end

    # Sign `msg` with a P-384 private key. The on-chain verifier hashes with
    # SHA-256 (not SHA-384 -- see the module comment), so we sign SHA-256(msg).
    # Returns 96-byte raw r||s as a hex string.
    def p384_sign(msg, sk_hex)
      sign('secp384r1', sk_hex, msg, OpenSSL::Digest::SHA256, 48)
    end

    # Verify a P-384 signature.
    # @param msg [String]      raw bytes if binary-encoded, else strict hex
    #                          (verifier hashes SHA-256)
    # @param sig_hex [String]  hex-encoded 96-byte raw r||s signature
    # @param pk_hex [String]   hex-encoded 49-byte compressed public key
    def p384_verify(msg, sig_hex, pk_hex)
      verify_raw('secp384r1', msg, sig_hex, pk_hex, OpenSSL::Digest::SHA256, 48)
    end

    # Explicit-hex forms: every byte argument is hex-decoded whatever its
    # String encoding.
    def p384_sign_hex(msg_hex, sk_hex)
      p384_sign(strict_hex_to_bytes(msg_hex), sk_hex)
    end

    def p384_verify_hex(msg_hex, sig_hex, pk_hex)
      p384_verify(strict_hex_to_bytes(msg_hex), strict_hex_to_bytes(sig_hex),
                  strict_hex_to_bytes(pk_hex))
    rescue ArgumentError
      false
    end

    # -------------------------------------------------------------------------
    # Internal helpers
    # -------------------------------------------------------------------------

    def keygen(curve_name, coord_len)
      # OpenSSL 3.x makes EC keys immutable; use OpenSSL.generate_key instead
      # of building an empty key and calling generate_key! on it.
      key = OpenSSL::PKey::EC.generate(curve_name)
      sk_int = key.private_key.to_i
      sk_hex = sk_int.to_s(16).rjust(coord_len * 2, '0')
      pub_point = key.public_key
      pk_compressed_bytes = pub_point.to_octet_string(:compressed)
      { sk: sk_hex, pk_compressed: pk_compressed_bytes.unpack1('H*') }
    end

    def sign(curve_name, sk_hex, msg, digest_class, coord_len)
      msg_bytes = hex_to_bytes(msg)
      key = ec_from_priv_hex(curve_name, sk_hex)
      digest = digest_class.new.digest(msg_bytes)
      der = key.dsa_sign_asn1(digest)
      r, s = parse_der_sig(der)
      raw = pad_int(r, coord_len) + pad_int(s, coord_len)
      raw.unpack1('H*')
    end

    def verify_raw(curve_name, msg, sig_hex, pk_hex, digest_class, coord_len)
      msg_bytes = hex_to_bytes(msg)
      sig_bytes = hex_to_bytes(sig_hex)
      return false unless sig_bytes.bytesize == coord_len * 2

      r = bytes_to_int(sig_bytes.byteslice(0, coord_len))
      s = bytes_to_int(sig_bytes.byteslice(coord_len, coord_len))
      der = encode_der_sig(r, s)

      pk = ec_from_compressed_pub(curve_name, hex_to_bytes(pk_hex), coord_len)
      return false if pk.nil?

      digest = digest_class.new.digest(msg_bytes)
      pk.dsa_verify_asn1(digest, der)
    rescue OpenSSL::OpenSSLError, ArgumentError
      false
    end

    # A binary (ASCII-8BIT) String is raw bytes; any other String must be
    # strict hex. Never decided by looking at the bytes (F-0139).
    def hex_to_bytes(s)
      str = s.to_s
      return str if str.encoding == Encoding::ASCII_8BIT

      strict_hex_to_bytes(str)
    end

    # Decode strict even-length hex, whatever the String's encoding.
    def strict_hex_to_bytes(s)
      str = s.to_s
      unless str.length.even? && str.b.match?(/\A[0-9a-fA-F]*\z/)
        raise ArgumentError, 'runar: expected an even-length hex string'
      end

      [str].pack('H*')
    end

    def pad_int(n, length)
      hex = n.to_s(16).rjust(length * 2, '0')
      [hex].pack('H*')
    end

    def bytes_to_int(b)
      b.unpack1('H*').to_i(16)
    end

    def parse_der_sig(der)
      seq = OpenSSL::ASN1.decode(der)
      r = seq.value[0].value.to_i
      s = seq.value[1].value.to_i
      [r, s]
    end

    def encode_der_sig(r, s)
      OpenSSL::ASN1::Sequence.new([
        OpenSSL::ASN1::Integer.new(r),
        OpenSSL::ASN1::Integer.new(s),
      ]).to_der
    end

    def ec_from_priv_hex(curve_name, sk_hex)
      # Build an EC key from the raw private scalar by emitting an ASN.1 SEC1
      # ECPrivateKey structure and feeding it to OpenSSL::PKey.read (works on
      # OpenSSL 3.x where EC keys are immutable).
      group = OpenSSL::PKey::EC::Group.new(curve_name)
      sk_bytes = [sk_hex.rjust(group.degree / 4, '0')].pack('H*')
      sk_bn = OpenSSL::BN.new(sk_hex, 16)
      pub_point = group.generator.mul(sk_bn)

      # SEC1 ECPrivateKey: SEQUENCE { version INT 1, privateKey OCT, [0] OID, [1] BIT STRING pubkey }
      curve_oid = OpenSSL::ASN1::ObjectId.new(curve_name)
      params_tagged = OpenSSL::ASN1::ASN1Data.new([curve_oid], 0, :CONTEXT_SPECIFIC)
      pubkey_bs = OpenSSL::ASN1::BitString.new(pub_point.to_octet_string(:uncompressed))
      pubkey_tagged = OpenSSL::ASN1::ASN1Data.new([pubkey_bs], 1, :CONTEXT_SPECIFIC)
      sec1 = OpenSSL::ASN1::Sequence.new([
        OpenSSL::ASN1::Integer.new(1),
        OpenSSL::ASN1::OctetString.new(sk_bytes),
        params_tagged,
        pubkey_tagged,
      ])
      OpenSSL::PKey.read(sec1.to_der)
    end

    # Only a SEC1 compressed key (coord_len + 1 bytes, prefix 02/03) is
    # accepted, matching decompressPubKey in the compiled verifier; returns nil
    # otherwise. OpenSSL then refuses x >= p and an x with no curve point.
    def ec_from_compressed_pub(curve_name, pk_bytes, coord_len)
      return nil unless pk_bytes.bytesize == coord_len + 1
      return nil unless [0x02, 0x03].include?(pk_bytes.getbyte(0))

      group = OpenSSL::PKey::EC::Group.new(curve_name)
      point = OpenSSL::PKey::EC::Point.new(group, pk_bytes)

      # OpenSSL >= 3: build an EC key by encoding SubjectPublicKeyInfo (SPKI).
      ec_oid = OpenSSL::ASN1::ObjectId.new('id-ecPublicKey')
      curve_oid = OpenSSL::ASN1::ObjectId.new(curve_name)
      spki = OpenSSL::ASN1::Sequence.new([
        OpenSSL::ASN1::Sequence.new([ec_oid, curve_oid]),
        OpenSSL::ASN1::BitString.new(point.to_octet_string(:uncompressed)),
      ])
      OpenSSL::PKey.read(spki.to_der)
    end
  end
end
