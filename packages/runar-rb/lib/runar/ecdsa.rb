# frozen_string_literal: true

require 'digest'
require 'openssl'
require_relative 'ec_primitives'

# Real ECDSA signing and verification for Runar contract testing.
#
# Uses the pure-Ruby secp256k1 implementation from Runar::ECPrimitives to
# perform real ECDSA operations. Signing uses RFC 6979 deterministic k for
# reproducibility across all four compiler runtimes (TS, Go, Rust, Python).
#
# TEST_MESSAGE is the UTF-8 encoding of "runar-test-message-v1" (21 bytes).
# The ECDSA digest is SHA256(TEST_MESSAGE):
#   ee5e6c74a298854942a9eadd789f2812b38936691230134ad50b884cc1f119fa
module Runar
  # Real secp256k1 ECDSA signing and verification.
  # See the module-level file comment for full documentation.
  # rubocop:disable Metrics/ModuleLength
  module ECDSA
    include ECPrimitives

    # secp256k1 constants — re-exported for convenience.
    CURVE_P  = ECPrimitives::SECP256K1_P
    CURVE_N  = ECPrimitives::SECP256K1_N
    CURVE_GX = ECPrimitives::SECP256K1_GX
    CURVE_GY = ECPrimitives::SECP256K1_GY

    # The canonical test message shared across all Runar SDKs.
    TEST_MESSAGE        = 'runar-test-message-v1'
    TEST_MESSAGE_DIGEST = Digest::SHA256.digest(TEST_MESSAGE)

    module_function

    # ---------------------------------------------------------------------------
    # Public API helpers
    # ---------------------------------------------------------------------------

    # Sign the fixed TEST_MESSAGE with a private key.
    #
    # Returns a hex-encoded DER ECDSA signature. The result is deterministic
    # (RFC 6979) and matches the Python/TypeScript SDK output for the same key.
    #
    # @param priv_key_hex [String] 64-character hex private key
    # @return [String] hex-encoded DER signature
    def sign_test_message(priv_key_hex)
      priv_key = priv_key_hex.to_i(16)
      ecdsa_sign(priv_key, TEST_MESSAGE_DIGEST).unpack1('H*')
    end

    # Derive the compressed public key from a private key.
    #
    # @param priv_key_hex [String] 64-character hex private key
    # @return [String] hex-encoded 33-byte compressed public key
    def pub_key_from_priv_key(priv_key_hex)
      priv_key = priv_key_hex.to_i(16)
      # F-0140: a private key, so d*G goes through OpenSSL, not point_mul.
      px, py = secret_generator_mul(priv_key)
      prefix = py.even? ? 0x02 : 0x03
      ([prefix].pack('C') + int_to_32_bytes(px)).unpack1('H*')
    end

    # Verify an ECDSA signature over a message hash.
    #
    # @param msg_hash_hex [String] hex-encoded 32-byte SHA-256 message hash
    # @param sig_der_hex  [String] hex-encoded DER signature (with optional
    #                      trailing sighash byte)
    # @param pubkey_hex   [String] hex-encoded compressed or uncompressed
    #                      public key (33 or 65 bytes)
    # @return [Boolean] true if the signature is valid, false otherwise
    def verify(msg_hash_hex, sig_der_hex, pubkey_hex)
      sig_bytes = [sig_der_hex].pack('H*')
      pk_bytes  = [pubkey_hex].pack('H*')
      msg_hash  = [msg_hash_hex].pack('H*')

      ecdsa_verify(sig_bytes, pk_bytes, msg_hash)
    end

    # Parse a DER-encoded ECDSA signature into [r, s] integers.
    #
    # Also handles a trailing sighash byte (Bitcoin convention): if the actual
    # length exceeds the declared DER length by 1, the last byte is stripped.
    #
    # @param hex [String] hex-encoded DER signature
    # @return [Array(Integer, Integer), nil] [r, s] or nil on parse failure
    def parse_der_signature(hex)
      parse_der_signature_bytes([hex].pack('H*'))
    end

    # Decompress a public key to [x, y] integer coordinates.
    #
    # Handles:
    #   - 33-byte compressed keys (0x02 or 0x03 prefix)
    #   - 65-byte uncompressed keys (0x04 prefix)
    #
    # @param hex [String] hex-encoded public key (33 or 65 bytes)
    # @return [Array(Integer, Integer)] [x, y] point coordinates
    # @raise [ArgumentError] if the key is malformed or not on the curve
    def decompress_public_key(hex)
      decompress_pubkey_bytes([hex].pack('H*'))
    end

    # ---------------------------------------------------------------------------
    # Internal — byte-level functions (not part of the public hex API)
    # ---------------------------------------------------------------------------

    # Verify an ECDSA signature (binary inputs).
    #
    # Standard ECDSA verification:
    #   1. w  = s^-1 mod n
    #   2. u1 = z * w mod n
    #   3. u2 = r * w mod n
    #   4. (x, y) = u1*G + u2*Q
    #   5. Valid if x mod n == r
    #
    # @param sig_bytes [String] binary DER signature
    # @param pk_bytes  [String] binary public key (33 or 65 bytes)
    # @param msg_hash  [String] binary 32-byte message hash
    # @param low_s     [Boolean] enforce BIP-62's low-S rule (default true).
    #                  Pass false for protocols that are not Bitcoin script —
    #                  the signed envelope accepts high-S like the TS reference.
    # @param sighash_byte [Boolean] accept one trailing sighash type byte
    #                  (default true, the OP_CHECKSIG convention). The signed
    #                  envelope passes false: its signature is bare DER.
    # @return [Boolean]
    # rubocop:disable Metrics/MethodLength, Metrics/AbcSize, Metrics/CyclomaticComplexity
    def ecdsa_verify(sig_bytes, pk_bytes, msg_hash, low_s: true, sighash_byte: true)
      parsed = parse_der_signature_bytes(sig_bytes, sighash_byte: sighash_byte)
      return false if parsed.nil?

      sig_r, sig_s = parsed
      return false if sig_r <= 0 || sig_r >= CURVE_N || sig_s <= 0 || sig_s >= CURVE_N

      # BIP-62 rule 5 / SCRIPT_VERIFY_LOW_S: reject high-S signatures.
      # Bitcoin nodes enforce this on-chain; the signer already normalizes to
      # low-S (see ecdsa_sign), so the verifier must mirror that enforcement.
      half_n = CURVE_N >> 1
      return false if low_s && sig_s > half_n

      qx, qy = decompress_pubkey_bytes(pk_bytes)

      z   = msg_hash.unpack1('H*').to_i(16)
      w   = ECPrimitives.mod_inv(sig_s, CURVE_N)
      u1  = (z * w) % CURVE_N
      u2  = (sig_r * w) % CURVE_N

      pt1   = ECPrimitives.point_mul(u1, [CURVE_GX, CURVE_GY])
      pt2   = ECPrimitives.point_mul(u2, [qx, qy])
      rx_pt = ECPrimitives.point_add(pt1, pt2)

      return false if rx_pt.nil?

      rx_pt[0] % CURVE_N == sig_r
    rescue ArgumentError
      false
    end
    # rubocop:enable Metrics/MethodLength, Metrics/AbcSize, Metrics/CyclomaticComplexity

    # Sign a message hash with a private key integer.
    #
    # @param priv_key [Integer]
    # @param msg_hash [String] binary 32-byte hash
    # @return [String] binary DER-encoded signature
    # rubocop:disable Metrics/MethodLength, Metrics/AbcSize
    #
    # F-0140: the two operations on secrets, R = k*G and k^-1 mod n (and the
    # s = k^-1 (z + r d) mod n arithmetic around it), go through OpenSSL
    # instead of the variable-time pure-Ruby ECPrimitives.point_mul /
    # ECPrimitives.mod_inv, which stay for verification only (public operands).
    # The nonce is still RFC 6979, so the output bytes are unchanged and stay
    # identical to the other tiers. See secret_generator_mul for what is and is
    # not constant-time.
    def ecdsa_sign(priv_key, msg_hash)
      z = msg_hash.unpack1('H*').to_i(16)
      k = rfc6979_k(priv_key, msg_hash)

      rx_pt = secret_generator_mul(k)
      raise 'ECDSA signing failed: R is infinity' if rx_pt.nil?

      sig_r = rx_pt[0] % CURVE_N
      raise 'ECDSA signing failed: r == 0' if sig_r.zero?

      sig_s = secret_sign_s(k, z, sig_r, priv_key)
      raise 'ECDSA signing failed: s == 0' if sig_s.zero?

      # Low-S normalization (BIP 62): if s > n/2, use n - s
      sig_s = CURVE_N - sig_s if sig_s > CURVE_N / 2

      encode_der_signature(sig_r, sig_s)
    end
    # rubocop:enable Metrics/MethodLength, Metrics/AbcSize

    # ---------------------------------------------------------------------------
    # Secret-scalar arithmetic (F-0140)
    # ---------------------------------------------------------------------------

    SECP256K1_GROUP = OpenSSL::PKey::EC::Group.new('secp256k1')
    OSSL_CURVE_N = OpenSSL::BN.new(CURVE_N)

    # k * G for a SECRET scalar k (a private key or an ECDSA nonce), as [x, y].
    #
    # Ruby's Point#mul with a single argument is EC_POINT_mul(group, r, NULL,
    # point, k): one point, one scalar, no generator term. OpenSSL 1.1.1 and
    # later route exactly that shape to ossl_ec_scalar_mul_ladder, its
    # Montgomery ladder with a fixed iteration count and coordinate blinding.
    # The two-argument form (k*P + m*G) would take the variable-time wNAF path,
    # so it is deliberately not used here.
    #
    # Not constant-time around it: k reaches OpenSSL as a Ruby Integer and the
    # result comes back as one; Integer <-> BN conversion is variable-time in
    # the scalar's length. There is no pure-Ruby fallback: if OpenSSL cannot
    # do this, signing fails rather than leaking through point_mul.
    #
    # @param k [Integer] scalar in [1, n-1]
    # @return [Array(Integer, Integer)] affine point
    def secret_generator_mul(k)
      point = SECP256K1_GROUP.generator.mul(secret_bn(k))
      raise 'ECDSA signing failed: k*G is the point at infinity' if point.infinity?

      octets = point.to_bn(:uncompressed).to_s(2).rjust(65, "\x00")
      [octets[1, 32].unpack1('H*').to_i(16), octets[33, 32].unpack1('H*').to_i(16)]
    end

    # s = k^-1 * (z + r*d) mod n with the nonce inverse in OpenSSL.
    #
    # The inverse is Fermat's k^(n-2) mod n (n is prime), the method OpenSSL's
    # own ECDSA signer uses (ossl_ec_group_do_inverse_ord). Its exponent is the
    # public n-2, so the work does not depend on k the way a Euclidean inverse
    # does; BN_mod_inverse stays Euclid with a k-dependent iteration count even
    # on its BN_FLG_CONSTTIME path. When the flag is available (see secret_bn)
    # BN_mod_exp also switches to BN_mod_exp_mont_consttime. The multiply/add
    # are OpenSSL BN ops too; BN_mod_mul and BN_mod_add are not guaranteed
    # constant-time.
    # rubocop:disable Naming/MethodParameterName
    def secret_sign_s(k, z, r, d)
      k_inv = secret_bn(k).mod_exp(OSSL_CURVE_N - 2, OSSL_CURVE_N)
      rd = OpenSSL::BN.new(r).mod_mul(secret_bn(d), OSSL_CURVE_N)
      k_inv.mod_mul(OpenSSL::BN.new(z).mod_add(rd, OSSL_CURVE_N), OSSL_CURVE_N).to_i
    end
    # rubocop:enable Naming/MethodParameterName

    # An OpenSSL::BN for a secret value, flagged BN_FLG_CONSTTIME when the gem
    # can. BN#set_flags and BN::CONSTTIME first appear in openssl gem 3.0.0
    # (the gem's History.md); Ruby 3.0, which this gem supports, bundles
    # openssl gem 2.2.0, so on a stock Ruby 3.0 the flag is skipped. Without
    # it the ladder in secret_generator_mul is unaffected (it sets the flag on
    # its own copies), but BN_mod_exp uses its ordinary Montgomery
    # exponentiation rather than the _consttime variant.
    def secret_bn(value)
      bn = OpenSSL::BN.new(value)
      bn.set_flags(OpenSSL::BN::CONSTTIME) if defined?(OpenSSL::BN::CONSTTIME)
      bn
    end

    # ---------------------------------------------------------------------------
    # DER encoding / decoding
    # ---------------------------------------------------------------------------

    # Parse a binary DER signature into [r, s] integers, or nil on failure.
    #
    # DER format: 0x30 [total_len] 0x02 [r_len] [r_bytes] 0x02 [s_len] [s_bytes]
    #
    # Strict DER, the BIP66 rule a node applies to every OP_CHECKSIG signature
    # (F-242): the SEQUENCE length covers exactly r and s, both INTEGERs are
    # non-empty, non-negative (top bit clear unless behind a 0x00 pad) and
    # minimally encoded, and nothing follows s. Any other encoding of the same
    # (r, s) is refused, so one signature has exactly one byte string.
    #
    # @param sighash_byte [Boolean] accept (and drop) one trailing sighash type
    #   byte after the SEQUENCE, the OP_CHECKSIG convention. Pass false for
    #   bare DER, e.g. a signed envelope.
    # rubocop:disable Metrics/MethodLength, Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity
    def parse_der_signature_bytes(der_bytes, sighash_byte: true)
      bytes = der_bytes.bytes
      return nil if bytes.length < 2

      # Strip trailing sighash byte if present (Bitcoin convention)
      bytes = bytes[0, bytes.length - 1] if sighash_byte && bytes.length == bytes[1] + 3

      n = bytes.length
      return nil if n < 8 || n > 72
      return nil if bytes[0] != 0x30 || bytes[1] != n - 2

      r_len = bytes[3]
      return nil if bytes[2] != 0x02 || r_len.zero? || 5 + r_len >= n

      s_len = bytes[5 + r_len]
      return nil if bytes[4 + r_len] != 0x02 || s_len.zero?
      return nil if r_len + s_len + 6 != n

      r_component = bytes[4, r_len]
      s_component = bytes[6 + r_len, s_len]
      return nil unless canonical_der_integer?(r_component) && canonical_der_integer?(s_component)

      [r_component.pack('C*').unpack1('H*').to_i(16), s_component.pack('C*').unpack1('H*').to_i(16)]
    end
    # rubocop:enable Metrics/MethodLength, Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity

    # Whether +finalize_call+ takes the hex string +sig_hex+: an empty signature
    # (what OP_CHECKSIG needs to push false under NULLFAIL), or strict DER
    # followed by exactly one sighash-type byte. The type itself and a high S are
    # not judged.
    def checksig_format_or_empty?(sig_hex)
      return false unless sig_hex.is_a?(String) && sig_hex.match?(/\A(?:[0-9a-fA-F]{2})*\z/)
      return true if sig_hex.empty?

      !parse_der_signature_bytes([sig_hex[0...-2]].pack('H*'), sighash_byte: false).nil?
    end

    # A DER INTEGER body is canonical for an unsigned value when it is not
    # negative (top bit clear) and carries no superfluous leading 0x00.
    def canonical_der_integer?(component)
      return false if component[0] & 0x80 != 0
      return false if component.length > 1 && component[0].zero? && component[1] & 0x80 == 0

      true
    end

    # Encode r and s integers as a binary DER ECDSA signature.
    #
    # DER format: 0x30 [total_len] 0x02 [r_len] [r_bytes] 0x02 [s_len] [s_bytes]
    # Integer bytes are unsigned big-endian with a leading 0x00 if the high bit
    # is set (to keep them positive in DER's signed-integer encoding).
    #
    # rubocop:disable Naming/MethodParameterName
    def encode_der_signature(r, s)
      r_bytes = int_to_der_bytes(r)
      s_bytes = int_to_der_bytes(s)

      inner = "\x02#{[r_bytes.length].pack('C')}#{r_bytes}\x02#{[s_bytes.length].pack('C')}#{s_bytes}"
      "\x30#{[inner.length].pack('C')}#{inner}"
    end
    # rubocop:enable Naming/MethodParameterName

    # Convert a positive integer to unsigned big-endian DER bytes.
    #
    # Prepends a 0x00 byte if the high bit of the first byte is set, to
    # distinguish positive integers from negatives in DER's signed encoding.
    def int_to_der_bytes(value)
      byte_len = (value.bit_length + 7) / 8
      byte_len = 1 if byte_len.zero?

      bytes = byte_len.times.map { |i| (value >> (8 * (byte_len - 1 - i))) & 0xFF }
      bytes.unshift(0x00) if bytes[0] & 0x80 != 0

      bytes.pack('C*')
    end

    # ---------------------------------------------------------------------------
    # Public key decompression
    # ---------------------------------------------------------------------------

    # Decompress a binary public key to [x, y] integer coordinates.
    #
    # Compressed format (33 bytes): 0x02 or 0x03 prefix + 32-byte x-coordinate.
    # y = sqrt(x^3 + 7) mod p, choosing even/odd based on prefix.
    # Since p ≡ 3 (mod 4), sqrt is y = (x^3 + 7)^((p+1)/4) mod p.
    #
    # Uncompressed format (65 bytes): 0x04 prefix + 32-byte x + 32-byte y.
    #
    def decompress_pubkey_bytes(pk_bytes)
      bytes  = pk_bytes.bytes
      prefix = bytes[0]

      return decompress_uncompressed_pubkey(bytes) if prefix == 0x04

      raise ArgumentError, "Expected 33-byte compressed pubkey, got #{bytes.length}" unless bytes.length == 33
      raise ArgumentError, "Invalid compressed pubkey prefix: 0x#{prefix.to_s(16).rjust(2, '0')}" unless
        [0x02, 0x03].include?(prefix)

      decompress_compressed_pubkey(bytes, prefix)
    end

    # ---------------------------------------------------------------------------
    # RFC 6979 deterministic k generation
    # ---------------------------------------------------------------------------

    # Generate deterministic k per RFC 6979 using HMAC-SHA256.
    #
    # Implements the HMAC-DRBG algorithm from Section 3.2 of RFC 6979.
    # Using the same algorithm as Python/TypeScript ensures signing produces
    # identical signatures across all SDK runtimes.
    #
    # rubocop:disable Metrics/MethodLength, Metrics/AbcSize
    def rfc6979_k(priv_key, msg_hash)
      # Private key as 32-byte big-endian binary string
      priv_bytes = int_to_32_bytes(priv_key)

      # Steps b–c: V = 0x01*32, K = 0x00*32
      v     = "\x01" * 32
      k_mac = "\x00" * 32

      # Steps d–g: two rounds of HMAC-DRBG seeding
      k_mac = hmac_sha256(k_mac, "#{v}\x00#{priv_bytes}#{msg_hash}")
      v     = hmac_sha256(k_mac, v)
      k_mac = hmac_sha256(k_mac, "#{v}\x01#{priv_bytes}#{msg_hash}")
      v     = hmac_sha256(k_mac, v)

      # Step h: generate candidate k values
      loop do
        v         = hmac_sha256(k_mac, v)
        candidate = v.unpack1('H*').to_i(16)

        return candidate if candidate >= 1 && candidate < CURVE_N

        # Retry: update K and V
        k_mac = hmac_sha256(k_mac, "#{v}\x00")
        v     = hmac_sha256(k_mac, v)
      end
    end
    # rubocop:enable Metrics/MethodLength, Metrics/AbcSize

    # ---------------------------------------------------------------------------
    # Low-level helpers
    # ---------------------------------------------------------------------------

    # Compute HMAC-SHA256 of +data+ with +key+.
    #
    # @param key  [String] binary key
    # @param data [String] binary data
    # @return [String] 32-byte binary digest
    def hmac_sha256(key, data)
      OpenSSL::HMAC.digest('sha256', key, data)
    end

    # Encode a non-negative integer as a 32-byte big-endian binary string.
    def int_to_32_bytes(value)
      [value.to_s(16).rjust(64, '0')].pack('H*')
    end

    # ---------------------------------------------------------------------------
    # Private decompress helpers (called only from decompress_pubkey_bytes)
    # ---------------------------------------------------------------------------

    # Handle the 0x04 uncompressed key case.
    def decompress_uncompressed_pubkey(bytes)
      raise ArgumentError, "Expected 65-byte uncompressed pubkey, got #{bytes.length}" unless bytes.length == 65

      x = bytes[1, 32].pack('C*').unpack1('H*').to_i(16)
      y = bytes[33, 32].pack('C*').unpack1('H*').to_i(16)
      # F-0137: a coordinate >= p is not a SEC1 encoding; refuse, never reduce.
      raise ArgumentError, 'Public key coordinate is not less than p' if x >= CURVE_P || y >= CURVE_P
      raise ArgumentError, 'Point not on curve' unless on_curve_secp256k1?(x, y)

      [x, y]
    end

    # Handle the 0x02/0x03 compressed key case.
    # rubocop:disable Metrics/AbcSize
    def decompress_compressed_pubkey(bytes, prefix)
      x    = bytes[1, 32].pack('C*').unpack1('H*').to_i(16)
      # F-0137: x >= p is not a SEC1 encoding; refuse, never reduce mod p.
      raise ArgumentError, 'Public key x coordinate is not less than p' if x >= CURVE_P

      y_sq = (x.pow(3, CURVE_P) + 7) % CURVE_P
      y    = y_sq.pow((CURVE_P + 1) / 4, CURVE_P)

      raise ArgumentError, 'Point not on curve' unless (y * y) % CURVE_P == y_sq

      # Choose the correct parity
      if prefix == 0x02 && y.odd?
        y = CURVE_P - y
      elsif prefix == 0x03 && y.even?
        y = CURVE_P - y
      end

      [x, y]
    end
    # rubocop:enable Metrics/AbcSize

    # Check whether (x, y) lies on the secp256k1 curve (y^2 = x^3 + 7 mod p).
    #
    # rubocop:disable Naming/MethodParameterName
    def on_curve_secp256k1?(x, y)
      (y * y) % CURVE_P == (x.pow(3, CURVE_P) + 7) % CURVE_P
    end
    # rubocop:enable Naming/MethodParameterName
  end
  # rubocop:enable Metrics/ModuleLength
end
