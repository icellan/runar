# frozen_string_literal: true

require 'digest'
require_relative '../ec_primitives'
require_relative 'bip143'

# OP_PUSH_TX helper for checkPreimage contracts.
#
# Computes the BIP-143 sighash preimage and the deterministic k=1 ECDSA
# signature used by the OP_PUSH_TX technique.  Contracts that use
# checkPreimage() receive both the preimage and the signature as push-data
# in their unlocking script; the on-chain script verifies the preimage
# algebraically rather than verifying a standard ECDSA signature.
#
# The k=1 trick: private key d=1 means the public key is the secp256k1
# generator point G.  Using nonce k=1 produces a reproducible (r, s) pair
# from the sighash alone without needing a private key at all.  This is
# deliberately insecure for normal signing; its only valid use is OP_PUSH_TX.
#
# EC arithmetic is delegated to Runar::ECPrimitives.
# Zero external dependencies — uses only Ruby stdlib (Digest::SHA256).

module Runar
  module SDK
    SIGHASH_ALL_FORKID = 0x41

    module_function

    # Compute the BIP-143 sighash preimage for a transaction input.
    #
    # Parses the raw transaction hex, then assembles the ten-field BIP-143
    # preimage for the given input.  Returns the preimage as a lowercase
    # hex string (208 bytes = 416 hex chars for typical transactions).
    #
    # @param tx_hex          [String]  raw transaction hex
    # @param input_index     [Integer] index of the input being signed
    # @param subscript_hex   [String]  hex-encoded subscript (locking script or
    #                                  the portion after OP_CODESEPARATOR)
    # @param satoshis        [Integer] value of the UTXO being spent
    # @param sighash_type    [Integer] sighash type (default: SIGHASH_ALL|FORKID = 0x41)
    # @return [String] BIP-143 preimage as hex
    def compute_preimage(tx_hex, input_index, subscript_hex, satoshis, sighash_type = SIGHASH_ALL_FORKID)
      # F-0328: the bounded parser LocalSigner uses. This module used to carry a
      # second, unbounded copy that failed on truncated or hostile input with
      # TypeError / NoMethodError / RangeError instead of ArgumentError.
      tx = BIP143.parse_raw_tx([tx_hex].pack('H*'))
      subscript = [subscript_hex].pack('H*')

      # F-137: the one shared BIP-143 builder (also used by LocalSigner).
      BIP143.bip143_preimage(tx, input_index, subscript, satoshis, sighash_type).unpack1('H*')
    end

    # Compute the OP_PUSH_TX DER signature for a preimage.
    #
    # Hashes the preimage with double-SHA256, then signs with private key d=1
    # and nonce k=1.  Returns the DER-encoded signature with the sighash byte
    # appended, hex-encoded.
    #
    # @param preimage_hex [String] BIP-143 preimage as hex (from +compute_preimage+)
    # @param sighash_type [Integer] BIP-143 sighash flag appended to the sig (#123)
    # @return [String] DER signature + sighash byte, hex-encoded
    def sign_preimage_k1(preimage_hex, sighash_type = SIGHASH_ALL_FORKID)
      hash = double_sha256(preimage_hex)
      hash_bytes = [hash].pack('H*')

      r, s = ecdsa_sign_k1(hash_bytes)

      # Enforce low-S normalisation.
      half_n = ECPrimitives::SECP256K1_N >> 1
      s = ECPrimitives::SECP256K1_N - s if s > half_n

      der_encode(r, s).unpack1('H*') + format('%02x', sighash_type & 0xff)
    end

    # Compute the OP_PUSH_TX DER signature and BIP-143 preimage for a
    # transaction input.
    #
    # Convenience wrapper combining +compute_preimage+ and +sign_preimage_k1+.
    # When +code_separator_index+ is provided and non-negative, only the portion
    # of the subscript after the OP_CODESEPARATOR byte is used as the scriptCode.
    #
    # @param tx_hex               [String]       raw transaction hex
    # @param input_index          [Integer]      index of the input being signed
    # @param subscript_hex        [String]       hex-encoded locking script
    # @param satoshis             [Integer]      value of the UTXO being spent
    # @param code_separator_index [Integer, nil] byte offset of OP_CODESEPARATOR, or -1/nil
    # @param sighash_type [Integer] BIP-143 sighash type the preimage is built
    #        under (issue #123). Default 0x41 (ALL|FORKID); must match the
    #        method's declared @sighash mode — it drives which preimage fields
    #        get zeroed AND the appended sighash flag byte. A mismatch makes the
    #        on-chain OP_PUSH_TX binding fail to verify.
    # @return [Array(String, String)] [sig_hex, preimage_hex]
    def compute_op_push_tx(tx_hex, input_index, subscript_hex, satoshis, code_separator_index = -1,
                           sighash_type = SIGHASH_ALL_FORKID)
      preimage_hex = compute_op_push_tx_preimage(
        tx_hex, input_index, subscript_hex, satoshis, code_separator_index, sighash_type
      )
      sig_hex = sign_preimage_k1(preimage_hex, sighash_type)
      [sig_hex, preimage_hex]
    end

    # N-253: the BIP-143 preimage hex +compute_op_push_tx+ returns, WITHOUT the
    # k=1 ECDSA signature -- same arguments, same validation, same bytes.
    # Post-BUG-100 the OP_PUSH_TX signature is derived on-chain from the
    # preimage and the unlocking script has no slot for one, so the stateful
    # prepare_call path uses this instead of signing and discarding a signature.
    #
    # @return [String] BIP-143 preimage as hex
    def compute_op_push_tx_preimage(tx_hex, input_index, subscript_hex, satoshis, code_separator_index = -1,
                                    sighash_type = SIGHASH_ALL_FORKID)
      # F-0321: the sighash type must be one byte with the FORKID bit set. A
      # type without FORKID (e.g. 0x01) can never satisfy a BSV node, and a
      # value above 0xff used to be accepted with its appended flag byte masked
      # (0x141 -> 0x41).
      unless sighash_type.is_a?(Integer) && sighash_type.between?(0, 0xff) && (sighash_type & 0x40) != 0
        raise ArgumentError,
              "compute_op_push_tx: sighash type #{sighash_type.inspect} is not a one-byte FORKID type"
      end
      # N-041: the subscript is the locking script of the UTXO being spent
      # (e.g. a provider's contract UTXO). An empty one can never match the
      # script the node executes, so refuse it.
      if subscript_hex.nil? || subscript_hex.empty?
        raise ArgumentError,
              "compute_op_push_tx: refusing to build a preimage for input #{input_index} " \
              'with an empty subscript (scriptCode)'
      end
      # F-0322: -1 (or nil) is the only "no separator" value. get_subscript
      # returns the full script for ANY negative index, so an index below -1
      # used to sign the untrimmed subscript.
      if code_separator_index.is_a?(Integer) && code_separator_index < -1
        raise ArgumentError,
              "compute_op_push_tx: code_separator_index #{code_separator_index} is negative " \
              '(use -1 for no separator)'
      end
      effective_subscript = get_subscript(subscript_hex, code_separator_index)

      # N-155: a code_separator_index pointing at the LAST byte of the
      # subscript passes get_subscript's "past the end" check (trim_pos ==
      # length, not >) but trims effective_subscript down to the empty
      # string -- the same unsignable condition the empty-subscript check
      # above exists to catch, just reached a different way. Refuse it too,
      # with the same message. (get_subscript itself keeps returning '' here
      # -- it is a public, independently-tested low-level slicing helper --
      # this guard lives one level up, where the preimage is actually built.)
      if effective_subscript.empty?
        raise ArgumentError,
              "compute_op_push_tx: refusing to build a preimage for input #{input_index} " \
              'with an empty subscript (scriptCode)'
      end

      # X-0043: an in-range index that is not an OP_CODESEPARATOR trims the
      # subscript at a place the node never does, so the preimage commits to a
      # scriptCode the node never computes. The index must be one of the
      # separators the opcode walk finds (a 0xab inside push data is data).
      if code_separator_index.is_a?(Integer) && code_separator_index >= 0 &&
         !find_codesep_offsets(subscript_hex).include?(code_separator_index)
        raise ArgumentError,
              "compute_op_push_tx: code_separator_index #{code_separator_index} " \
              'is not an OP_CODESEPARATOR in the subscript'
      end
      compute_preimage(tx_hex, input_index, effective_subscript, satoshis, sighash_type)
    end

    # Walk a hex-encoded script and return the byte offsets of every
    # OP_CODESEPARATOR (0xab) that sits at a real opcode boundary (i.e. not
    # inside push-data). Correctly skips all BSV push opcodes (0x01..0x4b,
    # OP_PUSHDATA1/2/4).
    #
    # Used by RunarContract#get_code_sep_index to recover the true on-chain
    # byte offsets, and by compute_op_push_tx_preimage (X-0043) to refuse a
    # code_separator_index that is not one of them.
    def find_codesep_offsets(script_hex)
      out = []
      off = 0
      n = script_hex.length
      byte_at = lambda do |i|
        (script_hex[i, 2] || '').to_i(16)
      end
      while off + 2 <= n
        op = byte_at.call(off)
        byte_pos = off / 2
        if op == 0xAB
          out << byte_pos
          off += 2
        elsif op >= 0x01 && op <= 0x4B
          off += 2 + op * 2
        elsif op == 0x4C
          break if off + 4 > n

          push_len = byte_at.call(off + 2)
          off += 4 + push_len * 2
        elsif op == 0x4D
          break if off + 6 > n

          lo = byte_at.call(off + 2)
          hi = byte_at.call(off + 4)
          push_len = lo | (hi << 8)
          off += 6 + push_len * 2
        elsif op == 0x4E
          break if off + 10 > n

          b0 = byte_at.call(off + 2)
          b1 = byte_at.call(off + 4)
          b2 = byte_at.call(off + 6)
          b3 = byte_at.call(off + 8)
          push_len = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
          off += 10 + push_len * 2
        else
          off += 2
        end
      end
      out
    end

    # Extract the subscript for BIP-143 sighash computation.
    #
    # When +code_separator_index+ is +nil+ or +-1+, the full script is returned.
    # Otherwise everything after the OP_CODESEPARATOR at the given *byte* offset
    # is returned (i.e. bytes from +code_separator_index + 1+ onward).
    #
    # @param script_hex            [String]       hex-encoded locking script
    # @param code_separator_index  [Integer, nil] byte offset of the OP_CODESEPARATOR,
    #                                             or -1 / nil to use the full script
    # @return [String] hex-encoded subscript
    def get_subscript(script_hex, code_separator_index)
      return script_hex if code_separator_index.nil? || code_separator_index.negative?

      # code_separator_index is the byte offset of the OP_CODESEPARATOR opcode
      # itself; the subscript begins at the next byte.
      # R-178: this used to return the UNTRIMMED script, so a fund-moving
      # signature was computed over a wrong scriptCode with no error. There is
      # no correct subscript for a separator offset that is not in the script.
      trim_pos = (code_separator_index + 1) * 2
      if trim_pos > script_hex.length
        raise ArgumentError,
              "get_subscript: code_separator_index #{code_separator_index} is past the " \
              "end of the script (#{script_hex.length / 2} bytes)"
      end

      script_hex[trim_pos..]
    end

    # Double-SHA256 hash (SHA256(SHA256(data))).
    #
    # @param hex [String] hex-encoded input data
    # @return [String] 32-byte digest as lowercase hex
    def double_sha256(hex)
      bytes = [hex].pack('H*')
      Digest::SHA256.hexdigest(Digest::SHA256.digest(bytes))
    end

    # ---------------------------------------------------------------------------
    # Private helpers — OP_PUSH_TX specific signing
    #
    # Single-letter parameter names (r, s, n) are conventional in cryptographic
    # literature.  The cops below are disabled for this section.
    # rubocop:disable Naming/MethodParameterName
    # ---------------------------------------------------------------------------

    # ECDSA sign with private key d=1 and nonce k=1.
    #
    # For OP_PUSH_TX: the generator point G is used as both the nonce point
    # (R = k*G = G) and the public key (Q = d*G = G).  The contract verifies
    # the preimage algebraically rather than checking the signature against a
    # known public key.
    #
    # EC arithmetic is delegated to Runar::ECPrimitives.
    #
    # @param msg_hash [String] 32-byte binary message digest
    # @return [Array(Integer, Integer)] (r, s) signature components
    def ecdsa_sign_k1(msg_hash)
      z = msg_hash.unpack1('H*').to_i(16)
      r = ECPrimitives::SECP256K1_GX % ECPrimitives::SECP256K1_N
      # s = k⁻¹ × (z + r×d) mod N; d=1, k=1 → k⁻¹=1
      s = (z + r) % ECPrimitives::SECP256K1_N
      [r, s]
    end
    private_class_method :ecdsa_sign_k1

    # DER-encode an ECDSA (r, s) pair.
    #
    # @param r [Integer]
    # @param s [Integer]
    # @return [String] binary DER-encoded signature
    def der_encode(r, s)
      r_bytes = int_to_der_bytes(r)
      s_bytes = int_to_der_bytes(s)
      payload = "\x02".b + [r_bytes.bytesize].pack('C') + r_bytes +
                "\x02".b + [s_bytes.bytesize].pack('C') + s_bytes
      "\x30".b + [payload.bytesize].pack('C') + payload
    end
    private_class_method :der_encode

    # Encode a positive integer as a DER INTEGER value (big-endian, minimal,
    # with a leading 0x00 byte added when the high bit is set).
    def int_to_der_bytes(n)
      byte_len = (n.bit_length + 7) / 8
      b = [format('%0*x', byte_len * 2, n)].pack('H*')
      b = "\x00".b + b if b.getbyte(0) & 0x80 != 0
      b
    end
    private_class_method :int_to_der_bytes

    # rubocop:enable Naming/MethodParameterName

    # Parse a raw binary transaction. F-0328: this used to be a second,
    # unbounded parser; it now delegates to the bounded BIP143.parse_raw_tx
    # (same Hash shape), which raises ArgumentError on short input.
    #
    # @param data [String] binary transaction bytes
    # @return [Hash] {version:, inputs: [...], outputs: [...], locktime:}
    def parse_raw_tx(data)
      BIP143.parse_raw_tx(data)
    end
    private_class_method :parse_raw_tx
  end
end
