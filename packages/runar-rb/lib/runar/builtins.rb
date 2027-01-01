# frozen_string_literal: true

# Runar built-in functions.
#
# Real ECDSA and Rabin verification for check_sig, check_multi_sig, and
# verify_rabin_sig. Real hash functions use Ruby's Digest stdlib (no external
# dependencies). All byte data is represented as hex-encoded strings.

require 'digest'
require_relative 'ecdsa'
require_relative 'script_ops'
require_relative 'rabin_sig'
require_relative 'wots'
require_relative 'slh_dsa'
require_relative 'nist_ecdsa'

module Runar
  module Builtins
    # The fixed test message digest shared across all Runar SDKs.
    # SHA256("runar-test-message-v1") — matches Python TEST_MESSAGE_DIGEST.
    TEST_MESSAGE_DIGEST = Digest::SHA256.hexdigest('runar-test-message-v1').freeze

    # -- Assertion -------------------------------------------------------------

    # Runar assertion. Raises RuntimeError if condition is falsey.
    def assert(condition)
      raise 'runar: assertion failed' unless condition
    end

    # -- Real ECDSA Verification -----------------------------------------------

    # Verify an ECDSA signature over the fixed TEST_MESSAGE_DIGEST.
    # Both sig and pk are hex-encoded strings.
    def check_sig(sig, pk)
      Runar::ECDSA.verify(TEST_MESSAGE_DIGEST, sig, pk)
    end

    # Verify multiple ECDSA signatures (Bitcoin-style ordered multi-sig).
    # Each signature must verify against the next unused public key in order.
    # Both sigs and pks are arrays of hex-encoded strings.
    def check_multi_sig(sigs, pks)
      return false if sigs.length > pks.length

      pk_idx = 0
      sigs.each do |sig|
        matched = false
        while pk_idx < pks.length
          if check_sig(sig, pks[pk_idx])
            pk_idx += 1
            matched = true
            break
          end
          pk_idx += 1
        end
        return false unless matched
      end
      true
    end

    def check_preimage(_preimage)
      true
    end

    # Verify a Rabin signature.
    # All parameters are hex-encoded strings. sig, padding, and pk are
    # interpreted as unsigned little-endian integers.
    def verify_rabin_sig(msg, sig, padding, pk)
      Runar::RabinSig.rabin_verify(msg, sig, padding, pk)
    end

    # Real WOTS+ signature verification using SHA-256 hash chains.
    # All parameters are hex-encoded strings.
    def verify_wots(msg, sig, pubkey)
      Runar::WOTS.verify(msg, sig, pubkey)
    end

    # Real RFC 8391 WOTS+ verification against an XMSS leaf (verifyWOTSPlus).
    # msg is the 32-byte digest, pubkey the 104-byte public key; hex strings.
    def verify_wots_plus(msg, sig, pubkey)
      Runar::WOTSPlus.verify(msg, sig, pubkey)
    end

    # Real SLH-DSA (FIPS 205) signature verification. All 6 SHA-2 parameter
    # sets are implemented in Runar::SLHDSA. Inputs are hex-encoded strings.
    #
    # FIPS 205 conformance applies to the 128s/128f sets only. The
    # 192s/192f/256s/256f sets are a SHA-256-only variant, not FIPS 205: FIPS 205
    # hashes those sets with SHA-512, which Bitcoin Script cannot express (no
    # OP_SHA512, #137), so a standard SLH-DSA-SHA2-192/256 signature will not verify.
    def verify_slh_dsa_sha2_128s(msg, sig, pubkey)
      Runar::SLHDSA.verify(Runar::SLHDSA::PARAM_SETS[:sha2_128s], msg, sig, pubkey)
    end

    def verify_slh_dsa_sha2_128f(msg, sig, pubkey)
      Runar::SLHDSA.verify(Runar::SLHDSA::PARAM_SETS[:sha2_128f], msg, sig, pubkey)
    end

    def verify_slh_dsa_sha2_192s(msg, sig, pubkey)
      Runar::SLHDSA.verify(Runar::SLHDSA::PARAM_SETS[:sha2_192s], msg, sig, pubkey)
    end

    def verify_slh_dsa_sha2_192f(msg, sig, pubkey)
      Runar::SLHDSA.verify(Runar::SLHDSA::PARAM_SETS[:sha2_192f], msg, sig, pubkey)
    end

    def verify_slh_dsa_sha2_256s(msg, sig, pubkey)
      Runar::SLHDSA.verify(Runar::SLHDSA::PARAM_SETS[:sha2_256s], msg, sig, pubkey)
    end

    def verify_slh_dsa_sha2_256f(msg, sig, pubkey)
      Runar::SLHDSA.verify(Runar::SLHDSA::PARAM_SETS[:sha2_256f], msg, sig, pubkey)
    end

    # Real NIST P-256 ECDSA verification using OpenSSL (prime256v1).
    # Used by hybrid wallets that gate spending on a P-256 (WebAuthn / TPM) key.
    # All inputs are hex-encoded strings, whatever their Ruby encoding (F-0139);
    # sig is raw 64-byte r||s.
    def verify_ecdsa_p256(msg, sig, pubkey)
      Runar::NistECDSA.p256_verify_hex(msg, sig, pubkey)
    end

    # Real NIST P-384 ECDSA verification using OpenSSL (secp384r1).
    # Used by hybrid wallets that gate spending on a P-384 (FIPS HSM) key.
    # All inputs are hex-encoded strings, whatever their Ruby encoding (F-0139);
    # sig is raw 96-byte r||s.
    def verify_ecdsa_p384(msg, sig, pubkey)
      Runar::NistECDSA.p384_verify_hex(msg, sig, pubkey)
    end

    # -- SHA-256 Compression (real implementation, FIPS 180-4) ----------------

    # SHA-256 round constants (first 32 bits of the fractional parts of the
    # cube roots of the first 64 primes).
    SHA256_K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
      0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
      0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
      0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
      0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
      0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
      0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
      0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
      0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ].freeze

    # Right-rotate a 32-bit unsigned integer by n bits.
    def _sha256_rotr(x, n)
      ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF
    end
    private :_sha256_rotr

    # SHA-256 single-block compression function (FIPS 180-4 Section 6.2.2).
    #
    # Performs one round of SHA-256 block compression: message schedule
    # expansion (W[0..63]), 64 compression rounds with Sigma/Ch/Maj functions
    # and the K constants, then addition back to the initial state.
    #
    # Both state and block are hex-encoded strings. State is 32 bytes (64 hex
    # chars); block is 64 bytes (128 hex chars). Returns a 32-byte hex string.
    #
    # Use the SHA-256 IV as state for the first block:
    #   6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19
    def sha256_compress(state, block)
      state_bytes = Builtins._decode_hex('sha256_compress: state', state)
      block_bytes = Builtins._decode_hex('sha256_compress: block', block)

      raise ArgumentError, "state must be 32 bytes, got #{state_bytes.bytesize}" unless state_bytes.bytesize == 32
      raise ArgumentError, "block must be 64 bytes, got #{block_bytes.bytesize}" unless block_bytes.bytesize == 64

      # Parse state as 8 big-endian uint32 words
      h = state_bytes.unpack('N8')

      # Parse block as 16 big-endian uint32 words and expand to message schedule
      w = block_bytes.unpack('N16')
      (16..63).each do |t|
        s0 = (_sha256_rotr(w[t - 15], 7) ^ _sha256_rotr(w[t - 15], 18) ^ (w[t - 15] >> 3)) & 0xFFFFFFFF
        s1 = (_sha256_rotr(w[t - 2], 17) ^ _sha256_rotr(w[t - 2], 19) ^ (w[t - 2] >> 10)) & 0xFFFFFFFF
        w << ((s1 + w[t - 7] + s0 + w[t - 16]) & 0xFFFFFFFF)
      end

      # Initialize working variables
      a, b, c, d, e, f, g, hh = h

      # 64 compression rounds
      64.times do |t|
        s1   = (_sha256_rotr(e, 6) ^ _sha256_rotr(e, 11) ^ _sha256_rotr(e, 25)) & 0xFFFFFFFF
        ch   = ((e & f) ^ (~e & g)) & 0xFFFFFFFF
        temp1 = (hh + s1 + ch + SHA256_K[t] + w[t]) & 0xFFFFFFFF
        s0   = (_sha256_rotr(a, 2) ^ _sha256_rotr(a, 13) ^ _sha256_rotr(a, 22)) & 0xFFFFFFFF
        maj  = ((a & b) ^ (a & c) ^ (b & c)) & 0xFFFFFFFF
        temp2 = (s0 + maj) & 0xFFFFFFFF

        hh = g
        g  = f
        f  = e
        e  = (d + temp1) & 0xFFFFFFFF
        d  = c
        c  = b
        b  = a
        a  = (temp1 + temp2) & 0xFFFFFFFF
      end

      # Add compressed chunk back to state
      new_state = [
        (h[0] + a) & 0xFFFFFFFF,
        (h[1] + b) & 0xFFFFFFFF,
        (h[2] + c) & 0xFFFFFFFF,
        (h[3] + d) & 0xFFFFFFFF,
        (h[4] + e) & 0xFFFFFFFF,
        (h[5] + f) & 0xFFFFFFFF,
        (h[6] + g) & 0xFFFFFFFF,
        (h[7] + hh) & 0xFFFFFFFF
      ]
      new_state.pack('N8').unpack1('H*')
    end

    # SHA-256 finalization with FIPS 180-4 padding.
    #
    # Applies SHA-256 padding (append 0x80 byte, zero-pad, append 8-byte
    # big-endian bit length) and runs the final 1-2 compression rounds:
    #
    # - Single-block path (remaining <= 55 bytes): pads to one 64-byte block
    #   and compresses once.
    # - Two-block path (56-119 bytes): pads to two 64-byte blocks and
    #   compresses twice.
    #
    # state is a 32-byte hex string (SHA-256 IV for first call, or output of
    # a prior sha256_compress for multi-block). remaining is a hex string of
    # unprocessed trailing message bytes (0-119 bytes). msg_bit_len is the
    # total message length in bits across all blocks. Returns a 32-byte hex string.
    def sha256_finalize(state, remaining, msg_bit_len)
      remaining_bytes = Builtins._decode_hex('sha256_finalize: remaining', remaining)
      # The compiled script's two-block path pads to 120 bytes and aborts on a
      # longer tail; a truncated digest here would never match it (F-142).
      if remaining_bytes.bytesize > 119
        raise ArgumentError, "sha256_finalize: remaining must be 0-119 bytes, got #{remaining_bytes.bytesize}"
      end
      # GK-BUG-013: the compiled script requires the 9th byte of msgBitLen's
      # 9-byte OP_NUM2BIN form to be 0x00, i.e. 0 <= msg_bit_len < 2^64.
      # pack('Q>') below would silently wrap anything else modulo 2^64.
      unless msg_bit_len.is_a?(Integer) && msg_bit_len >= 0 && msg_bit_len < (1 << 64)
        raise ArgumentError, "sha256Finalize: msgBitLen must be in [0, 2^64), got #{msg_bit_len}"
      end
      # F-0389: the state sits on a 64-byte block boundary, so the total length
      # is 512*k + 8*len(remaining), k >= 0. The compiled script aborts on any other.
      excess = msg_bit_len - (8 * remaining_bytes.bytesize)
      unless excess >= 0 && (excess % 512).zero?
        raise ArgumentError, "sha256Finalize: msgBitLen must be 8 * remaining length plus a multiple of 512, got #{msg_bit_len}"
      end

      # Append the 0x80 padding byte
      padded = remaining_bytes + "\x80".b

      if padded.bytesize + 8 <= 64
        # Single-block path: pad to 56 bytes, then append 8-byte BE bit length
        padded = padded.ljust(56, "\x00".b)
        padded += [msg_bit_len].pack('Q>')
        sha256_compress(state, padded.unpack1('H*'))
      else
        # Two-block path: pad to 120 bytes, then append 8-byte BE bit length
        padded = padded.ljust(120, "\x00".b)
        padded += [msg_bit_len].pack('Q>')
        intermediate = sha256_compress(state, padded[0, 64].unpack1('H*'))
        sha256_compress(intermediate, padded[64, 64].unpack1('H*'))
      end
    end

    # -- Baby Bear Field Arithmetic (p = 2^31 - 2^27 + 1 = 2013265921) -------

    BB_P = 2013265921

    # Baby Bear field addition: (a + b) mod p.
    def bb_field_add(a, b)
      (a + b) % BB_P
    end

    # Baby Bear field subtraction: (a - b + p) mod p.
    def bb_field_sub(a, b)
      ((a - b) % BB_P + BB_P) % BB_P
    end

    # Baby Bear field multiplication: (a * b) mod p.
    def bb_field_mul(a, b)
      (a * b) % BB_P
    end

    # Baby Bear field inverse via Fermat's little theorem: a^(p-2) mod p.
    def bb_field_inv(a)
      base = ((a % BB_P) + BB_P) % BB_P
      base.pow(BB_P - 2, BB_P)
    end

    # -- Mock BLAKE3 Functions -------------------------------------------------

    # -- BLAKE3 single-block compression (real implementation) ------------------
    #
    # Standard BLAKE3 (little-endian): the chaining value and block are parsed as
    # little-endian 32-bit words and the digest is emitted as little-endian bytes.
    # counter=0, flags=11 (CHUNK_START | CHUNK_END | ROOT). block_len is the real
    # message length for blake3_hash (0..64) and the constant 64 for a full-block
    # blake3_compress. Mirrors the TS interpreter reference blake3CompressImpl in
    # packages/runar-testing/src/interpreter/interpreter.ts.

    BLAKE3_IV_WORDS = [
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ].freeze

    BLAKE3_IV_BYTES = BLAKE3_IV_WORDS.pack('V*').freeze

    BLAKE3_MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8].freeze

    def self._blake3_rotr32(x, n)
      ((x >> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF
    end

    def self._blake3_g(s, a, b, c, d, mx, my)
      s[a] = (s[a] + s[b] + mx) & 0xFFFFFFFF
      s[d] = _blake3_rotr32(s[d] ^ s[a], 16)
      s[c] = (s[c] + s[d]) & 0xFFFFFFFF
      s[b] = _blake3_rotr32(s[b] ^ s[c], 12)
      s[a] = (s[a] + s[b] + my) & 0xFFFFFFFF
      s[d] = _blake3_rotr32(s[d] ^ s[a], 8)
      s[c] = (s[c] + s[d]) & 0xFFFFFFFF
      s[b] = _blake3_rotr32(s[b] ^ s[c], 7)
    end

    def self._blake3_round(s, m)
      _blake3_g(s, 0, 4, 8, 12, m[0], m[1])
      _blake3_g(s, 1, 5, 9, 13, m[2], m[3])
      _blake3_g(s, 2, 6, 10, 14, m[4], m[5])
      _blake3_g(s, 3, 7, 11, 15, m[6], m[7])
      _blake3_g(s, 0, 5, 10, 15, m[8], m[9])
      _blake3_g(s, 1, 6, 11, 12, m[10], m[11])
      _blake3_g(s, 2, 7, 8, 13, m[12], m[13])
      _blake3_g(s, 3, 4, 9, 14, m[14], m[15])
    end

    def self._blake3_compress_impl(cv_bytes, block_bytes, block_len = 64)
      raise ArgumentError, "blake3 cv must be 32 bytes" unless cv_bytes.bytesize == 32
      raise ArgumentError, "blake3 block must be 64 bytes" unless block_bytes.bytesize == 64

      # Parse chaining value (8 words) and block (16 words) as little-endian.
      h = cv_bytes.unpack('V8')
      m = block_bytes.unpack('V16')

      state = [
        h[0], h[1], h[2], h[3],
        h[4], h[5], h[6], h[7],
        BLAKE3_IV_WORDS[0], BLAKE3_IV_WORDS[1],
        BLAKE3_IV_WORDS[2], BLAKE3_IV_WORDS[3],
        0, 0, block_len, 11,
      ]

      msg = m.dup
      7.times do |r|
        _blake3_round(state, msg)
        msg = BLAKE3_MSG_PERM.map { |i| msg[i] } if r < 6
      end

      # Output: XOR first 8 with last 8, encode as little-endian bytes.
      out = (0...8).map { |i| (state[i] ^ state[i + 8]) & 0xFFFFFFFF }
      out.pack('V8')
    end

    # Decode a hex String. pack('H*') alone accepts an odd digit or any other
    # character and returns bytes for it (F-0519), so the hex is checked first.
    def self._decode_hex(name, hex)
      unless hex.is_a?(String) && hex.match?(/\A(?:[0-9a-fA-F]{2})*\z/)
        raise ArgumentError, "#{name}: expected an even number of hex digits, got #{hex.inspect[0, 80]}"
      end

      [hex].pack('H*')
    end

    def self._hex_to_bytes(h)
      return h if h.is_a?(String) && h.encoding == Encoding::ASCII_8BIT
      return _decode_hex('blake3', h) if h.is_a?(String)
      h.to_s
    end

    def blake3_compress(chaining_value, block)
      cv_bytes = Builtins._hex_to_bytes(chaining_value)
      block_bytes = Builtins._hex_to_bytes(block)
      Builtins._blake3_compress_impl(cv_bytes, block_bytes).unpack1('H*')
    end

    def blake3_hash(message)
      msg_bytes = Builtins._hex_to_bytes(message).to_s
      # The compiled script aborts on >64 bytes (OP_NUM2BIN with a negative
      # padding size), so the runtime must fail too rather than truncate.
      if msg_bytes.bytesize > 64
        raise ArgumentError, "blake3Hash: message must be <= 64 bytes, got #{msg_bytes.bytesize}"
      end
      block_len = msg_bytes.bytesize # real message length (0..64) = v[14]
      padded = msg_bytes
      padded = padded + ("\x00".b * (64 - padded.bytesize)) if padded.bytesize < 64
      Builtins._blake3_compress_impl(BLAKE3_IV_BYTES, padded, block_len).unpack1('H*')
    end

    # -- Real Hash Functions ---------------------------------------------------
    # All operate on hex-encoded strings: input is hex, output is hex.

    # SHA-256 hash. Input and output are hex-encoded strings.
    def sha256(data)
      raw = Builtins._decode_hex('sha256', data)
      Digest::SHA256.hexdigest(raw)
    end

    # Alias for sha256. Provides an explicitly-named spelling so cross-format
    # contract sources that reference `Sha256Hash` (resolved by every parser
    # to the `sha256` builtin) have a matching runtime function here too.
    def sha256_hash(data)
      sha256(data)
    end

    # RIPEMD-160 hash. Input and output are hex-encoded strings.
    def ripemd160(data)
      raw = Builtins._decode_hex('ripemd160', data)
      Digest::RMD160.hexdigest(raw)
    end

    # RIPEMD160(SHA256(data)). Input and output are hex-encoded strings.
    def hash160(data)
      sha_hex = sha256(data)
      ripemd160(sha_hex)
    end

    # SHA256(SHA256(data)). Input and output are hex-encoded strings.
    def hash256(data)
      sha_hex = sha256(data)
      sha256(sha_hex)
    end

    # -- Merkle Proof Verification ---------------------------------------------

    # Compute Merkle root using SHA-256. All values are hex-encoded strings.
    # proof is concatenated 32-byte siblings (depth * 64 hex chars).
    # index determines left/right at each level (bit i = direction at level i).
    # Raises where the compiler or the compiled script refuses: a depth outside
    # 1..64, an index outside [0, 2^depth), or a proof that is not 32 * depth
    # bytes (F-0896). The script does not check the leaf length, so neither does this.
    def merkle_root_sha256(leaf, proof, index, depth)
      merkle_root_impl('merkleRootSha256', leaf, proof, index, depth, method(:sha256))
    end

    # Compute Merkle root using Hash256 (double SHA-256).
    def merkle_root_hash256(leaf, proof, index, depth)
      merkle_root_impl('merkleRootHash256', leaf, proof, index, depth, method(:hash256))
    end

    def merkle_root_impl(name, leaf, proof, index, depth, hash_fn)
      raise ArgumentError, "#{name}: depth must be between 1 and 64, got #{depth}" unless depth.between?(1, 64)
      raise ArgumentError, "#{name}: index #{index} is outside [0, 2^#{depth})" unless (index >> depth).zero?

      if proof.length != 64 * depth
        raise ArgumentError,
              "#{name}: proof is #{proof.length / 2} bytes, expected exactly #{32 * depth} (32 * depth)"
      end

      current = leaf
      depth.times do |i|
        sibling = proof[i * 64, 64]
        bit = (index >> i) & 1
        preimage = bit == 1 ? sibling + current : current + sibling
        current = hash_fn.call(preimage)
      end
      current
    end

    # -- Mock Preimage Extraction ----------------------------------------------

    # Returns 0 in test mode, unless a test has set
    # Runar::Builtins.mock_locktime.
    #
    # A placeholder: no preimage is read, so a passing native test says nothing about
    # the real transaction's value (docs/testing-guide.md).
    def extract_locktime(_preimage)
      Builtins.mock_locktime
    end

    # Returns the preimage's hashOutputs field as a hex string in test
    # mode: the 32 bytes ending 8 bytes before the end (end-relative,
    # matching the compiled opcode sequence OP_SIZE 40 OP_SUB OP_SPLIT
    # OP_NIP 32 OP_SPLIT OP_DROP). Falls back to 32 zero bytes when the
    # preimage is shorter than 40 bytes (80 hex chars).
    # N-246: this used to echo the leading 32 bytes (nVersion + most of
    # hashPrevouts in a real preimage), ported from the TS/Java fix
    # (N-245/N-188).
    def extract_output_hash(preimage)
      preimage = preimage.to_s
      if preimage.length >= 80 # 40 bytes = 80 hex chars
        preimage[preimage.length - 80, 64]
      else
        '00' * 32
      end
    end

    # Returns 10000 in test mode.
    #
    # A placeholder: no preimage is read, so a passing native test says nothing about
    # the real transaction's value (docs/testing-guide.md).
    def extract_amount(_preimage)
      10_000
    end

    def extract_version(_preimage)
      1
    end

    # Returns 0xfffffffe in test mode, unless a test has set
    # Runar::Builtins.mock_sequence (0xffffffff is a final input, for which
    # nLockTime is not enforced). That is
    # the SDK's own non-final default (`resolveInputSequence`), the value the
    # TypeScript TestContract interpreter returns, and the value all the SDK ANF
    # interpreters return. It used to be 0xffffffff, the FINALITY SENTINEL — the
    # one value that makes a #131 finality guard fail off-chain and makes
    # nLockTime a consensus no-op on-chain (W7).
    #
    # A placeholder: no preimage is read, so a passing native test says nothing about
    # the real transaction's value (docs/testing-guide.md).
    def extract_sequence(_preimage)
      Builtins.mock_sequence
    end

    # Returns hash256(72 zero bytes) in test mode.
    # Consistent with passing all_prevouts = 72 zero bytes in tests,
    # since extract_outpoint also returns 36 zero bytes.
    def extract_hash_prevouts(_preimage)
      hash256('00' * 72)
    end

    # Returns 36 zero bytes (outpoint = txid[32] + vout[4]) in test mode.
    def extract_outpoint(_preimage)
      '00' * 36
    end

    # Empty scriptCode in test mode. Honest merge is pinned by Spend.
    def extract_script_code(_preimage)
      ''
    end

    # -- Intent sub-covenant intrinsics (BSVM Phase 13) ------------------------
    # On-chain the spender supplies the witnesses in the unlocking script.
    # Natively a test sets them, and the same assertions run (F-0977: these used
    # to return an empty value or do nothing). See docs/cross-covenant-pattern.md.

    # The script a test put in Runar::Builtins.mock_prev_output_scripts for
    # `input_index` (empty without one), asserted to hash (hash256) to
    # `expected_script_hash`. With `prefix_len` only the first `prefix_len` bytes
    # are hashed. It is not checked to be the script of any real input; neither
    # does the compiled script.
    def extract_prev_output_script(input_index, expected_script_hash, prefix_len = nil)
      witness = Builtins.mock_prev_output_scripts.fetch(input_index, '')
      hashed = prefix_len.nil? ? witness : left(witness, prefix_len)
      assert hash256(hashed) == expected_script_hash
      witness
    end

    # Asserts that Runar::Builtins.mock_serialised_outputs (hex, empty unless a
    # test sets it) starts with a P2PKH output that pays `amount` to
    # `pubkey_hash`. The compiler accepts output index 0 only. The compiled script
    # also binds the outputs to the preimage's hashOutputs, which needs a preimage
    # and is not modelled here.
    def require_output_p2pkh(output_index, pubkey_hash, amount)
      assert output_index.zero? && pubkey_hash.length == 40
      assert Builtins.mock_serialised_outputs.start_with?("#{num2bin(amount, 8)}1976a914#{pubkey_hash}88ac")
    end

    # The builtin's canonical spelling, which a contract may use: the PKH token
    # does not survive the snake_case transform.
    def requireOutputP2PKH(output_index, pubkey_hash, amount) # rubocop:disable Naming/MethodName
      require_output_p2pkh(output_index, pubkey_hash, amount)
    end

    # extract_locktime(tx_preimage), asserted to be below 500000000 (a block
    # height, not a timestamp).
    def current_block_height
      assert Builtins.mock_locktime < 500_000_000
      Builtins.mock_locktime
    end

    # continuation_amount: read-only view of the satoshis the call puts in the
    # next state UTXO (F-024 / R14). On-chain the compiler lowers it to the
    # injected _newAmount witness, already bound to
    # >= extract_amount(tx_preimage). Mock returns 10_000 -- the mock input
    # amount extract_amount returns, i.e. an honest continuation -- unless a
    # test has set Runar::Builtins.mock_continuation_amount.
    def continuation_amount
      Builtins.mock_continuation_amount
    end

    # What continuation_amount returns in test mode (N-027). extract_amount
    # stays 10_000, so a native test of an author rule such as
    # continuation_amount() == extract_amount(@tx_preimage) + bet sets
    # 10_000 + bet for the paying call and anything else for a non-paying one.
    @mock_continuation_amount = 10_000

    # What extract_locktime / current_block_height and extract_sequence return,
    # and the witnesses of the intent intrinsics, in test mode.
    @mock_locktime = 0
    @mock_sequence = 0xFFFFFFFE
    @mock_prev_output_scripts = {}
    @mock_serialised_outputs = ''
    class << self
      attr_accessor :mock_continuation_amount, :mock_locktime, :mock_sequence,
                    :mock_prev_output_scripts, :mock_serialised_outputs
    end

    # -- Math Utilities --------------------------------------------------------

    # Ruby's `/` and `%` floor; Bitcoin Script's OP_DIV / OP_MOD truncate
    # toward zero and abort on a zero divisor. Every division-shaped builtin
    # goes through these so a native run computes what the deployed script
    # computes (F-134).
    def _script_div(a, b, name)
      # OP_DIV by zero fails the script; there is no value to return.
      raise ZeroDivisionError, "#{name}: division by zero" if b == 0

      q = a.abs / b.abs
      (a < 0) != (b < 0) ? -q : q
    end

    def _script_mod(a, b, name)
      raise ZeroDivisionError, "#{name}: modulo by zero" if b == 0

      a - _script_div(a, b, name) * b
    end
    private :_script_div, :_script_mod

    # Script: OP_DUP OP_0NOTEQUAL OP_VERIFY OP_DIV -- a zero divisor aborts.
    def safediv(a, b)
      _script_div(a, b, 'safediv')
    end

    # Script: OP_DUP OP_0NOTEQUAL OP_VERIFY OP_MOD -- the remainder takes the
    # dividend's sign; a zero divisor aborts.
    def safemod(a, b)
      _script_mod(a, b, 'safemod')
    end

    # Script: <value> <lo> OP_MAX <hi> OP_MIN, i.e. min(max(value, lo), hi);
    # with lo > hi, hi wins (N-030).
    def clamp(value, lo, hi)
      [[value, lo].max, hi].min
    end

    # abs/min/max are Runar builtins a .runar.rb contract calls bare
    # (`abs(@value)`); they compile to OP_ABS / OP_MIN / OP_MAX (N-030).
    def abs(n)
      n.abs
    end

    def min(a, b)
      a < b ? a : b
    end

    def max(a, b)
      a > b ? a : b
    end

    def sign(n)
      return 1 if n > 0
      return -1 if n < 0

      0
    end

    # Script: OP_DUP 0 33 OP_WITHIN OP_VERIFY, then 32 unrolled multiplies --
    # any exponent outside 0..32 aborts.
    def pow(base, exp)
      raise ArgumentError, 'pow: negative exponent' if exp < 0
      raise ArgumentError, 'pow: exponent outside the supported domain (exp > 32)' if exp > 32

      base**exp
    end

    # Script: <a> <b> OP_MUL <c> OP_DIV -- truncated; a zero divisor aborts.
    def mul_div(a, b, c)
      _script_div(a * b, c, 'mulDiv')
    end

    # Script: <amount> <bps> OP_MUL 10000 OP_DIV -- truncated toward zero.
    def percent_of(amount, bps)
      _script_div(amount * bps, 10_000, 'percentOf')
    end

    # Integer square root using Newton's method.
    # Script: n >= 0 and OP_SIZE(n) < 63 are VERIFIED, i.e. 0 <= n < 2^495.
    def sqrt(n)
      raise ArgumentError, 'sqrt: negative input' if n < 0
      raise ArgumentError, 'sqrt: input outside the supported domain (n >= 2^495)' if n >= 1 << 495
      return 0 if n == 0

      x = n
      y = (x + 1) / 2
      while y < x
        x = y
        y = (x + n / x) / 2
      end
      x
    end

    # The script unrolls exactly 256 Euclid steps and aborts when they do not
    # reach a zero remainder (N-030, F-0049).
    def gcd(a, b)
      a = a.abs
      b = b.abs
      256.times do
        break if b.zero?

        a, b = b, a % b
      end
      raise ArgumentError, 'gcd: operands need more than 256 Euclid rounds' unless b.zero?

      a
    end

    # Returns quotient only (matching Runar's divmod which returns quotient).
    # Script: OP_2DUP OP_DIV ... OP_MOD OP_DROP -- truncated; zero aborts.
    def divmod(a, b)
      _script_div(a, b, 'divmod')
    end

    def log2(n)
      # The script is exact for every n > 0 and aborts for n <= 0 (N-103).
      raise ArgumentError, 'log2: non-positive input' if n <= 0

      n.bit_length - 1
    end

    def bool(n)
      n != 0
    end

    def within(x, lo, hi)
      lo <= x && x < hi
    end

    # -- Binary Utilities ------------------------------------------------------
    # Operate on hex-encoded strings.

    # Byte length of a hex string (hex.length / 2).
    def len(data)
      data.length / 2
    end

    # Concatenate two hex strings.
    def cat(a, b)
      a + b
    end

    # Extract a substring of bytes from a hex string.
    # start and length are in bytes, not hex characters.
    # N-171 (sibling of F-274): `substr` compiles to `<data> <start> OP_SPLIT
    # OP_NIP <length> OP_SPLIT OP_DROP` -- TWO chained OP_SPLITs, the second
    # against the REMAINDER `size(data) - start`. It ABORTS whenever `start`
    # is outside [0, size(data)] or `length` is outside
    # [0, size(data) - start], which collapses to: start < 0, length < 0, or
    # start + length > size(data). `data[start*2, length*2]` on a native Ruby
    # String never aborts -- it clamps a too-large range and returns `nil`
    # for a negative `start` or `length` -- so the bound is checked here.
    def substr(data, start, length)
      raise ArgumentError, "substr: start #{start}, length #{length} is outside a #{data.length / 2}-byte value" if start.negative? || length.negative? || (start + length) * 2 > data.length

      data[start * 2, length * 2]
    end

    # The bytes of a hex string from `index` on. The language has no tuples, so
    # `split` returns the right half only (OP_SPLIT OP_NIP). OP_SPLIT aborts when
    # `index` is negative or past the end of `data`.
    def split(data, index)
      if index.negative? || index * 2 > data.length
        raise ArgumentError, "split: index #{index} is outside a #{data.length / 2}-byte value"
      end

      data[(index * 2)..]
    end

    # Left-most bytes of a hex string.
    # Script: OP_SPLIT OP_DROP -- the split index is `length`; OP_SPLIT aborts
    # when it is negative or past the end of `data` (F-274). `data[0, n]` on a
    # native Ruby String never aborts -- it clamps a too-large `n` and returns
    # the whole string for a negative one -- so the bound is checked here.
    def left(data, length)
      raise ArgumentError, "left: length #{length} is outside a #{data.length / 2}-byte value" if length.negative? || length * 2 > data.length

      data[0, length * 2]
    end

    # Right-most bytes of a hex string.
    # Script: OP_SWAP OP_SIZE OP_ROT OP_SUB OP_SPLIT OP_NIP -- the split index
    # is `size(data) - length`, so the same bound applies (F-274).
    # `data[-(length * 2)..]` fails open at both ends: `length == 0` indexes
    # with Ruby's `-0`, which native `String#[]` resolves to `0` and returns
    # the WHOLE string instead of the empty one OP_SPLIT produces, and a
    # `length` past the end returns `nil` instead of raising.
    def right(data, length)
      raise ArgumentError, "right: length #{length} is outside a #{data.length / 2}-byte value" if length.negative? || length * 2 > data.length

      n = length * 2
      n.zero? ? '' : data[-n..]
    end

    # Reverse the byte order of a hex string.
    def reverse_bytes(data)
      # D12 BM-F3: the compiled reverseBytes ends in OP_0 OP_EQUALVERIFY, so the
      # script ABORTS on more than 520 bytes. Refuse instead of reversing in full.
      if data.length / 2 > 520
        raise ArgumentError, "reverseBytes: input of #{data.length / 2} bytes exceeds the 520-byte limit; the script aborts"
      end

      Builtins._decode_hex('reverse_bytes', data).reverse.unpack1('H*')
    end

    # Convert an integer to a little-endian sign-magnitude hex string
    # of the specified byte length. This is Bitcoin Script's number encoding.
    # The sign bit is always in the MSB of the last byte.
    # A negative size, or one too small for the number, raises: OP_NUM2BIN fails
    # there, it does not truncate (F-0199).
    def num2bin(v, length)
      v = Runar::ScriptOps.num2bin_operand(v)
      raise ArgumentError, "num2bin: size #{length} is negative" if length < 0
      return '00' * length if v == 0

      negative = v < 0
      val = v.abs
      result = []
      while val > 0
        result << (val & 0xFF)
        val >>= 8
      end
      # Ensure the magnitude fits without colliding with the sign bit position
      if (result[-1] & 0x80) != 0
        result << 0x00
      end
      if result.length > length
        raise ArgumentError, "num2bin: #{v} needs #{result.length} bytes, not #{length}: " \
                             'OP_NUM2BIN fails on a size too small for the number'
      end
      # Pad to requested length
      result << 0 while result.length < length
      # Place sign bit in the MSB of the last byte
      result[-1] |= 0x80 if negative
      result.map { |b| format('%02x', b) }.join
    end

    # The `int2str` builtin: the same operation as num2bin.
    def int2str(v, length)
      num2bin(v, length)
    end

    # Convert a little-endian sign-magnitude hex string to an integer.
    # This is Bitcoin Script's number encoding (sign bit in MSB of last byte).
    def bin2num(data)
      return 0 if data.nil? || data.empty?

      raw = Builtins._decode_hex('bin2num', data)
      bytes = raw.bytes
      return 0 if bytes.empty?

      negative = (bytes[-1] & 0x80) != 0
      bytes[-1] &= 0x7F

      result = 0
      bytes.each_with_index do |b, i|
        result |= (b << (8 * i))
      end

      negative ? -result : result
    end

    # The MINIMAL script-number encoding of v, as hex (empty for 0). Lowers to
    # OP_BIN2NUM OP_SIZE OP_NUM2BIN, so the result is minimal even for an
    # unlocking argument the spender padded. Use num2bin for a fixed width.
    def pack(v)
      v = Runar::ScriptOps.num2bin_operand(v)
      # Magnitude bits plus the sign bit, rounded up to whole bytes.
      v.zero? ? '' : num2bin(v, (v.abs.bit_length / 8) + 1)
    end

    # Decode a script number of any width. Same operation as bin2num.
    def unpack(data)
      bin2num(data)
    end

    # -- Test Helpers ----------------------------------------------------------

    # Return ALICE's real ECDSA test signature (DER-encoded hex).
    # This is a valid signature over TEST_MESSAGE_DIGEST that will pass
    # check_sig verification when paired with mock_pub_key.
    def mock_sig
      require_relative 'test_keys'
      Runar::TestKeys::ALICE.test_sig
    end

    # Return ALICE's real compressed secp256k1 public key (33 bytes, hex).
    # This is a valid key that will pass check_sig verification when paired
    # with mock_sig.
    def mock_pub_key
      require_relative 'test_keys'
      Runar::TestKeys::ALICE.pub_key
    end

    def mock_preimage
      '00' * 181
    end
  end
end
