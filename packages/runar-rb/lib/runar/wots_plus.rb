# frozen_string_literal: true

# RFC 8391 WOTS+ (WOTSP-SHA2_256: n = 32, w = 16, len = 67) with the XMSS
# L-tree: the native-Ruby counterpart of the verifyWOTSPlus builtin. Port of
# packages/runar-testing/src/crypto/wots-plus.ts, checked byte for byte
# against the RFC reference implementation (tests/vectors/wots-rfc8391/).
#
#   PRF(SEED, ADRS) = SHA-256(toByte(3,32) || SEED || ADRS)
#   F(KEY, M)       = SHA-256(toByte(0,32) || KEY || M)
#   H(KEY, M)       = SHA-256(toByte(1,32) || KEY || M)
#
# Public key (104 bytes): pubSeed(32) || otsAddress(20) || ltreeAddress(20) || leaf(32),
# an address being ADRS words 0..4 (big-endian). Secret-key expansion follows
# xmss-reference / NIST SP 800-208 (only relevant for reproducing vectors).
# All public methods take and return hex strings, like Runar::WOTS.

require 'digest'

module Runar
  module WOTSPlus
    N = 32
    W = 16
    LEN = 67
    ADDRESS_BYTES = 20
    PUBKEY_BYTES = N + 2 * ADDRESS_BYTES + N # 104
    SIG_BYTES = LEN * N # 2144

    # Derive a key pair. Seeds are 32-byte hex, addresses 20-byte hex.
    # Returns { sk_seed:, pub_seed:, ots_address:, ltree_address:, pub_key: } (hex).
    def self.keygen(sk_seed_hex:, pub_seed_hex:, ots_address_hex:, ltree_address_hex:)
      sk, ps, ots, lt = [sk_seed_hex, pub_seed_hex, ots_address_hex, ltree_address_hex].map { |h| strict_unhex(h) }
      raise ArgumentError, 'WOTSPlus.keygen: seeds must be 32 bytes' unless sk.bytesize == N && ps.bytesize == N
      unless ots.bytesize == ADDRESS_BYTES && lt.bytesize == ADDRESS_BYTES
        raise ArgumentError, 'WOTSPlus.keygen: addresses must be 20 bytes'
      end

      leaf = ltree(pk_gen(sk, ps, ots), ps, lt)
      { sk_seed: sk_seed_hex, pub_seed: pub_seed_hex, ots_address: ots_address_hex,
        ltree_address: ltree_address_hex, pub_key: (ps + ots + lt + leaf).unpack1('H*') }
    end

    # The OTS (type 0) and L-tree (type 1) addresses (hex) of the WOTS+ key at
    # leaf +index+ of XMSS tree +tree+ in hypertree layer +layer+: ADRS words
    # 0..4 (big-endian) = layer, tree hi, tree lo, type, index. Port of the TS
    # runtime's wotsPlusAddresses. Returns [ots_address_hex, ltree_address_hex].
    def self.addresses(index, layer: 0, tree: 0)
      unless index.is_a?(Integer) && index >= 0 && index < 2**32
        raise ArgumentError, "WOTS+ key index must be an integer in [0, 2^32), got #{index.inspect}"
      end
      unless layer.is_a?(Integer) && layer >= 0 && layer < 2**32
        raise ArgumentError, "XMSS layer must be an integer in [0, 2^32), got #{layer.inspect}"
      end
      unless tree.is_a?(Integer) && tree >= 0 && tree < 2**64
        raise ArgumentError, "XMSS tree address must fit in 64 bits, got #{tree.inspect}"
      end

      [0, 1].map { |type| [layer, tree >> 32, tree & 0xffffffff, type, index].pack('N5').unpack1('H*') }
    end

    # The full 2144-byte WOTS+ public key (hex) — all 67 chain ends.
    def self.pk_gen_hex(sk_seed_hex, pub_seed_hex, ots_address_hex)
      pk_gen(strict_unhex(sk_seed_hex), strict_unhex(pub_seed_hex), strict_unhex(ots_address_hex)).unpack1('H*')
    end

    # The L-tree leaf (hex) of a 2144-byte WOTS+ public key.
    def self.ltree_hex(wots_pk_hex, pub_seed_hex, ltree_address_hex)
      ltree(strict_unhex(wots_pk_hex), strict_unhex(pub_seed_hex), strict_unhex(ltree_address_hex)).unpack1('H*')
    end

    # Sign a 32-byte digest (hex). One-time: never sign twice with one key.
    def self.sign(msg_hex, kp)
      msg = strict_unhex(msg_hex)
      raise ArgumentError, 'WOTSPlus.sign: msg must be a 32-byte digest' unless msg.bytesize == N

      sk, ps, ots = strict_unhex(kp[:sk_seed]), strict_unhex(kp[:pub_seed]), strict_unhex(kp[:ots_address])
      d = digits(msg)
      (0...LEN).map { |i| chain(secret(sk, ps, ots, i), 0, d[i], ps, ots, i) }.join.unpack1('H*')
    end

    # Real RFC 8391 WOTS+ verification against the XMSS leaf in pk. Hex in.
    def self.verify(msg_hex, sig_hex, pk_hex)
      msg, sig, pk = [msg_hex, sig_hex, pk_hex].map { |h| safe_unhex(h) }
      return false if msg.nil? || sig.nil? || pk.nil?
      return false unless msg.bytesize == N && sig.bytesize == SIG_BYTES && pk.bytesize == PUBKEY_BYTES

      ps = pk[0, N]
      ots = pk[N, ADDRESS_BYTES]
      lt = pk[N + ADDRESS_BYTES, ADDRESS_BYTES]
      d = digits(msg)
      full = (0...LEN).map { |i| chain(sig[i * N, N], d[i], W - 1 - d[i], ps, ots, i) }.join
      got = ltree(full, ps, lt)
      Digest::SHA256.digest(got) == Digest::SHA256.digest(pk[N + 2 * ADDRESS_BYTES, N])
    end

    def self.to_byte(x)
      ("\x00" * 31 + x.chr).b
    end

    def self.sha(*parts)
      Digest::SHA256.digest(parts.join)
    end

    def self.adrs(prefix, w5, w6, w7)
      prefix + [w5, w6, w7].pack('N3')
    end

    def self.xor(a, b)
      a.bytes.zip(b.bytes).map { |x, y| x ^ y }.pack('C*')
    end

    def self.prf(seed, a)
      sha(to_byte(3), seed, a)
    end

    def self.chain(x, start, steps, ps, ots, chain_index)
      tmp = x
      (start...(start + steps)).each do |k|
        key = prf(ps, adrs(ots, chain_index, k, 0))
        bm = prf(ps, adrs(ots, chain_index, k, 1))
        tmp = sha(to_byte(0), key, xor(tmp, bm))
      end
      tmp
    end

    def self.digits(msg)
      d = msg.bytes.flat_map { |b| [b >> 4, b & 15] }
      csum = d.sum { |v| W - 1 - v } << 4
      d + [(csum >> 12) & 15, (csum >> 8) & 15, (csum >> 4) & 15]
    end

    def self.ltree(wots_pk, ps, lt)
      nodes = (0...LEN).map { |i| wots_pk[i * N, N] }
      height = 0
      while nodes.length > 1
        nxt = []
        (0...(nodes.length / 2)).each do |idx|
          key = prf(ps, adrs(lt, height, idx, 0))
          bm1 = prf(ps, adrs(lt, height, idx, 1))
          bm2 = prf(ps, adrs(lt, height, idx, 2))
          nxt << sha(to_byte(1), key, xor(nodes[2 * idx], bm1), xor(nodes[2 * idx + 1], bm2))
        end
        nxt << nodes.last if nodes.length.odd?
        nodes = nxt
        height += 1
      end
      nodes[0]
    end

    def self.secret(sk, ps, ots, i)
      sha(to_byte(4), sk, ps, adrs(ots, i, 0, 0))
    end

    def self.pk_gen(sk, ps, ots)
      (0...LEN).map { |i| chain(secret(sk, ps, ots, i), 0, W - 1, ps, ots, i) }.join
    end

    def self.unhex(hex)
      [hex].pack('H*').b
    end

    # Signing-side decode: refuse anything that is not even-length hex, so a
    # typo cannot silently pack into different bytes and sign the wrong message.
    def self.strict_unhex(hex)
      raise ArgumentError, 'WOTSPlus: expected an even-length hex string' if safe_unhex(hex).nil?

      unhex(hex)
    end

    def self.safe_unhex(hex)
      return nil if hex.nil? || hex.length.odd? || !hex.match?(/\A[0-9a-fA-F]*\z/)

      unhex(hex)
    end

    private_class_method :to_byte, :sha, :adrs, :xor, :prf, :chain, :digits, :ltree, :secret, :pk_gen,
                         :unhex, :safe_unhex, :strict_unhex
  end
end
