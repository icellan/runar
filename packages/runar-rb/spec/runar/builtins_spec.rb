# frozen_string_literal: true

require 'spec_helper'

RSpec.describe Runar::Builtins do
  # Create a test harness that includes the builtins
  let(:ctx) { Object.new.extend(Runar::Builtins) }

  describe 'real ECDSA verification' do
    it 'check_sig returns true for ALICE real sig and pub_key' do
      sig = Runar::TestKeys::ALICE.test_sig
      pk  = Runar::TestKeys::ALICE.pub_key
      expect(ctx.check_sig(sig, pk)).to be true
    end

    it 'check_sig returns false for fabricated sig and pub_key' do
      expect(ctx.check_sig('aa', 'bb')).to be false
    end

    it 'check_multi_sig returns true for empty sig/pk lists' do
      expect(ctx.check_multi_sig([], [])).to be true
    end

    it 'check_multi_sig returns true when all sigs verify in order' do
      alice_sig = Runar::TestKeys::ALICE.test_sig
      alice_pk  = Runar::TestKeys::ALICE.pub_key
      bob_sig   = Runar::TestKeys::BOB.test_sig
      bob_pk    = Runar::TestKeys::BOB.pub_key
      expect(ctx.check_multi_sig([alice_sig, bob_sig], [alice_pk, bob_pk])).to be true
    end

    it 'check_multi_sig returns false when more sigs than pks' do
      alice_sig = Runar::TestKeys::ALICE.test_sig
      alice_pk  = Runar::TestKeys::ALICE.pub_key
      expect(ctx.check_multi_sig([alice_sig, alice_sig], [alice_pk])).to be false
    end

    it 'check_multi_sig allows a subset of pks to be unused' do
      alice_sig = Runar::TestKeys::ALICE.test_sig
      alice_pk  = Runar::TestKeys::ALICE.pub_key
      bob_pk    = Runar::TestKeys::BOB.pub_key
      # Alice's sig matches the first pk; bob_pk is unused — still valid
      expect(ctx.check_multi_sig([alice_sig], [alice_pk, bob_pk])).to be true
    end

    it 'check_preimage returns true' do
      expect(ctx.check_preimage('00')).to be true
    end

    it 'verify_rabin_sig returns false for arbitrary invalid inputs' do
      expect(ctx.verify_rabin_sig('a', 'b', 'c', 'd')).to be false
    end

    it 'verify_wots rejects obviously invalid inputs' do
      # Previously this mock returned true for any input; the real verifier
      # must return false for garbage. See wots_spec.rb for round-trip tests.
      expect(ctx.verify_wots('a', 'b', 'c')).to be false
    end

    it 'SLH-DSA variants all reject obviously invalid inputs' do
      # Previously these mocks returned true for any input; the real
      # verifiers must return false for garbage. See slh_dsa_spec.rb for
      # round-trip tests.
      %i[
        verify_slh_dsa_sha2_128s verify_slh_dsa_sha2_128f
        verify_slh_dsa_sha2_192s verify_slh_dsa_sha2_192f
        verify_slh_dsa_sha2_256s verify_slh_dsa_sha2_256f
      ].each do |method|
        expect(ctx.send(method, 'a', 'b', 'c')).to be false
      end
    end

    it 'blake3_compress returns a 64-char hex string' do
      result = ctx.blake3_compress('00' * 32, '00' * 64)
      expect(result.length).to eq(64)
      expect(result).to match(/\A[0-9a-f]{64}\z/)
      # Real implementation: compressing all-zero CV+block is non-zero.
      expect(result).not_to eq('00' * 32)
    end

    it 'blake3_compress is deterministic over arbitrary hex input' do
      result1 = ctx.blake3_compress('ab' * 32, 'cd' * 64)
      result2 = ctx.blake3_compress('ab' * 32, 'cd' * 64)
      expect(result1).to eq(result2)
      expect(result1.length).to eq(64)
    end

    it 'blake3_hash returns a 64-char hex string with pinned empty-input value' do
      # Empty input → official BLAKE3 KAT (standard single-block, 0..64 bytes).
      result = ctx.blake3_hash('')
      expect(result).to eq('af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262')
      expect(result.length).to eq(64)
    end

    it 'blake3_hash accepts arbitrary hex input and agrees cross-language' do
      # 'abc' hex-encoded — official BLAKE3 KAT, same value as TS and Python runtime.
      expect(ctx.blake3_hash('616263')).to eq(
        '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85'
      )
    end
  end

  # F-0139: a contract ByteString is hex whatever the Ruby String encoding,
  # so verify_ecdsa_p256/p384 must take NistECDSA's explicit-hex path. Under
  # NistECDSA's own rule a binary-encoded String is raw bytes; this pins that
  # the builtin does not inherit that rule and hash the hex text instead.
  # Also pins that a non-compressed key is a false, not a raise.
  describe 'verify_ecdsa_p256 / verify_ecdsa_p384 take hex ByteStrings' do
    [[:p256, 'prime256v1'], [:p384, 'secp384r1']].each do |c, curve|
      it "#{c}: verifies a binary-encoded hex message as hex" do
        kp = Runar::NistECDSA.public_send("#{c}_keygen")
        sig = Runar::NistECDSA.public_send("#{c}_sign", 'deadbeef', kp[:sk])
        expect(ctx.public_send("verify_ecdsa_#{c}", 'deadbeef'.b, sig, kp[:pk_compressed])).to be(true)
        expect(ctx.public_send("verify_ecdsa_#{c}", 'deadbeef', sig, kp[:pk_compressed])).to be(true)
      end

      it "#{c}: reads a binary-encoded hex signature and key as hex" do
        kp = Runar::NistECDSA.public_send("#{c}_keygen")
        sig = Runar::NistECDSA.public_send("#{c}_sign", 'deadbeef', kp[:sk])
        expect(ctx.public_send("verify_ecdsa_#{c}", 'deadbeef', sig.b, kp[:pk_compressed].b)).to be(true)
      end

      it "#{c}: returns false for the uncompressed encoding of the key" do
        kp = Runar::NistECDSA.public_send("#{c}_keygen")
        sig = Runar::NistECDSA.public_send("#{c}_sign", 'deadbeef', kp[:sk])
        group = OpenSSL::PKey::EC::Group.new(curve)
        unc = OpenSSL::PKey::EC::Point.new(group, [kp[:pk_compressed]].pack('H*'))
                                    .to_octet_string(:uncompressed).unpack1('H*')
        expect(ctx.public_send("verify_ecdsa_#{c}", 'deadbeef', sig, unc)).to be(false)
      end
    end
  end

  describe 'hash functions' do
    it 'sha256 produces correct output for known input' do
      # SHA256 of empty string
      result = ctx.sha256('')
      expect(result).to eq('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
    end

    it 'sha256 operates on hex-encoded input' do
      # SHA256 of the single byte 0xAB
      result = ctx.sha256('ab')
      expect(result.length).to eq(64) # 32 bytes = 64 hex chars
    end

    it 'ripemd160 produces correct output' do
      # RIPEMD160 of empty string
      result = ctx.ripemd160('')
      expect(result).to eq('9c1185a5c5e9fc54612808977ee8f548b2258d31')
    end

    it 'hash160 computes RIPEMD160(SHA256(data))' do
      # hash160 of empty data
      sha_empty = ctx.sha256('')
      expected = ctx.ripemd160(sha_empty)
      expect(ctx.hash160('')).to eq(expected)
    end

    it 'hash256 computes SHA256(SHA256(data))' do
      sha_empty = ctx.sha256('')
      expected = ctx.sha256(sha_empty)
      expect(ctx.hash256('')).to eq(expected)
    end

    # F-142: the compiled script accepts 0..119 bytes of `remaining` (its
    # two-block path pads to 120) and aborts on more. Proves the boundary
    # lengths equal standard SHA-256 over a chained state and that 120 is
    # refused instead of returning a digest the chain never reproduces.
    # Does not prove anything about the compiled script itself.
    describe 'sha256_finalize remaining-length band' do
      let(:first) { (0...64).to_a.pack('C*') }
      let(:state) do
        ctx.sha256_compress('6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19',
                            first.unpack1('H*'))
      end

      it 'matches standard SHA-256 at the boundary lengths 0..119' do
        [0, 1, 55, 56, 63, 64, 65, 100, 118, 119].each do |n|
          tail = (0...n).map { |i| (0xA0 + i) & 0xff }.pack('C*')
          expect(ctx.sha256_finalize(state, tail.unpack1('H*'), (64 + n) * 8))
            .to eq(Digest::SHA256.hexdigest(first + tail)), "remaining len #{n}"
        end
      end

      it 'refuses 120 bytes like the compiled script' do
        expect { ctx.sha256_finalize(state, '00' * 120, 184 * 8) }
          .to raise_error(ArgumentError, /sha256_finalize: remaining must be 0-119 bytes/)
      end
    end
  end

  describe 'math functions' do
    it 'safediv truncates toward zero' do
      expect(ctx.safediv(7, 2)).to eq(3)
      expect(ctx.safediv(-7, 2)).to eq(-3)
      expect(ctx.safediv(7, -2)).to eq(-3)
      expect(ctx.safediv(0, 5)).to eq(0)
      # The script aborts on a zero divisor (OP_0NOTEQUAL OP_VERIFY) (F-134).
      expect { ctx.safediv(5, 0) }.to raise_error(ZeroDivisionError)
    end

    it 'safemod matches Bitcoin Script behaviour' do
      expect(ctx.safemod(7, 3)).to eq(1)
      expect(ctx.safemod(-7, 3)).to eq(-1)
      expect { ctx.safemod(7, 0) }.to raise_error(ZeroDivisionError)
    end

    it 'clamp constrains values' do
      expect(ctx.clamp(5, 0, 10)).to eq(5)
      expect(ctx.clamp(-1, 0, 10)).to eq(0)
      expect(ctx.clamp(15, 0, 10)).to eq(10)
    end

    it 'sign returns -1, 0, or 1' do
      expect(ctx.sign(5)).to eq(1)
      expect(ctx.sign(0)).to eq(0)
      expect(ctx.sign(-3)).to eq(-1)
    end

    it 'pow computes exponentiation' do
      expect(ctx.pow(2, 10)).to eq(1024)
    end

    it 'sqrt computes integer square root' do
      expect(ctx.sqrt(0)).to eq(0)
      expect(ctx.sqrt(1)).to eq(1)
      expect(ctx.sqrt(4)).to eq(2)
      expect(ctx.sqrt(10)).to eq(3)
    end

    it 'gcd computes greatest common divisor' do
      expect(ctx.gcd(12, 8)).to eq(4)
      expect(ctx.gcd(-12, 8)).to eq(4)
    end

    it 'within checks half-open range' do
      expect(ctx.within(5, 0, 10)).to be true
      expect(ctx.within(10, 0, 10)).to be false
      expect(ctx.within(-1, 0, 10)).to be false
    end

    it 'bool returns true for non-zero' do
      expect(ctx.bool(1)).to be true
      expect(ctx.bool(0)).to be false
      expect(ctx.bool(-1)).to be true
    end
  end

  describe 'num2bin / bin2num' do
    it 'round-trips positive integers' do
      hex = ctx.num2bin(42, 4)
      expect(ctx.bin2num(hex)).to eq(42)
    end

    it 'round-trips negative integers' do
      hex = ctx.num2bin(-42, 4)
      expect(ctx.bin2num(hex)).to eq(-42)
    end

    it 'round-trips zero' do
      hex = ctx.num2bin(0, 4)
      expect(ctx.bin2num(hex)).to eq(0)
    end

    it 'produces correct byte length' do
      hex = ctx.num2bin(1, 8)
      expect(hex.length).to eq(16) # 8 bytes = 16 hex chars
    end

    it 'encodes in little-endian format' do
      # 256 = 0x0100 in big-endian = 0x0001 in little-endian
      hex = ctx.num2bin(256, 2)
      expect(hex).to eq('0001')
    end

    # Edge cases for sign-bit handling (Bitcoin Script number encoding).
    # The sign bit always lives in the MSB of the last byte.

    it 'num2bin(0, 1) produces a single zero byte' do
      expect(ctx.num2bin(0, 1)).to eq('00')
    end

    it 'num2bin(1, 1) produces 01' do
      expect(ctx.num2bin(1, 1)).to eq('01')
    end

    it 'num2bin(-1, 1) sets the sign bit in the only byte' do
      # 1 with sign bit set in the sole byte: 0x81
      expect(ctx.num2bin(-1, 1)).to eq('81')
    end

    it 'num2bin(-1, 2) pads correctly with sign-bit in last byte' do
      # -1 in 2 bytes: magnitude byte 0x01, sign-only byte 0x80
      expect(ctx.num2bin(-1, 2)).to eq('0180')
    end

    it 'num2bin(127, 1) encodes the largest positive 1-byte value' do
      # 0x7F -- MSB is 0, so no extra byte needed
      expect(ctx.num2bin(127, 1)).to eq('7f')
    end

    it 'num2bin(128, 2) requires a second byte to avoid sign-bit collision' do
      # 0x80 would collide with the sign bit in a single byte, so: 0x80 0x00
      expect(ctx.num2bin(128, 2)).to eq('8000')
    end

    it 'num2bin(-128, 2) sets sign bit on the extra byte' do
      # magnitude 0x80 needs its own byte; sign byte becomes 0x80 => 0x80 0x80
      expect(ctx.num2bin(-128, 2)).to eq('8080')
    end

    it 'num2bin(-128, 3) pads to requested length with sign bit in last byte' do
      # magnitude 0x80, one zero pad byte, sign-only last byte 0x80
      expect(ctx.num2bin(-128, 3)).to eq('800080')
    end

    it 'num2bin(255, 2) encodes 0xFF with a zero sign byte' do
      # 0xFF needs sign-bit space: 0xFF 0x00
      expect(ctx.num2bin(255, 2)).to eq('ff00')
    end

    it 'num2bin(-255, 2) encodes 0xFF with sign bit in last byte' do
      # 0xFF magnitude, sign bit set in last byte: 0xFF 0x80
      expect(ctx.num2bin(-255, 2)).to eq('ff80')
    end

    it 'num2bin(0, 4) pads zero to requested length' do
      expect(ctx.num2bin(0, 4)).to eq('00000000')
    end

    it 'num2bin(127, 3) pads positive 1-byte value with zero bytes' do
      expect(ctx.num2bin(127, 3)).to eq('7f0000')
    end
  end

  describe 'byte operations' do
    it 'len returns byte length of hex string' do
      expect(ctx.len('aabb')).to eq(2)
      expect(ctx.len('aabbcc')).to eq(3)
    end

    it 'cat concatenates hex strings' do
      expect(ctx.cat('aabb', 'ccdd')).to eq('aabbccdd')
    end

    it 'substr extracts byte range from hex string' do
      expect(ctx.substr('aabbccdd', 1, 2)).to eq('bbcc')
    end

    it 'left returns leftmost bytes' do
      expect(ctx.left('aabbccdd', 2)).to eq('aabb')
    end

    it 'right returns rightmost bytes' do
      expect(ctx.right('aabbccdd', 2)).to eq('ccdd')
    end

    it 'reverse_bytes reverses byte order' do
      expect(ctx.reverse_bytes('aabbccdd')).to eq('ddccbbaa')
    end
  end

  describe 'preimage extraction' do
    # N-246: extract_output_hash must return the preimage's actual
    # hashOutputs field, not the leading 32 bytes (which cover nVersion +
    # most of hashPrevouts in a real BIP-143 preimage). Mirrors the landed
    # TS fix (N-245, packages/runar-lang/src/runtime/preimage.ts) and the
    # Java fix (N-188, Preimage.extractOutputHash).
    #
    # build_preimage_hex_n246 lays out a syntactically valid BIP-143
    # preimage with a zero-length scriptCode, so every field lands at its
    # fixed offset:
    #   version(4) hashPrevouts(32) hashSequence(32) outpoint(36)
    #   scriptCodeLen(1=0x00) amount(8) sequence(4) hashOutputs(32)
    #   locktime(4) sighashType(4)
    def build_preimage_hex_n246(hash_prevouts_byte, hash_outputs_byte)
      version = '01000000'
      hash_prevouts = hash_prevouts_byte * 32
      hash_sequence = '00' * 32
      outpoint = '00' * 36
      script_code_len = '00'
      amount = '1027000000000000' # 10000 satoshis, LE int64
      sequence = 'feffffff'
      hash_outputs = hash_outputs_byte * 32
      locktime = '00000000'
      sighash_type = '41000000'
      version + hash_prevouts + hash_sequence + outpoint + script_code_len +
        amount + sequence + hash_outputs + locktime + sighash_type
    end

    # Proves extract_output_hash reads the end-relative hashOutputs window,
    # matching the compiled opcode sequence (OP_SIZE 40 OP_SUB OP_SPLIT
    # OP_NIP 32 OP_SPLIT OP_DROP), instead of echoing the leading bytes
    # (nVersion + most of hashPrevouts). Does not prove anything about
    # on-chain behaviour, which this mock never touches.
    it 'extract_output_hash returns hashOutputs, not the leading bytes' do
      preimage = build_preimage_hex_n246('aa', 'bb')
      result = ctx.extract_output_hash(preimage)
      expect(result).to eq('bb' * 32)
      expect(result).not_to eq('aa' * 32)
    end

    it 'extract_output_hash returns 32 zero bytes when preimage is too short' do
      expect(ctx.extract_output_hash('')).to eq('00' * 32)
      expect(ctx.extract_output_hash('aabb')).to eq('00' * 32) # 2 bytes = too short
      # 32 bytes (64 hex chars) is still too short: hashOutputs needs 40
      # bytes to exist (it sits 40 bytes before the end of the preimage).
      expect(ctx.extract_output_hash(ctx.hash256('deadbeef'))).to eq('00' * 32)
    end

    it 'extract_output_hash handles nil by treating it as empty string' do
      expect(ctx.extract_output_hash(nil)).to eq('00' * 32)
    end

    it 'extract_hash_prevouts returns hash256 of 72 zero bytes' do
      expected = ctx.hash256('00' * 72)
      expect(ctx.extract_hash_prevouts('anything')).to eq(expected)
      expect(ctx.extract_hash_prevouts('').length).to eq(64)
    end

    it 'extract_outpoint returns 36 zero bytes as hex' do
      result = ctx.extract_outpoint('anything')
      expect(result).to eq('00' * 36)
      expect(result.length).to eq(72) # 36 bytes = 72 hex chars
    end
  end

  describe 'assert' do
    it 'passes on truthy values' do
      expect { ctx.assert(true) }.not_to raise_error
      expect { ctx.assert(1) }.not_to raise_error
    end

    it 'raises on falsey values' do
      expect { ctx.assert(false) }.to raise_error(RuntimeError, 'runar: assertion failed')
      expect { ctx.assert(nil) }.to raise_error(RuntimeError, 'runar: assertion failed')
    end
  end

  describe 'test helpers' do
    it 'mock_sig returns ALICE real DER signature as hex' do
      sig = ctx.mock_sig
      expect(sig).to eq(Runar::TestKeys::ALICE.test_sig)
      expect(sig[0, 2]).to eq('30') # DER sequence tag
    end

    it 'mock_pub_key returns ALICE real compressed pub key as hex' do
      pk = ctx.mock_pub_key
      expect(pk).to eq(Runar::TestKeys::ALICE.pub_key)
      expect(pk.length).to eq(66) # 33 bytes = 66 hex chars
      expect(%w[02 03]).to include(pk[0, 2])
    end

    it 'check_sig(mock_sig, mock_pub_key) returns true' do
      expect(ctx.check_sig(ctx.mock_sig, ctx.mock_pub_key)).to be true
    end

    it 'mock_preimage returns 181 zero bytes as hex' do
      pre = ctx.mock_preimage
      expect(pre.length).to eq(362)
    end
  end
end
