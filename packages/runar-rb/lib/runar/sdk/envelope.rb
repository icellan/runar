# frozen_string_literal: true

require 'digest'
require 'json'
require_relative '../ecdsa'

# Signed-broadcast wire protocol for overlay apps. Byte-compatible with the
# TypeScript reference implementation in
# `packages/runar-sdk/src/envelope.ts`.

module Runar
  module SDK
    module Envelope
      VERIFY_REASONS = %w[
        missing-fields expired bad-json envelope-mismatch bad-sig pubkey-not-allowed too-large
      ].freeze

      # Envelope DoS-bound caps. Mirror InputLimits.{MAX_IR_BYTES,
      # MAX_STRING_BYTES} from the TS schema package. Reject envelopes
      # whose string fields exceed their InputLimits cap BEFORE running
      # JSON parse / hashing / ECDSA verify — those operations are linear
      # in input size and a pathological 100 MB payload would otherwise
      # pin the worker. BUG-008 follow-up.
      MAX_ENVELOPE_PAYLOAD_BYTES = 16 * 1024 * 1024  # 16 MiB
      MAX_ENVELOPE_FIELD_BYTES = 4 * 1024 * 1024     # 4 MiB

      # Maximum payload nesting +verify_envelope+ will parse: the number of containers
      # enclosing a value, 1-based, outermost = 1. 100 is accepted, 101 is rejected.
      # R-260.
      #
      # Without an explicit bound the limit was whatever each tier's stock JSON library
      # imposed, and those differ. Measured on ONE envelope, payload
      # {"deep":<N-deep array>,...}: ruby flipped to bad-json at total depth 101
      # (JSON.parse default max_nesting: 100) and rust at 128 (serde_json
      # RECURSION_LIMIT); ts, go, python and zig accepted every depth probed (zig's
      # iterative scanner took 100001 without complaint); and java threw
      # StackOverflowError straight OUT of verify -- its hand-written parser is
      # recursive with no cap and verify catches Exception, not Error -- at ~5000 deep
      # on a default JVM stack and ~1000 deep under -Xss512k, i.e. a contract escape on
      # unauthenticated input whose threshold was a JVM launch flag rather than a
      # protocol property.
      #
      # 100 is Ruby's native JSON.parse default EXACTLY and sits 27 below rust's 127,
      # so no tier has to hand-roll or reconfigure its parser to stay inside it. It is
      # also far above what the wire needs: the deepest of the 213 checked-in
      # conformance artifacts is depth 15 and conformance/sdk-envelope/fixtures.json
      # tops out at 6. The number is deliberately the SAME as canonicalJson's emit-side
      # bound: if parse were the smaller of the two, a tier could emit a legal,
      # correctly-signed envelope that another tier is physically unable to parse.
      #
      # The guard runs on the payload TEXT, immediately before the stock parser, and is
      # a flat non-recursive bracket scan so the guard itself cannot overflow.
      MAX_ENVELOPE_PAYLOAD_DEPTH = 100

      # Does the payload text nest deeper than MAX_ENVELOPE_PAYLOAD_DEPTH?
      #
      # Counts the maximum number of simultaneously-open {/[ containers, skipping
      # anything inside a JSON string (so a value of "[[[[..." is not nesting). The
      # scan is FLAT -- no recursion -- which is the point: a guard that recursed
      # would overflow on exactly the input it exists to reject. It bails out the
      # instant the bound is passed, so a 200 KB bracket bomb costs a few hundred
      # bytes of scanning.
      #
      # This does not validate JSON; malformed input still falls through to the real
      # parser and its own bad-json rejection.
      def self.payload_exceeds_max_depth?(payload)
        depth = 0
        in_string = false
        escaped = false
        payload.each_byte do |b|
          if in_string
            if escaped
              escaped = false
            elsif b == 0x5c # backslash
              escaped = true
            elsif b == 0x22 # quote
              in_string = false
            end
            next
          end
          case b
          when 0x22 # quote
            in_string = true
          when 0x7b, 0x5b # { [
            depth += 1
            return true if depth > MAX_ENVELOPE_PAYLOAD_DEPTH
          when 0x7d, 0x5d # } ]
            depth -= 1 if depth.positive?
          end
        end
        false
      end

      # Is there a '/' (0x2F) outside a JSON string in +payload+? JSON has no
      # comments, so such a byte means the text is not JSON even when Ruby's
      # JSON.parse would accept it as a comment.
      def self.payload_has_slash_outside_string?(payload)
        in_string = false
        i = 0
        n = payload.bytesize
        while i < n
          b = payload.getbyte(i)
          if in_string
            if b == 0x5c # backslash: skip the escaped byte
              i += 1
            elsif b == 0x22
              in_string = false
            end
          elsif b == 0x22
            in_string = true
          elsif b == 0x2f
            return true
          end
          i += 1
        end
        false
      end

      # R2-DUPKEY. Does any object in +payload+ carry the same key twice?
      #
      # JSON.parse keeps the LAST of two equal keys, so a payload
      # {"nonce":1,"nonce":<outer>} verified ok here while a keep-first tier
      # said envelope-mismatch. Runs only on text JSON.parse has ACCEPTED (and
      # the depth guard has bounded), so it can read the grammar directly. Keys
      # are compared after unescaping -- each key's quoted text goes back
      # through JSON.parse -- so "a" and "\u0061" collide. One key set per open
      # object: the same key in sibling or nested objects is not a duplicate.
      # Flat scan over bytes; every delimiter is ASCII, and no UTF-8
      # continuation byte can equal one.
      def self.payload_has_duplicate_key?(payload)
        frames = [] # nil = array, Hash = { keys: {}, expect_key: bool }
        i = 0
        n = payload.bytesize
        while i < n
          b = payload.getbyte(i)
          case b
          when 0x22 # quote: scan to the closing quote
            j = i + 1
            while j < n
              c = payload.getbyte(j)
              break if c == 0x22
              j += c == 0x5c ? 2 : 1
            end
            top = frames.last
            if top && top[:expect_key]
              key = JSON.parse(payload.byteslice(i, j - i + 1).force_encoding(Encoding::UTF_8))
              return true if top[:keys].key?(key)
              top[:keys][key] = true
              top[:expect_key] = false
            end
            i = j
          when 0x7b # {
            frames.push({ keys: {}, expect_key: true })
          when 0x5b # [
            frames.push(nil)
          when 0x7d, 0x5d # } ]
            frames.pop
          when 0x2c # ,
            frames.last[:expect_key] = true if frames.last
          end
          i += 1
        end
        false
      end

      # ---------------------------------------------------------------------
      # CanonicalJSON
      # ---------------------------------------------------------------------

      # Serialise +value+ to RFC 8785 / JCS canonical JSON. Sorted object keys
      # (UTF-16 code-unit order), no whitespace, ES-style number formatting.
      # Bounds the nesting +canonical_json+ will EMIT: the number of containers
      # enclosing a value, 1-based, outermost = 1. 100 is accepted, 101 rejected.
      #
      # Deliberately the same number +verify_envelope+ enforces on the parse
      # side (MAX_ENVELOPE_PAYLOAD_DEPTH) -- if emit allowed more than parse,
      # this tier could produce a legal, correctly-signed envelope another tier
      # is physically unable to read. It is NOT the compiler's IR nesting bound
      # (512): that serves the --ir loader, which reads a trusted local file
      # rather than unauthenticated wire input. R-260.
      #
      # canonical_json's byte guards reuse the envelope caps rather than
      # restating the numbers, so emit and parse cannot drift apart: a single
      # string field is bounded by MAX_ENVELOPE_FIELD_BYTES (4 MiB) and the
      # finished document by MAX_ENVELOPE_PAYLOAD_BYTES (16 MiB).
      MAX_WIRE_NESTING = 100

      # Raises ArgumentError if nesting exceeds MAX_WIRE_NESTING, a single
      # string exceeds MAX_ENVELOPE_FIELD_BYTES, the finished document exceeds
      # MAX_ENVELOPE_PAYLOAD_BYTES, or an integer lies outside
      # -(2^53-1)..2^53-1 (pass a larger value as a string, F-0056).
      def self.canonical_json(value)
        out = String.new
        canonical_append(out, value, 1)
        # G3: total output guard, on the finished document's byte length.
        if out.bytesize > MAX_ENVELOPE_PAYLOAD_BYTES
          raise ArgumentError,
                "canonical JSON: output exceeds #{MAX_ENVELOPE_PAYLOAD_BYTES} bytes (actual #{out.bytesize})"
        end
        if unsafe_integer_token?(out)
          raise ArgumentError,
                'canonical JSON: an integer outside -(2^53-1)..2^53-1 is not allowed on the wire; pass it as a string'
        end
        out
      end

      MAX_SAFE_INTEGER_DIGITS = ((2**53) - 1).to_s.freeze
      private_constant :MAX_SAFE_INTEGER_DIGITS

      # Does JSON text hold an integer token outside -(2^53-1)..2^53-1 (I-JSON,
      # RFC 7493 section 2.2)? An integer token is an optional '-' and digits,
      # with no fraction and no exponent; digits inside a string do not count.
      # The text must be valid JSON. F-0056.
      def self.unsafe_integer_token?(text)
        limit = MAX_SAFE_INTEGER_DIGITS.length
        n = text.bytesize
        i = 0
        while i < n
          b = text.getbyte(i)
          if b == 0x22 # quote: skip the string
            i += 1
            while i < n && (c = text.getbyte(i)) != 0x22
              i += c == 0x5c ? 2 : 1
            end
            i += 1
          elsif b == 0x2d || b.between?(0x30, 0x39) # - or a digit
            start = b == 0x2d ? i + 1 : i
            i = start
            i += 1 while i < n && text.getbyte(i).between?(0x30, 0x39)
            finish = i
            i += 1 while i < n && '0123456789+-.eE'.include?(text.getbyte(i).chr)
            next if i > finish # a fraction or an exponent: not an integer token

            digits = text.byteslice(start, finish - start)
            return true if digits.length > limit || (digits.length == limit && digits > MAX_SAFE_INTEGER_DIGITS)
          else
            i += 1
          end
        end
        false
      end
      private_class_method :unsafe_integer_token?

      # +depth+ is the 1-based nesting level of the container being written
      # (outermost = 1); scalars ignore it.
      def self.canonical_append(out, value, depth)
        case value
        when nil
          out << 'null'
        when true
          out << 'true'
        when false
          out << 'false'
        when Integer
          out << value.to_s
        when Float
          raise ArgumentError, 'canonical JSON: non-finite number' unless value.finite?
          if value.zero?
            out << '0'
          else
            # Ruby's Float#to_s ("1.0e+21") diverges from ECMA-262
            # Number::toString ("1e+21") for the scientific cases needed by
            # RFC 8785 §3.2.2.3 (audit D5). Run the spec algorithm directly.
            out << format_ecma262_double(value)
          end
        when String
          append_json_string(out, value)
        when Array
          # G1: depth guard on entry to the container, before children.
          raise ArgumentError, "canonical JSON: nesting exceeds #{MAX_WIRE_NESTING}" if depth > MAX_WIRE_NESTING

          out << '['
          value.each_with_index do |e, i|
            out << ',' unless i.zero?
            canonical_append(out, e, depth + 1)
          end
          out << ']'
        when Hash
          # G1: depth guard on entry to the container, before children.
          raise ArgumentError, "canonical JSON: nesting exceeds #{MAX_WIRE_NESTING}" if depth > MAX_WIRE_NESTING

          # any?, not find: a nil or false key is itself falsy.
          bad_key = ->(k) { !k.is_a?(String) && !k.is_a?(Symbol) }
          if value.keys.any?(&bad_key)
            raise KeyError, "canonical JSON: object key #{value.keys.find(&bad_key).inspect} is not a String or Symbol"
          end

          # Sort keys by UTF-16 code-unit order.
          entries = unique_string_keys(value).sort_by { |k, _| k.encode('UTF-16BE').bytes }
          out << '{'
          first = true
          entries.each do |k, v|
            out << ',' unless first
            first = false
            append_json_string(out, k)
            out << ':'
            canonical_append(out, v, depth + 1)
          end
          out << '}'
        else
          raise TypeError, "canonical JSON: unsupported type #{value.class}"
        end
      end

      # +hash+ with every key as a String. Raises ArgumentError when two keys
      # have the same JSON form ("k" and :k, or one text in two encodings):
      # keeping either one would sign data the caller did not pass (F-0248).
      def self.unique_string_keys(hash)
        seen = {}
        hash.each_with_object({}) do |(key, value), out|
          name = key.to_s
          form = name.encode('UTF-16BE')
          raise ArgumentError, "canonical JSON: duplicate object key #{name.inspect}" if seen[form]

          seen[form] = true
          out[name] = value
        end
      end
      private_class_method :unique_string_keys

      def self.append_json_string(out, str)
        # G2: string-byte guard on the RAW input, before escaping, so the bound
        # is about the caller's data rather than about how much the escaper
        # inflated it. Object KEYS route through here too, so an oversized key
        # is rejected the same way an oversized value is.
        if str.bytesize > MAX_ENVELOPE_FIELD_BYTES
          raise ArgumentError,
                "canonical JSON: string exceeds #{MAX_ENVELOPE_FIELD_BYTES} bytes (actual #{str.bytesize})"
        end

        out << '"'
        # Normalise to UTF-8 so each_char yields scalar values. UTF-16BE /
        # ASCII-8BIT inputs are valid Ruby strings but each_char on them
        # behaves byte-pair-wise (UTF-16BE) or byte-wise (BINARY) — both
        # break the codepoint loop below. The encode also surfaces ill-
        # formed sequences as Encoding::UndefinedConversionError /
        # InvalidByteSequenceError, which we catch and turn into the typed
        # canonical-JSON error.
        utf8 = if str.encoding == Encoding::UTF_8
                 str
               else
                 begin
                   str.encode(Encoding::UTF_8)
                 rescue Encoding::UndefinedConversionError,
                        Encoding::InvalidByteSequenceError,
                        Encoding::ConverterNotFoundError => e
                   raise ArgumentError,
                         "canonical JSON: malformed Unicode string (#{e.class}: #{e.message})"
                 end
               end
        unless utf8.valid_encoding?
          raise ArgumentError, 'canonical JSON: malformed Unicode string (invalid UTF-8)'
        end
        utf8.each_char do |c|
          cp = c.ord
          # RFC 8785 §3.2.2.2: lone surrogates (U+D800..U+DFFF) are not
          # valid scalar values and MUST be rejected. Even if a tier's
          # safe string type permits the codepoint, canonical_json refuses
          # to emit it (audit D6).
          if cp >= 0xD800 && cp <= 0xDFFF
            raise ArgumentError,
                  format('canonical JSON: lone surrogate U+%04X in string', cp)
          end
          case c
          when '"' then out << '\\"'
          when '\\' then out << '\\\\'
          when "\b" then out << '\\b'
          when "\f" then out << '\\f'
          when "\n" then out << '\\n'
          when "\r" then out << '\\r'
          when "\t" then out << '\\t'
          else
            if cp < 0x20
              out << format('\\u%04x', cp)
            else
              out << c
            end
          end
        end
        out << '"'
      end

      # Format a finite Float per ECMA-262 §6.1.6.1.13 Number::toString so
      # the wire output matches the TS reference (and every other SDK tier)
      # byte-for-byte. Ruby's Float#to_s emits "1.0e+21" / "1.0e-300" which
      # diverges from JS "1e+21" / "1e-300" (audit D5).
      def self.format_ecma262_double(x)
        return '0' if x.zero?
        return "-#{format_ecma262_double(-x)}" if x.negative?
        # Ruby's Float#to_s prints a shortest-roundtrip decimal. For very
        # large/small values it emits "1.0e+21" / "1.0e-300"; for typical
        # ones, "15000000000.0" or "0.5". We re-derive (digits, k) from the
        # surface form and re-emit per the ECMA rules.
        s = x.to_s
        m_idx = s =~ /[eE]/
        if m_idx
          mantissa = s[0...m_idx]
          exp_part = s[(m_idx + 1)..].to_i
        else
          mantissa = s
          exp_part = 0
        end
        if (dot_idx = mantissa.index('.'))
          int_part = mantissa[0...dot_idx]
          frac_part = mantissa[(dot_idx + 1)..]
        else
          int_part = mantissa
          frac_part = ''
        end
        raw_digits = int_part + frac_part
        # Strip leading zeros (they shift k down).
        leading_zeros = 0
        leading_zeros += 1 while leading_zeros < raw_digits.length && raw_digits[leading_zeros] == '0'
        trimmed = raw_digits[leading_zeros..]
        # Strip trailing zeros to land on significant digits only.
        digits = trimmed.sub(/0+\z/, '')
        return '0' if digits.empty?
        k = int_part.length - leading_zeros + exp_part
        s_len = digits.length
        if k >= s_len && k <= 21
          return digits + ('0' * (k - s_len))
        end
        if k.positive? && k <= 21
          return "#{digits[0...k]}.#{digits[k..]}"
        end
        if k > -6 && k <= 0
          return "0.#{'0' * (-k)}#{digits}"
        end
        exp = k - 1
        exp_str = exp.negative? ? "e-#{-exp}" : "e+#{exp}"
        if s_len == 1
          "#{digits}#{exp_str}"
        else
          "#{digits[0]}.#{digits[1..]}#{exp_str}"
        end
      end

      # ---------------------------------------------------------------------
      # SignedEnvelope
      # ---------------------------------------------------------------------

      # Wire format for a signed broadcast payload.
      SignedEnvelope = Struct.new(:payload, :sig, :pubkey, :nonce, :expiresAt) do
        def to_h
          {
            'payload' => payload,
            'sig' => sig,
            'pubkey' => pubkey,
            'nonce' => nonce,
            'expiresAt' => expiresAt
          }
        end

        # Copy the five fields. A field that is missing (nil) or has a wrong
        # type is kept as it is, not converted: verify_envelope refuses it with
        # missing-fields (F-0061).
        def self.from_h(h)
          new(h['payload'], h['sig'], h['pubkey'], h['nonce'], h['expiresAt'])
        end
      end

      # Sign an envelope around +data+. +signer+ must be a callable
      # (#call(digest_bytes) -> der_bytes) producing raw-ECDSA DER over the
      # 32-byte sha256 digest. +pubkey_hex+ is the 66-char compressed pubkey.
      def self.sign_envelope(data:, signer:, pubkey:, ttl_ms: 30_000, now_ms: nil)
        nonce = now_ms || (Time.now.to_f * 1000).to_i
        expires_at = nonce + ttl_ms
        merged = unique_string_keys(data).merge('nonce' => nonce, 'expiresAt' => expires_at)
        payload = canonical_json(merged)
        digest = Digest::SHA256.digest(payload)
        sig_bytes = signer.call(digest)
        SignedEnvelope.new(payload, sig_bytes.unpack1('H*'), pubkey, nonce, expires_at)
      end

      # An Integer or Float that is not 0 and fits a finite double: what
      # TypeScript accepts for an outer nonce / expiresAt (F-0061).
      def self.nonzero_number?(value)
        (value.is_a?(Integer) || value.is_a?(Float)) && value != 0 && value.to_f.finite?
      end
      private_class_method :nonzero_number?

      # Verify a signed envelope. Returns a Hash with :ok (bool),
      # :reason (one of VERIFY_REASONS or nil), and :data (parsed payload
      # or nil).
      def self.verify_envelope(envelope:, expected_keys: nil, clock_skew_ms: 5_000, now_ms: nil)
        # 0. DoS-bound size guard. Mirrors the TS 'too-large' rejection at
        #    sdk/envelope.ts:104. BUG-008 follow-up.
        if envelope.is_a?(SignedEnvelope)
          payload_bytes = envelope.payload.is_a?(String) ? envelope.payload.bytesize : 0
          if payload_bytes > MAX_ENVELOPE_PAYLOAD_BYTES
            return { ok: false, reason: 'too-large', data: nil }
          end
          if envelope.sig.is_a?(String) && envelope.sig.bytesize > MAX_ENVELOPE_FIELD_BYTES
            return { ok: false, reason: 'too-large', data: nil }
          end
          if envelope.pubkey.is_a?(String) && envelope.pubkey.bytesize > MAX_ENVELOPE_FIELD_BYTES
            return { ok: false, reason: 'too-large', data: nil }
          end
        end

        # 1. Field presence + types.
        unless envelope.is_a?(SignedEnvelope) &&
               [envelope.payload, envelope.sig, envelope.pubkey].all? { |s| s.is_a?(String) && !s.empty? } &&
               nonzero_number?(envelope.nonce) && nonzero_number?(envelope.expiresAt)
          return { ok: false, reason: 'missing-fields', data: nil }
        end

        now = now_ms || (Time.now.to_f * 1000).to_i

        # 2. Expiry.
        return { ok: false, reason: 'expired', data: nil } if envelope.expiresAt < (now - clock_skew_ms)

        # 3. Parse payload.
        #
        # R-260: bound nesting on the TEXT, before JSON.parse, so the answer is
        # an explicit protocol rule rather than this tier's library DEFAULT
        # (max_nesting: 100) — which happens to agree today but is a default a
        # caller or a gem upgrade can move. Same bound and same reason in all
        # seven tiers.
        return { ok: false, reason: 'bad-json', data: nil } if payload_exceeds_max_depth?(envelope.payload)

        # R3-GO-UTF8: the payload must be well-formed UTF-8. JSON.parse keeps
        # invalid bytes as they are, so a signed payload carrying 0xFF, an
        # overlong or a truncated sequence verified ok here while Zig's
        # std.json refuses it. Checked on the raw bytes: a BINARY-tagged string
        # reports valid_encoding? true whatever it holds.
        return { ok: false, reason: 'bad-json', data: nil } unless envelope.payload.b.force_encoding(Encoding::UTF_8).valid_encoding?

        # Ruby's JSON.parse (json >= 2.7) accepts /* */ and // comments by
        # default; RFC 8259 has none and the other six tiers refuse them. A
        # comment can also hide a quote from the duplicate-key scanner below
        # (cj3). '/' outside a string is never JSON, so refuse it up front.
        return { ok: false, reason: 'bad-json', data: nil } if payload_has_slash_outside_string?(envelope.payload)

        parsed = nil
        begin
          parsed = JSON.parse(envelope.payload)
        rescue JSON::ParserError
          return { ok: false, reason: 'bad-json', data: nil }
        end
        return { ok: false, reason: 'bad-json', data: nil } unless parsed.is_a?(Hash)
        # R2-DUPKEY: a duplicate key is bad-json, decided here with every other
        # parse failure (after expired, before envelope-mismatch).
        return { ok: false, reason: 'bad-json', data: nil } if payload_has_duplicate_key?(envelope.payload)

        # 4. Inner nonce / expiresAt must match outer fields. GK-BUG-009: and
        #    each must be a JSON integer token. JSON.parse gives an Integer
        #    only for an integer token (1.0 / 1e3 are Floats that compare == to
        #    the Integer). F-0056: no integer anywhere in the payload may lie
        #    outside -(2^53-1)..2^53-1, where TypeScript reads a rounded value
        #    and the other tiers the exact one.
        if unsafe_integer_token?(envelope.payload) ||
           !parsed['nonce'].is_a?(Integer) || !parsed['expiresAt'].is_a?(Integer) ||
           parsed['nonce'] != envelope.nonce || parsed['expiresAt'] != envelope.expiresAt
          return { ok: false, reason: 'envelope-mismatch', data: parsed }
        end

        # 5. ECDSA verify (raw, no re-hashing).
        begin
          sig_bytes = [envelope.sig].pack('H*')
          pk_bytes = [envelope.pubkey].pack('H*')
        rescue StandardError
          return { ok: false, reason: 'bad-sig', data: parsed }
        end
        digest = Digest::SHA256.digest(envelope.payload)
        # F-138: plain ECDSA, no BIP-62 low-S rule — the TS reference (and
        # every other tier) accepts a high-S envelope signature.
        unless Runar::ECDSA.ecdsa_verify(sig_bytes, pk_bytes, digest, low_s: false, sighash_byte: false)
          return { ok: false, reason: 'bad-sig', data: parsed }
        end

        # 6. Allowlist.
        if expected_keys && !expected_keys.include?(envelope.pubkey)
          return { ok: false, reason: 'pubkey-not-allowed', data: parsed }
        end

        { ok: true, reason: nil, data: parsed }
      end
    end
  end
end
