# frozen_string_literal: true

# Stack IR to Bitcoin Script emission.
#
# Converts Stack IR (list of StackOp) to hex-encoded Bitcoin Script and
# human-readable ASM.
#
# Port of compilers/python/runar_compiler/codegen/emit.py

module RunarCompiler
  module Codegen
    # ------------------------------------------------------------------
    # Opcode table -- complete BSV opcode set
    # ------------------------------------------------------------------

    OPCODES = {
      "OP_0"                   => 0x00,
      "OP_FALSE"               => 0x00,
      "OP_PUSHDATA1"           => 0x4c,
      "OP_PUSHDATA2"           => 0x4d,
      "OP_PUSHDATA4"           => 0x4e,
      "OP_1NEGATE"             => 0x4f,
      "OP_1"                   => 0x51,
      "OP_TRUE"                => 0x51,
      "OP_2"                   => 0x52,
      "OP_3"                   => 0x53,
      "OP_4"                   => 0x54,
      "OP_5"                   => 0x55,
      "OP_6"                   => 0x56,
      "OP_7"                   => 0x57,
      "OP_8"                   => 0x58,
      "OP_9"                   => 0x59,
      "OP_10"                  => 0x5a,
      "OP_11"                  => 0x5b,
      "OP_12"                  => 0x5c,
      "OP_13"                  => 0x5d,
      "OP_14"                  => 0x5e,
      "OP_15"                  => 0x5f,
      "OP_16"                  => 0x60,
      "OP_NOP"                 => 0x61,
      "OP_IF"                  => 0x63,
      "OP_NOTIF"               => 0x64,
      "OP_ELSE"                => 0x67,
      "OP_ENDIF"               => 0x68,
      "OP_VERIFY"              => 0x69,
      "OP_RETURN"              => 0x6a,
      "OP_TOALTSTACK"          => 0x6b,
      "OP_FROMALTSTACK"        => 0x6c,
      "OP_2DROP"               => 0x6d,
      "OP_2DUP"                => 0x6e,
      "OP_3DUP"                => 0x6f,
      "OP_2OVER"               => 0x70,
      "OP_2ROT"                => 0x71,
      "OP_2SWAP"               => 0x72,
      "OP_IFDUP"               => 0x73,
      "OP_DEPTH"               => 0x74,
      "OP_DROP"                => 0x75,
      "OP_DUP"                 => 0x76,
      "OP_NIP"                 => 0x77,
      "OP_OVER"                => 0x78,
      "OP_PICK"                => 0x79,
      "OP_ROLL"                => 0x7a,
      "OP_ROT"                 => 0x7b,
      "OP_SWAP"                => 0x7c,
      "OP_TUCK"                => 0x7d,
      "OP_CAT"                 => 0x7e,
      "OP_SPLIT"               => 0x7f,
      "OP_NUM2BIN"             => 0x80,
      "OP_BIN2NUM"             => 0x81,
      "OP_SIZE"                => 0x82,
      "OP_INVERT"              => 0x83,
      "OP_AND"                 => 0x84,
      "OP_OR"                  => 0x85,
      "OP_XOR"                 => 0x86,
      "OP_EQUAL"               => 0x87,
      "OP_EQUALVERIFY"         => 0x88,
      "OP_1ADD"                => 0x8b,
      "OP_1SUB"                => 0x8c,
      "OP_2MUL"                => 0x8d, # Chronicle: multiply by 2
      "OP_2DIV"                => 0x8e, # Chronicle: divide by 2
      "OP_NEGATE"              => 0x8f,
      "OP_ABS"                 => 0x90,
      "OP_NOT"                 => 0x91,
      "OP_0NOTEQUAL"           => 0x92,
      "OP_ADD"                 => 0x93,
      "OP_SUB"                 => 0x94,
      "OP_MUL"                 => 0x95,
      "OP_DIV"                 => 0x96,
      "OP_MOD"                 => 0x97,
      "OP_LSHIFT"              => 0x98,
      "OP_RSHIFT"              => 0x99,
      "OP_BOOLAND"             => 0x9a,
      "OP_BOOLOR"              => 0x9b,
      "OP_NUMEQUAL"            => 0x9c,
      "OP_NUMEQUALVERIFY"      => 0x9d,
      "OP_NUMNOTEQUAL"         => 0x9e,
      "OP_LESSTHAN"            => 0x9f,
      "OP_GREATERTHAN"         => 0xa0,
      "OP_LESSTHANOREQUAL"     => 0xa1,
      "OP_GREATERTHANOREQUAL"  => 0xa2,
      "OP_MIN"                 => 0xa3,
      "OP_MAX"                 => 0xa4,
      "OP_WITHIN"              => 0xa5,
      "OP_RIPEMD160"           => 0xa6,
      "OP_SHA1"                => 0xa7,
      "OP_SHA256"              => 0xa8,
      "OP_HASH160"             => 0xa9,
      "OP_HASH256"             => 0xaa,
      "OP_CODESEPARATOR"       => 0xab,
      "OP_CHECKSIG"            => 0xac,
      "OP_CHECKSIGVERIFY"      => 0xad,
      "OP_CHECKMULTISIG"       => 0xae,
      "OP_CHECKMULTISIGVERIFY" => 0xaf,
      "OP_SUBSTR"              => 0xb3, # Chronicle: substring
      "OP_LEFT"                => 0xb4, # Chronicle: left N chars
      "OP_RIGHT"               => 0xb5, # Chronicle: right N chars
      "OP_LSHIFTNUM"           => 0xb6, # Chronicle: numeric left-shift
      "OP_RSHIFTNUM"           => 0xb7, # Chronicle: numeric right-shift
    }.freeze

    # ------------------------------------------------------------------
    # ConstructorSlot
    # ------------------------------------------------------------------

    # Records the byte offset of a constructor parameter placeholder.
    ConstructorSlot = Struct.new(:param_index, :byte_offset, keyword_init: true) do
      def initialize(param_index: 0, byte_offset: 0)
        super
      end
    end

    # ------------------------------------------------------------------
    # SourceMapping
    # ------------------------------------------------------------------

    # Maps an emitted opcode to a source location.
    SourceMapping = Struct.new(:opcode_index, :source_file, :line, :column, keyword_init: true) do
      def initialize(opcode_index: 0, source_file: "", line: 0, column: 0)
        super
      end
    end

    # ------------------------------------------------------------------
    # EmitResult
    # ------------------------------------------------------------------

    # Records the byte offset of a codeSepIndex placeholder (OP_0) in the
    # emitted script.  The SDK replaces it with the adjusted
    # codeSeparatorIndex at deployment time.
    CodeSepIndexSlot = Struct.new(:byte_offset, :code_sep_index, keyword_init: true) do
      def initialize(byte_offset: 0, code_sep_index: 0)
        super
      end
    end

    # N-051 -- a verify_code_part_len length field whose value is only known
    # at deploy time (a readonly constructor arg of variable width is baked
    # into the code part). The SDK overwrites the 4 bytes at +byte_offset+
    # with the deployed code-part length, little-endian. +byte_offset+ is the
    # TEMPLATE offset of the first length byte (the byte after the 04 push).
    CodePartLenSlot = Struct.new(:byte_offset, keyword_init: true) do
      def initialize(byte_offset: 0)
        super
      end
    end

    # ------------------------------------------------------------------
    # RawScriptSpan
    # ------------------------------------------------------------------

    # Records a byte range produced by a raw_script ANF node. The bytes are
    # emitted verbatim by emit_raw_bytes; the static analyzer reads these
    # spans so it can skip the contents (which are opaque, peephole-barrier-
    # protected, and not guaranteed to form a well-formed opcode stream).
    RawScriptSpan = Struct.new(:offset, :length, :in_arity, :out_arity, keyword_init: true) do
      def initialize(offset: 0, length: 0, in_arity: 0, out_arity: 0)
        super
      end
    end

    # Holds the outputs of the emission pass.
    EmitResult = Struct.new(
      :script_hex,
      :script_asm,
      :source_map,
      :constructor_slots,
      :code_sep_index_slots,
      :code_part_len_slots,
      :code_separator_index,
      :code_separator_indices,
      :raw_script_spans,
      keyword_init: true
    ) do
      def initialize(
        script_hex: "",
        script_asm: "",
        source_map: [],
        constructor_slots: [],
        code_sep_index_slots: [],
        code_part_len_slots: [],
        code_separator_index: -1,
        code_separator_indices: [],
        raw_script_spans: []
      )
        super
      end
    end

    # ------------------------------------------------------------------
    # Script number encoding
    # ------------------------------------------------------------------

    # Encode an integer as a Bitcoin Script number.
    #
    # Little-endian, sign-magnitude with sign bit in MSB.
    #
    # @param n [Integer]
    # @return [String] raw binary string of encoded bytes
    def self.encode_script_number(n)
      return "".b if n == 0

      negative = n < 0
      abs_n = n.abs

      result = []
      while abs_n > 0
        result << (abs_n & 0xFF)
        abs_n >>= 8
      end

      last_byte = result[-1]
      if (last_byte & 0x80) != 0
        if negative
          result << 0x80
        else
          result << 0x00
        end
      elsif negative
        result[-1] = last_byte | 0x80
      end

      result.pack("C*")
    end

    # ------------------------------------------------------------------
    # Push data encoding
    # ------------------------------------------------------------------

    # Encode raw bytes as a Bitcoin Script push-data operation.
    #
    # @param data [String] binary string of data bytes
    # @return [String] binary string of the encoded push-data operation
    def self.encode_push_data(data)
      length = data.bytesize

      if length == 0
        return [0x00].pack("C") # OP_0
      end

      # MINIMALDATA: single-byte values 1-16 must use OP_1..OP_16,
      # 0x81 must use OP_1NEGATE.
      # Note: 0x00 is NOT converted to OP_0 because OP_0 pushes empty []
      # not [0x00].
      if length == 1
        b = data.getbyte(0)
        if b >= 1 && b <= 16
          return [0x50 + b].pack("C") # OP_1 through OP_16
        end
        if b == 0x81
          return [0x4F].pack("C") # OP_1NEGATE
        end
      end

      if length >= 1 && length <= 75
        return [length].pack("C") + data
      end

      if length >= 76 && length <= 255
        return [0x4C, length].pack("CC") + data # OP_PUSHDATA1
      end

      if length >= 256 && length <= 65535
        return [0x4D, length & 0xFF, (length >> 8) & 0xFF].pack("CCC") + data # OP_PUSHDATA2
      end

      # OP_PUSHDATA4
      [
        0x4E,
        length & 0xFF,
        (length >> 8) & 0xFF,
        (length >> 16) & 0xFF,
        (length >> 24) & 0xFF,
      ].pack("CCCCC") + data
    end

    # ------------------------------------------------------------------
    # Push value encoding
    # ------------------------------------------------------------------

    # Convert a PushValue hash to [hex_str, asm_str].
    #
    # A PushValue is a hash with:
    #   :kind     - "bigint", "bool", or "bytes"
    #   :big_int  - Integer (for kind "bigint")
    #   :bool_val - true/false (for kind "bool")
    #   :bytes_val - binary String (for kind "bytes")
    #
    # @param value [Hash] push value descriptor
    # @return [Array(String, String)] hex string and ASM string
    def self.encode_push_value(value)
      kind = value[:kind]

      if kind == "bool"
        if value[:bool_val]
          return ["51", "OP_TRUE"]
        end
        return ["00", "OP_FALSE"]
      end

      if kind == "bigint"
        n = value[:big_int]
        raise ArgumentError, "push of kind \"bigint\" carries no value: refusing to emit a silent OP_0 for it" if n.nil?
        return encode_push_big_int(n)
      end

      if kind == "bytes"
        data = value[:bytes_val]
        raise ArgumentError, "push of kind \"bytes\" carries no value: refusing to emit a silent OP_0 for it" if data.nil?
        encoded = encode_push_data(data)
        h = bytes_to_hex(encoded)
        if data.bytesize == 0
          return [h, "OP_0"]
        end
        return [h, "<#{bytes_to_hex(data)}>"]
      end

      # F-0529: this used to return OP_0, a valid push of the wrong value.
      raise ArgumentError, "unknown push kind #{kind.inspect}: refusing to emit a silent OP_0 for it"
    end

    # Encode an integer as a push operation, using small-integer opcodes
    # where possible.
    #
    # @param n [Integer]
    # @return [Array(String, String)] hex string and ASM string
    def self.encode_push_big_int(n)
      if n == 0
        return ["00", "OP_0"]
      end

      if n == -1
        return ["4f", "OP_1NEGATE"]
      end

      if n > 0 && n <= 16
        opcode = 0x50 + n
        return [format("%02x", opcode), "OP_#{n}"]
      end

      num_bytes = encode_script_number(n)
      encoded = encode_push_data(num_bytes)
      [bytes_to_hex(encoded), "<#{bytes_to_hex(num_bytes)}>"]
    end

    # ------------------------------------------------------------------
    # Hex utility
    # ------------------------------------------------------------------

    # Convert a binary string to lowercase hex.
    #
    # @param bytes_str [String] binary string
    # @return [String] hex-encoded string
    def self.bytes_to_hex(bytes_str)
      bytes_str.unpack1("H*")
    end

    # Convert a hex string to a binary string, STRICTLY.
    #
    # N-132. This is the SECOND definition of +RunarCompiler::Codegen.hex_to_bytes+
    # in the tier — +codegen/stack.rb+ defines the same method on the same module,
    # so whichever file loads last silently wins. Both are kept strict and
    # identical rather than one being deleted, because which one is live depends
    # on a require order that neither file states; a one-sided fix would be
    # correct only by luck. See the note on the stack.rb copy for what +pack+
    # does with a malformed input and why that reached a locking script.
    #
    # @param hex_str [String] hex-encoded string, even length, hex digits only
    # @return [String] binary string
    # @raise [ArgumentError] if +hex_str+ is not well-formed hex
    def self.hex_to_bytes(hex_str)
      unless hex_str.length.even?
        raise ArgumentError, "invalid hex string length: #{hex_str.length}"
      end
      raise ArgumentError, "invalid hex string: #{hex_str.inspect}" unless hex_str.match?(/\A[0-9a-fA-F]*\z/)

      [hex_str].pack("H*")
    end

    # Encode raw bytes as a Bitcoin Script push-data operation and return the
    # result as a hex string. Used by the frontend asm() array-body encoder
    # (push('<hex>') elements).
    #
    # @param data [String] binary string of data bytes
    # @return [String] hex-encoded push-data operation
    def self.encode_push_bytes_hex(data)
      bytes_to_hex(encode_push_data(data))
    end

    # Return the single-byte encoding of a named BSV opcode (e.g. "OP_DUP"),
    # or nil if the name is unknown. Used by the frontend asm() array-body
    # encoder.
    #
    # @param name [String] opcode name
    # @return [Integer, nil]
    def self.opcode_byte(name)
      OPCODES[name]
    end

    # Number of script opcodes in a raw byte span, a push with its data counting
    # as one. This is the parse every script interpreter does, so it is what the
    # source map's opcode index has to agree with (F-0197). The span may be any
    # bytes: a push whose length or data runs past the end of the span counts as
    # one opcode and takes the rest of it.
    #
    # @param bytes [String] binary string of opcode bytes
    # @return [Integer]
    def self.count_opcodes(bytes)
      count = 0
      i = 0
      while i < bytes.bytesize
        op = bytes.getbyte(i)
        i += 1
        count += 1
        if op.between?(0x01, 0x4b)
          i += op
        elsif op.between?(0x4c, 0x4e)
          # OP_PUSHDATA1/2/4: a 1/2/4-byte little-endian length, then the data.
          len_bytes = 1 << (op - 0x4c)
          i += len_bytes + (0...len_bytes).sum { |k| (bytes.getbyte(i + k) || 0) << (8 * k) }
        end
      end
      count
    end

    # ------------------------------------------------------------------
    # Emit context (internal)
    # ------------------------------------------------------------------

    # @api private
    class EmitContext
      attr_reader :source_map, :constructor_slots, :code_sep_index_slots,
                  :code_part_len_slots,
                  :code_separator_index, :code_separator_indices,
                  :raw_script_spans

      def initialize
        @hex_parts = []
        @asm_parts = []
        @byte_length = 0
        @opcode_index = 0
        @source_map = []
        @pending_source_loc = nil
        @constructor_slots = []
        @code_sep_index_slots = []
        # N-051 -- pin length fields the SDK patches at deploy time.
        @code_part_len_slots = []
        @code_separator_index = -1
        @code_separator_indices = []
        @raw_script_spans = []
        # R-095 -- verify_code_part_len length fields awaiting back-patch.
        # Each entry is { value_byte_offset:, asm_index:, delta: }.
        @code_part_len_fixups = []
      end

      def set_source_loc(loc)
        @pending_source_loc = loc
      end

      def emit_opcode(name)
        b = OPCODES[name]
        raise ArgumentError, "unknown opcode: #{name}" if b.nil?

        if name == "OP_CODESEPARATOR"
          @code_separator_index = @byte_length
          @code_separator_indices << @byte_length
        end

        record_source_mapping
        advance_opcode_index
        append_hex(format("%02x", b))
        append_asm(name)
      end

      def emit_push(value)
        h, a = Codegen.encode_push_value(value)
        record_source_mapping
        advance_opcode_index
        append_hex(h)
        append_asm(a)
      end

      def emit_placeholder(param_index)
        byte_offset = @byte_length
        record_source_mapping
        advance_opcode_index
        append_hex("00") # OP_0 placeholder byte
        append_asm("OP_0")
        @constructor_slots << ConstructorSlot.new(
          param_index: param_index,
          byte_offset: byte_offset
        )
      end

      # R-095 -- emit the 9-byte SIZE(_codePart) pin and register its length
      # field for back-patching.
      #
      #   OP_DUP <04 LL LL LL LL> OP_BIN2NUM OP_NUMEQUAL OP_VERIFY
      #
      # `LL LL LL LL` is a FIXED-WIDTH little-endian field, not a minimal Script
      # number push: the value being patched IS the length of the script that
      # contains it, so a width that varied with the value would be
      # self-referential. OP_BIN2NUM normalises the fixed-width field back to a
      # minimal Script number so the comparison is numeric.
      #
      # `exact` is known here (the stack lowerer resolved it once every method
      # had been lowered), so only the four length bytes need patching.
      #
      # N-051 -- the comparison is ALWAYS an equality. It used to degrade to
      # OP_GREATERTHANOREQUAL when a variable-width readonly arg made the
      # deployed length unknown here, and a lower bound lets a spender claim a
      # TRUNCATED `_codePart` that ends at any 0x6a byte inside the baked value
      # (clause 8b's `rest[0] == 0x6a` is then satisfied by the script's own
      # bytes), planting attacker-chosen code in the continuation. When the
      # length is not exact at compile time, the field is recorded as a
      # `codePartLenSlots` entry and the SDK writes the real deployed code-part
      # length into it at deploy time. The template keeps the compile-time
      # lower bound, so an SDK that does not patch produces a contract whose
      # honest spends fail (funds stuck), never one that accepts a truncated
      # code part.
      #
      # @param delta [Integer] deploy-time growth of the OP_0 placeholders
      # @param exact [Boolean] true -> the value is the deployed length;
      #   false -> the SDK patches it at deploy time (codePartLenSlots)
      def emit_verify_code_part_len(delta, exact)
        emit_opcode("OP_DUP")
        # +1 skips the single-byte push header the 4-byte data push carries.
        value_byte_offset = @byte_length + 1
        asm_index = @asm_parts.length
        emit_push({ kind: "bytes", bytes_val: "\x00\x00\x00\x00".b })
        emit_opcode("OP_BIN2NUM")
        emit_opcode("OP_NUMEQUAL")
        emit_opcode("OP_VERIFY")
        @code_part_len_fixups << {
          value_byte_offset: value_byte_offset,
          asm_index: asm_index,
          delta: delta
        }
        @code_part_len_slots << CodePartLenSlot.new(byte_offset: value_byte_offset) unless exact
      end

      def emit_code_sep_index_placeholder(code_sep_idx)
        byte_offset = @byte_length
        record_source_mapping
        advance_opcode_index
        append_hex("00") # OP_0 placeholder byte
        append_asm("OP_0")
        @code_sep_index_slots << CodeSepIndexSlot.new(
          byte_offset: byte_offset,
          code_sep_index: code_sep_idx
        )
      end

      # Write a verbatim byte span emitted by a raw_bytes StackOp.
      #
      # No re-encoding takes place -- the bytes go out as supplied. The ASM
      # column shows `<raw N bytes>` so the human-readable disassembly is
      # honest about the opacity. A RawScriptSpan capturing the span's
      # offset, length, and declared stack-effect arities is recorded so the
      # static analyzer can treat the span as one opaque stack-effect step.
      #
      # The source map gets one entry for the span, at its first opcode; the
      # opcode index then moves past every opcode in the span (F-0197).
      #
      # @param bytes [String] binary string of opcode bytes
      # @param in_arity [Integer]
      # @param out_arity [Integer]
      def emit_raw_bytes(bytes, in_arity, out_arity)
        return if bytes.nil? || bytes.bytesize.zero?

        offset = @byte_length
        record_source_mapping
        @opcode_index += Codegen.count_opcodes(bytes)
        append_hex(Codegen.bytes_to_hex(bytes))
        append_asm("<raw #{bytes.bytesize} bytes>")
        @raw_script_spans << RawScriptSpan.new(
          offset: offset,
          length: bytes.bytesize,
          in_arity: in_arity,
          out_arity: out_arity
        )
      end

      def get_hex
        apply_code_part_len_fixups
        @hex_parts.join
      end

      def get_asm
        apply_code_part_len_fixups
        @asm_parts.join(" ")
      end

      private

      # Deploy-time byte growth contributed by the codeSepIndex placeholders.
      #
      # Each is a 1-byte OP_0 in the template that the SDK replaces with a push
      # of the adjusted codeSeparatorIndex. Post-R-010 that index is always 1
      # (the separator sits at offset 1 and no constructor slot precedes it),
      # which bakes as the single opcode byte OP_1 -- zero growth. The guard is
      # not decoration: if the separator ever moves, the pin's arithmetic goes
      # silently wrong and every honest spend of a variable-length-state
      # contract becomes unspendable, so fail loudly instead.
      def code_sep_index_growth
        @code_sep_index_slots.each do |slot|
          next if slot.code_sep_index == 1

          raise RuntimeError,
                "emit: codeSepIndex placeholder resolves to #{slot.code_sep_index}, not 1. " \
                "The verify_code_part_len pin assumes the post-R-010 layout (a single " \
                "OP_CODESEPARATOR at offset 1, so the placeholder bakes as OP_1 and adds " \
                "no bytes). Recompute the placeholder growth before moving the separator."
        end
        0
      end

      # R-095 -- resolve every verify_code_part_len length field.
      #
      # Runs once the whole script has been emitted, because the value each
      # field carries is the DEPLOYED length of the very script it sits in:
      #
      #     deployedCodeLen = emitted template length
      #                     + growth of the constructor-arg placeholders (delta)
      #                     + growth of the codeSepIndex placeholders (0)
      #
      # Idempotent: it overwrites a fixed-width field rather than splicing, so
      # the script's length never changes and re-running produces the same
      # bytes (get_hex and get_asm both call it).
      def apply_code_part_len_fixups
        return if @code_part_len_fixups.empty?

        code_sep_growth = code_sep_index_growth
        hex = @hex_parts.join
        @code_part_len_fixups.each do |fixup|
          deployed_len = @byte_length + fixup[:delta] + code_sep_growth
          if deployed_len.negative? || deployed_len > 0x7fffffff
            raise RuntimeError,
                  "emit: code part length #{deployed_len} does not fit the 4-byte pin field"
          end

          le = (0..3).map { |i| format("%02x", (deployed_len >> (8 * i)) & 0xff) }.join
          start = fixup[:value_byte_offset] * 2
          hex = hex[0, start] + le + hex[(start + 8)..]
          idx = fixup[:asm_index]
          @asm_parts[idx] = "<#{le}>" if idx >= 0 && idx < @asm_parts.length
        end
        @hex_parts = [hex]
      end

      def record_source_mapping
        return unless @pending_source_loc

        @source_map << SourceMapping.new(
          opcode_index: @opcode_index,
          source_file: @pending_source_loc[:file] || "",
          line: @pending_source_loc[:line] || 0,
          column: @pending_source_loc[:column] || 0
        )
      end

      def advance_opcode_index
        idx = @opcode_index
        @opcode_index += 1
        idx
      end

      def append_hex(h)
        @hex_parts << h
        @byte_length += h.length / 2
      end

      def append_asm(a)
        @asm_parts << a
      end
    end

    # ------------------------------------------------------------------
    # Emit a single StackOp (internal)
    # ------------------------------------------------------------------

    # @api private
    def self.emit_stack_op(op, ctx)
      emit_ops([op], ctx)
    end

    # Emit +root+ in order, descending into if-op arms on an explicit stack.
    #
    # N-264: this used to recurse (emit_stack_op -> emit_if -> emit_stack_op),
    # one level per nested if-op. Private methods are inlined, so a chain of D
    # helpers each calling the next under K nested ifs nests D*K if-ops, too
    # deep for the VM stack. Each op is emitted in the same order with the
    # same source-location bookkeeping as before: an op's location is set
    # before it, cleared after it, and an if-op's OP_ELSE / OP_ENDIF are
    # emitted under whatever location its last arm op left.
    #
    # @api private
    def self.emit_ops(root, ctx)
      # Frames: [ops, next index, arm (:root / :then / :else), else ops].
      stack = [[root, 0, :root, nil]]
      until stack.empty?
        frame = stack.last
        ops, i, arm, else_ops = frame
        if i < ops.length
          frame[1] = i + 1
          op = ops[i]
          # Propagate source location from StackOp to the emit context
          ctx.set_source_loc(op[:source_loc]) if op[:source_loc]
          if op[:op] == "if"
            # An OP_IF / OP_ELSE / OP_ENDIF structure: the arms follow.
            ctx.emit_opcode("OP_IF")
            stack.push([op[:then] || [], 0, :then, op[:else_ops] || []])
            next
          end
          emit_leaf_op(op, ctx)
          # Clear after emitting so the location doesn't leak to the next op
          ctx.set_source_loc(nil)
          next
        end
        stack.pop
        next if arm == :root

        if arm == :then && !else_ops.empty?
          ctx.emit_opcode("OP_ELSE")
          stack.push([else_ops, 0, :else, nil])
          next
        end
        ctx.emit_opcode("OP_ENDIF")
        # The if-op is done: clear its location like any other op's.
        ctx.set_source_loc(nil)
      end
    end

    # Emit one op that is not an if-op.
    #
    # @api private
    def self.emit_leaf_op(op, ctx)
      case op[:op]
      when "push"
        ctx.emit_push(op[:value])
      when "dup"
        ctx.emit_opcode("OP_DUP")
      when "swap"
        ctx.emit_opcode("OP_SWAP")
      when "roll"
        ctx.emit_opcode("OP_ROLL")
      when "pick"
        ctx.emit_opcode("OP_PICK")
      when "drop"
        ctx.emit_opcode("OP_DROP")
      when "nip"
        ctx.emit_opcode("OP_NIP")
      when "over"
        ctx.emit_opcode("OP_OVER")
      when "rot"
        ctx.emit_opcode("OP_ROT")
      when "tuck"
        ctx.emit_opcode("OP_TUCK")
      when "opcode"
        ctx.emit_opcode(op[:code])
      when "placeholder"
        ctx.emit_placeholder(op[:param_index] || 0)
      when "raw_bytes"
        # Opaque opcode-byte span from a raw_script ANF node. Written
        # verbatim with no re-encoding; the declared arities are recorded
        # into the artifact's rawScriptSpans so the analyzer can treat the
        # span as one opaque stack-effect step.
        ctx.emit_raw_bytes(op[:raw_bytes], op[:in_arity] || 0, op[:out_arity] || 0)
      when "verify_code_part_len"
        # R-095: pin SIZE(_codePart) against the code part's own deployed byte
        # length. Fixed-width field, back-patched after the whole script exists;
        # always OP_NUMEQUAL, and a deploy-time slot when not exact (N-051).
        ctx.emit_verify_code_part_len(op[:code_part_len_delta] || 0,
                                      op[:code_part_len_exact] || false)
      when "push_codesep_index"
        # Emit an OP_0 placeholder that the SDK will replace with the
        # adjusted codeSeparatorIndex at runtime.
        code_sep_idx = ctx.code_separator_index >= 0 ? ctx.code_separator_index : 0
        ctx.emit_code_sep_index_placeholder(code_sep_idx)
      else
        raise ArgumentError, "unknown stack op: #{op[:op]}"
      end
    end

    # ------------------------------------------------------------------
    # Method dispatch
    # ------------------------------------------------------------------

    # Emit a method selector preamble for multi-method contracts.
    #
    # @api private
    def self.emit_method_dispatch(methods, ctx)
      methods.each_with_index do |method, i|
        is_last = i == methods.length - 1

        if !is_last
          ctx.emit_opcode("OP_DUP")
          ctx.emit_push({ kind: "bigint", big_int: i })
          ctx.emit_opcode("OP_NUMEQUAL")
          ctx.emit_opcode("OP_IF")
          ctx.emit_opcode("OP_DROP")
        else
          # Last method -- verify the index matches (fail-closed for invalid selectors)
          ctx.emit_push({ kind: "bigint", big_int: i })
          ctx.emit_opcode("OP_NUMEQUALVERIFY")
        end

        method[:ops].each { |op| emit_stack_op(op, ctx) }

        if !is_last
          ctx.emit_opcode("OP_ELSE")
        end
      end

      # Close all nested OP_IF/OP_ELSE blocks
      (methods.length - 1).times do
        ctx.emit_opcode("OP_ENDIF")
      end
    end

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    # Convert a list of StackMethods into Bitcoin Script hex and ASM.
    #
    # For contracts with multiple public methods, generates a method dispatch
    # preamble using OP_IF/OP_ELSE chains.
    #
    # Note: peephole optimization (VERIFY combinations, SWAP elimination) is
    # handled by optimize_stack_ops in optimizer.rb, which runs before emit.
    #
    # @param methods [Array<Hash>] list of stack method hashes, each with
    #   :name [String] and :ops [Array<Hash>]
    # @return [EmitResult]
    def self.emit(methods)
      ctx = EmitContext.new

      # Filter to public methods (exclude constructor)
      public_methods = methods.reject { |m| m[:name] == "constructor" }

      if public_methods.empty?
        return EmitResult.new(
          script_hex: "",
          script_asm: "",
          source_map: [],
          constructor_slots: [],
          code_sep_index_slots: []
        )
      end

      # R-010 / CL-BUG-091: a contract that authenticates a `_codePart` witness
      # gets ONE OP_CODESEPARATOR, at offset 1 of the locking script, behind a
      # single OP_NOP. Contracts with no `_codePart` keep the pre-R-010
      # per-method separators (emitted by _lower_check_preimage) instead. Emitting it per method (at the method's entry) hid the dispatch
      # preamble and every preceding method body from scriptCode — exactly the
      # bytes the spender-supplied `_codePart` witness claims to reproduce.
      #
      # Offset 1, not 0: implementations that store "index of the last executed
      # OP_CODESEPARATOR" in a zero-initialised field cannot tell "separator at
      # offset 0" from "no separator seen" and fall back to the whole script
      # (the BSV go-sdk interpreter does exactly this). Offset 1 keeps every
      # implementation on the same side of that guard, and costs one byte.
      if public_methods.any? { |m| m[:needs_code_separator] }
        ctx.emit_opcode("OP_NOP")
        ctx.emit_opcode("OP_CODESEPARATOR")
      end

      if public_methods.length == 1
        # Single public method -- no dispatch needed
        public_methods[0][:ops].each { |op| emit_stack_op(op, ctx) }
      else
        # Multiple public methods -- emit dispatch table
        emit_method_dispatch(public_methods, ctx)
      end

      EmitResult.new(
        script_hex: ctx.get_hex,
        script_asm: ctx.get_asm,
        source_map: ctx.source_map,
        constructor_slots: ctx.constructor_slots,
        code_sep_index_slots: ctx.code_sep_index_slots,
        code_part_len_slots: ctx.code_part_len_slots,
        code_separator_index: ctx.code_separator_index,
        code_separator_indices: ctx.code_separator_indices,
        raw_script_spans: ctx.raw_script_spans
      )
    end

    # Emit a single method's ops. Useful for testing.
    #
    # @param method [Hash] stack method hash with :name and :ops
    # @return [EmitResult]
    def self.emit_method(method)
      ctx = EmitContext.new

      method[:ops].each { |op| emit_stack_op(op, ctx) }

      EmitResult.new(
        script_hex: ctx.get_hex,
        script_asm: ctx.get_asm,
        source_map: ctx.source_map,
        constructor_slots: ctx.constructor_slots,
        code_sep_index_slots: ctx.code_sep_index_slots,
        code_part_len_slots: ctx.code_part_len_slots,
        code_separator_index: ctx.code_separator_index,
        code_separator_indices: ctx.code_separator_indices,
        raw_script_spans: ctx.raw_script_spans
      )
    end
  end
end
