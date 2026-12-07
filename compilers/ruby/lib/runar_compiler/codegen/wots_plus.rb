# frozen_string_literal: true

# verifyWOTSPlus: RFC 8391 WOTS+ (WOTSP-SHA2_256) verification with the XMSS
# L-tree, for the Runar Ruby stack lowerer.
#
# Op-for-op port of the TS reference
# packages/runar-compiler/src/passes/wots-plus-codegen.ts -- see that file for
# the scheme, the stack layout and the size notes.
#
# emit_verify_wots_plus: [msg(32), sig(2144), pubkey(104)] -> [bool]
#   pubkey = pubSeed(32) || otsAddress(20) || ltreeAddress(20) || leaf(32)

module RunarCompiler
  module Codegen
    module WOTSPlus
      N = 32
      LEN = 67
      LEN1 = 64
      SIG_BYTES = LEN * N # 2144
      ADDRESS_BYTES = 20

      def self.op(code)
        { op: "opcode", code: code }
      end

      def self.int(n)
        { op: "push", value: { kind: "bigint", big_int: n } }
      end

      def self.bytes(b)
        { op: "push", value: { kind: "bytes", bytes_val: b.pack("C*") } }
      end

      def self.swap
        { op: "swap" }
      end

      def self.drop
        { op: "drop" }
      end

      def self.be4(x)
        [x].pack("N").bytes
      end

      private_class_method :op, :int, :bytes, :swap, :drop, :be4

      # One WOTS+ chain. Entry: Z P sig csum endpts digit; exit: Z P sigRest csum' endpts'.
      def self.emit_chain(e, chain_index)
        [op("OP_DUP"), int(15), swap, op("OP_SUB"), op("OP_TOALTSTACK"),
         swap, op("OP_TOALTSTACK"),
         swap, op("OP_TOALTSTACK"),
         swap, int(N), op("OP_SPLIT"), op("OP_TOALTSTACK"),
         int(2), op("OP_PICK"), bytes(be4(chain_index)), op("OP_CAT"), swap].each { |o| e.call(o) }
        15.times do |step|
          e.call(int(2))
          e.call(op("OP_PICK"))
          if step.zero?
            e.call(op("OP_NOT"))
          else
            e.call(int(step))
            e.call(op("OP_LESSTHANOREQUAL"))
          end
          e.call({ op: "if", then: [
            op("OP_OVER"), bytes(be4(step) + [0, 0, 0]), op("OP_CAT"),
            op("OP_DUP"), bytes([0]), op("OP_CAT"), op("OP_SHA256"),
            swap, bytes([1]), op("OP_CAT"), op("OP_SHA256"),
            op("OP_ROT"), op("OP_XOR"), op("OP_CAT"),
            int(4), op("OP_PICK"), swap, op("OP_CAT"), op("OP_SHA256")
          ] })
        end
        e.call(op("OP_NIP"))
        e.call(op("OP_NIP"))
        4.times { e.call(op("OP_FROMALTSTACK")) }
        [op("OP_ROT"), op("OP_ADD"), swap, int(3), op("OP_ROLL"), op("OP_CAT")].each { |o| e.call(o) }
      end
      private_class_method :emit_chain

      # XMSS L-tree over the 67 chain ends. Entry: PL "" buf; exit: PL "" root.
      def self.emit_ltree(e)
        len = LEN
        height = 0
        while len > 1
          (len / 2).times do |index|
            [int(64), op("OP_SPLIT"), op("OP_TOALTSTACK"),
             int(2), op("OP_PICK"), bytes(be4(height) + be4(index) + [0, 0, 0]), op("OP_CAT"),
             op("OP_DUP"), bytes([1]), op("OP_CAT"), op("OP_SHA256"),
             swap, op("OP_DUP"), bytes([2]), op("OP_CAT"), op("OP_SHA256"),
             swap, bytes([0]), op("OP_CAT"), op("OP_SHA256"),
             op("OP_TOALTSTACK"),
             op("OP_CAT"), op("OP_XOR"),
             op("OP_FROMALTSTACK"), swap, op("OP_CAT"),
             int(0), int(31), op("OP_NUM2BIN"), int(1), op("OP_CAT"),
             swap, op("OP_CAT"), op("OP_SHA256"),
             op("OP_CAT"), op("OP_FROMALTSTACK")].each { |o| e.call(o) }
          end
          e.call(len.odd? ? op("OP_CAT") : drop)
          e.call(op("OP_0"))
          e.call(swap)
          len = (len + 1) / 2
          height += 1
        end
      end
      private_class_method :emit_ltree

      # verifyWOTSPlus(msg, sig, pubkey) -> bool.
      def self.emit_verify_wots_plus(e)
        # No pubkey gate: the bytes after offset 72 are the leaf, compared at
        # the end against a 32-byte root, so any other length already fails.
        [op("OP_ROT"), op("OP_SIZE"), int(N), op("OP_EQUALVERIFY"),
         op("OP_ROT"), op("OP_ROT"),
         int(N), op("OP_SPLIT"),
         int(ADDRESS_BYTES), op("OP_SPLIT"),
         int(ADDRESS_BYTES), op("OP_SPLIT"),
         op("OP_TOALTSTACK"),
         int(0), int(32), op("OP_NUM2BIN"), int(3), op("OP_ROLL"),
         int(0), int(31), op("OP_NUM2BIN"), int(3), op("OP_CAT"),
         swap, op("OP_CAT"),
         op("OP_ROT"), op("OP_OVER"), swap, op("OP_CAT"), op("OP_TOALTSTACK"),
         op("OP_ROT"), op("OP_CAT"),
         op("OP_2SWAP"),
         op("OP_SIZE"), int(SIG_BYTES), op("OP_EQUALVERIFY"),
         int(0), op("OP_0"), int(3), op("OP_ROLL")].each { |o| e.call(o) }
        N.times do |b|
          last = b == N - 1
          [int(1), op("OP_SPLIT"), swap].each { |o| e.call(o) } unless last
          [int(0), int(1), op("OP_NUM2BIN"), op("OP_CAT"), op("OP_BIN2NUM"),
           op("OP_DUP"), int(16), op("OP_DIV"), swap, int(16), op("OP_MOD")].each { |o| e.call(o) }
          if last
            e.call(op("OP_TOALTSTACK"))
          else
            [op("OP_TOALTSTACK"), swap, op("OP_TOALTSTACK")].each { |o| e.call(o) }
          end
          emit_chain(e, 2 * b)
          if last
            e.call(op("OP_FROMALTSTACK"))
          else
            [op("OP_FROMALTSTACK"), op("OP_FROMALTSTACK"), swap, op("OP_TOALTSTACK")].each { |o| e.call(o) }
          end
          emit_chain(e, 2 * b + 1)
          e.call(op("OP_FROMALTSTACK")) unless last
        end

        [swap,
         op("OP_DUP"), int(16), op("OP_MOD"), op("OP_TOALTSTACK"),
         op("OP_DUP"), int(16), op("OP_DIV"), int(16), op("OP_MOD"), op("OP_TOALTSTACK"),
         int(256), op("OP_DIV"), int(16), op("OP_MOD"), op("OP_TOALTSTACK")].each { |o| e.call(o) }
        3.times do |c|
          [op("OP_TOALTSTACK"), int(0), op("OP_FROMALTSTACK"), op("OP_FROMALTSTACK")].each { |o| e.call(o) }
          emit_chain(e, LEN1 + c)
          e.call(swap)
          e.call(drop)
        end
        [swap, drop, op("OP_ROT"), op("OP_ROT"), op("OP_2DROP"),
         op("OP_FROMALTSTACK"), swap, op("OP_0"), swap].each { |o| e.call(o) }
        emit_ltree(e)
        [op("OP_FROMALTSTACK"), op("OP_EQUAL"), op("OP_NIP"), op("OP_NIP")].each { |o| e.call(o) }
      end
    end
  end
end
