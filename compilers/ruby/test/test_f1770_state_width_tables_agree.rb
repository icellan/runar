# frozen_string_literal: true

# F-1770: a stack lowerer keeps several hand-written copies of the fixed-width
# table: the state reader, the pinned state-section length, the two state
# writers, and the constructor-slot growth. If one drifts, a contract deploys and
# its funds lock. This compiles one contract per fixed-width type and reads the
# width each copy put in the script, so a drift in any copy fails here.
#
# Byte patterns, where <n> is the minimal push of n, and rest is the state after `v`:
#   reader        OP_SIZE <w+rest> OP_SUB OP_SPLIT OP_NIP <w> OP_SPLIT
#   state length  OP_SIZE <1+w+rest> OP_NUMEQUALVERIFY
#   writer        <w> OP_NUM2BIN (numeric), or OP_SIZE <w> OP_NUMEQUALVERIFY
#   slot growth   OP_DUP <4-byte code-part length> OP_BIN2NUM OP_NUMEQUAL
#                 OP_VERIFY; the length exceeds the template by the push header
#                 plus w minus the one-byte placeholder
#
# Does not prove: that the script runs on chain, that other tiers agree (the
# conformance suite does that), or anything about the push-data framed types
# (ByteString, Sig, SigHashPreimage), which have no fixed width.
#
# The compiler runs in a subprocess for the reason given in
# test_n002_index_assign_non_fixed_array.rb.

require 'open3'
require 'tmpdir'
require_relative 'test_helper'

class F1770StateWidthTablesAgreeTest < Minitest::Test
  RUBY_CLI = File.expand_path('../bin/runar-compiler-ruby', __dir__)
  STATE = <<~TS
    import { StatefulSmartContract } from 'runar-lang';
    class WidthTie extends StatefulSmartContract {
      v: @T;
      tail: bigint;
      constructor(v: @T, tail: bigint) { super(v, tail); this.v = v; this.tail = tail; }
      public update(next: @T) { this.v = next;@O }
    }
  TS
  SLOT = <<~TS
    import { StatefulSmartContract, assert } from 'runar-lang';
    class WidthTieSlot extends StatefulSmartContract {
      readonly k: @T;
      note: ByteString;
      constructor(k: @T, note: ByteString) { super(k, note); this.k = k; this.note = note; }
      public update(next: @T, note: ByteString) { assert(this.k === next); this.note = note; }
    }
  TS
  ADD_OUTPUT = ' this.addOutput(1000n, next, this.tail);'

  # [type, declared width, is a raw byte type (else a script number)]
  WIDTHS = [
    ['bigint', 8, false],
    ['RabinSig', 8, false],
    ['RabinPubKey', 8, false],
    ['boolean', 1, false],
    ['PubKey', 33, true],
    ['Addr', 20, true],
    ['Ripemd160', 20, true],
    ['Sha256', 32, true],
    ['Point', 64, true],
    ['P256Point', 64, true],
    ['P384Point', 96, true],
  ].freeze

  def compile_hex(source, type, extra = '')
    Dir.mktmpdir do |dir|
      path = File.join(dir, 'WidthTie.runar.ts')
      File.write(path, source.gsub('@T', type).sub('@O', extra))
      stdout, stderr, status = Open3.capture3(RbConfig.ruby, RUBY_CLI, '--source', path, '--hex')
      assert status.success?, "#{type} does not compile: #{stderr}"
      stdout.strip
    end
  end

  def push(num)
    return format('%02x', 0x50 + num) if num <= 16

    format(num <= 127 ? '01%02x' : '02%02x00', num)
  end

  def test_state_reader_length_and_writer_widths
    ['', ADD_OUTPUT].each do |extra|
      # The control has every other occurrence of these patterns and none for `v`.
      # (OP_SIZE 40 .. 32 OP_SPLIT also slices hashOutputs out of the preimage, so a
      # plain `at least one` would miss a drifted Sha256 reader.)
      controls = { 'PubKey' => compile_hex(STATE, 'PubKey', extra), 'Addr' => compile_hex(STATE, 'Addr', extra) }
      WIDTHS.each do |type, width, raw|
        # The state after `v` is `tail` and, in the mutate-only contract, the 32-byte _spentOutpointHash.
        rest = extra.empty? ? 8 + 32 : 8
        hex = compile_hex(STATE, type, extra)
        w = push(width)
        control = controls.fetch(type == 'PubKey' ? 'Addr' : 'PubKey')
        added = ->(needle) { hex.scan(needle).size - control.scan(needle).size }
        assert_equal 1, added.call("82#{push(width + rest)}947f77#{w}7f"), "#{type}#{extra}: reader"
        assert_equal 1, hex.scan("82#{push(1 + width + rest)}9d").size, "#{type}#{extra}: state length"
        if raw
          # One check at method entry, one in the writer.
          assert_equal 2, added.call("82#{w}9d"), "#{type}#{extra}: writer"
        else
          assert_equal 1, added.call("#{w}80"), "#{type}#{extra}: writer"
        end
      end
    end
  end

  def test_constructor_slot_growth
    WIDTHS.each do |type, width, raw|
      hex = compile_hex(SLOT, type)
      pin = hex[/7604(.{8})819c69/, 1]
      refute_nil pin, "#{type}: no code-part length pin"
      growth = [pin].pack('H*').unpack1('V') - hex.length / 2
      want = raw ? (width <= 75 ? 1 : 2) + width - 1 : 0
      assert_equal want, growth, "#{type}: constructor slot growth"
    end
  end
end
