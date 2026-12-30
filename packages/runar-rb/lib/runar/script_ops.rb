# frozen_string_literal: true

require 'ripper'

# Script semantics for the operators in a contract's method bodies (F-0199).
#
# The compiler lowers `<< >> & | ^ ~` to opcodes that work on the operand's
# script-number BYTES, and `/ %` to opcodes that truncate toward zero. A Ruby
# Integer does neither, so a native test could pass where the deployed script
# fails: `5 & 256` is 0 in Ruby and aborts on chain, `~5` is -6 in Ruby and
# -122 on chain, `-7 / 2` is -4 in Ruby and -3 on chain.
#
# `Runar::DSL` calls `ScriptOps.rewrite` for each method a contract class
# defines. A method that uses one of these operators is evaluated again from its
# source text with the refinements below active, so the operators call Script's
# version. Contract source, argument types and results do not change: values stay
# plain Integers and hex Strings. A refinement is lexically scoped, so test code
# and the gem itself keep Ruby's operators.
#
# A byte operator can leave bytes that are not a minimally encoded number:
# `1 >> 1` is the byte 00, and every numeric opcode refuses it. That result is a
# `RawNumber`. Another byte operator or `num2bin` may consume it; any numeric
# read of it raises, as the script would fail.

# Evaluates a method definition inside a contract class with the refinements on.
# Defined at the top level on purpose: a string `class_eval` also searches the
# caller's lexical scope for constants, and from inside `module Runar` a contract
# would find Runar's own constants first.
RUNAR_SCRIPT_OPS_EVAL = lambda do |klass, source, file, line|
  klass.class_eval("using Runar::ScriptOps::Operators; #{source}", file, line)
end

module Runar
  module ScriptOps
    BASE_FILE = File.join(__dir__, 'base.rb').freeze
    OPERATORS = %w[<< >> & | ^ ~ / % **].freeze

    # A script stack item left by a byte operator that is not a minimally
    # encoded number.
    class RawNumber
      attr_reader :script_bytes

      def initialize(script_bytes)
        @script_bytes = script_bytes.freeze
      end

      def inspect
        "#<RawNumber #{ScriptOps.hex(@script_bytes)}>"
      end
      alias to_s inspect

      def refuse(*)
        raise "non-minimally encoded script number #{ScriptOps.hex(@script_bytes)}: " \
              'the script fails when it reads this value as a number'
      end

      # `coerce` covers `5 + raw` and `5 < raw`; Integer#== calls `raw == 5`.
      %i[== != < <= > >= <=> + - * / % ** -@ +@ abs coerce to_i to_int zero? eql? hash].each do |m|
        alias_method m, :refuse
      end

      def &(other)  = ScriptOps.bitwise('&', self, other)
      def |(other)  = ScriptOps.bitwise('|', self, other)
      def ^(other)  = ScriptOps.bitwise('^', self, other)
      def <<(other) = ScriptOps.shift('<<', self, other)
      def >>(other) = ScriptOps.shift('>>', self, other)
      def ~         = ScriptOps.invert(self)
    end

    class << self
      def number?(value)
        value.is_a?(Integer) || value.is_a?(RawNumber)
      end

      def hex(bytes)
        bytes.pack('C*').unpack1('H*')
      end

      def bitwise(op, a, b)
        raise TypeError, "#{op}: #{b.inspect} is not a bigint" unless number?(b)

        decode(interpreter.scriptnum_bitwise_bytes(op, encode(a), encode(b)))
      end

      def invert(a)
        decode(interpreter.scriptnum_invert_bytes(encode(a)))
      end

      def shift(op, a, count)
        raise TypeError, "#{op}: #{count.inspect} is not a bigint" unless number?(count)

        count.refuse if count.is_a?(RawNumber)
        bytes = encode(a)
        # A count past the operand's width clears every bit, however large it is.
        decode(interpreter.scriptnum_shift_bytes(op, bytes, [count, bytes.length * 8].min))
      end

      def bitwise_hex(op, a, b)
        hex(interpreter.scriptnum_bitwise_bytes(op, [a].pack('H*').bytes, [b].pack('H*').bytes))
      end

      def invert_hex(a)
        hex(interpreter.scriptnum_invert_bytes([a].pack('H*').bytes))
      end

      # The numeric value OP_NUM2BIN takes from a stack item. It is the one
      # numeric opcode that accepts a non-minimal encoding.
      def num2bin_operand(value)
        value.is_a?(RawNumber) ? interpreter.decode_scriptnum_bytes(value.script_bytes) : value
      end

      # Re-evaluate `klass`'s method `name` with Script's operators when its
      # source uses one of them.
      def rewrite(klass, name)
        method = klass.instance_method(name)
        file, line = method.source_location
        return if file == BASE_FILE # the gem's own base-class methods

        source = file && method_source(file, line, name)
        if source.nil?
          return unless host_operators?(method)

          raise "#{klass}##{name} uses an operator that Script defines differently from Ruby, " \
                "and its source (#{file}) is not readable, so it cannot run with Script " \
                'semantics. Load the contract from a file.'
        end
        return unless script_operators?(source)

        private_method = klass.private_method_defined?(name)
        define_operators
        klass.send(:remove_method, name)
        ::RUNAR_SCRIPT_OPS_EVAL.call(klass, source, file, line)
        klass.send(:private, name) if private_method
      end

      private

      def interpreter
        require_relative 'sdk/anf_interpreter'
        Runar::SDK::ANFInterpreter
      end

      def encode(value)
        value.is_a?(RawNumber) ? value.script_bytes : interpreter.encode_scriptnum_bytes(value)
      end

      def decode(bytes)
        n = interpreter.decode_scriptnum_bytes(bytes)
        interpreter.encode_scriptnum_bytes(n) == bytes ? n : RawNumber.new(bytes)
      end

      # The text of the `def` that starts on `line`: the shortest run of lines
      # that parses.
      def method_source(file, line, name)
        return nil unless File.file?(file)

        lines = File.foreach(file).drop(line - 1)
        at = lines.first&.index(/\bdef\s+#{Regexp.escape(name.to_s)}(?![\w?!])/)
        return nil if at.nil?

        text = +lines.shift[at..]
        until Ripper.sexp(text)
          return nil if lines.empty?

          text << lines.shift
        end
        text
      end

      def script_operators?(source)
        Ripper.lex(source).any? do |_, type, token, _|
          type == :on_op && OPERATORS.include?(token.delete_suffix('='))
        end
      end

      def host_operators?(method)
        iseq = RubyVM::InstructionSequence.of(method)
        !iseq.nil? && iseq.disasm.match?(%r{mid:(<<|>>|&|\||\^|~|/|%|\*\*)[,>]})
      end

      # Refining Integer slows its operators a little process-wide, so do it only
      # once a contract needs it.
      def define_operators
        return if const_defined?(:Operators, false)

        ScriptOps.const_set(:Operators, Module.new do
          refine Integer do
            %w[& | ^].each { |op| define_method(op) { |other| ScriptOps.bitwise(op, self, other) } }
            %w[<< >>].each { |op| define_method(op) { |other| ScriptOps.shift(op, self, other) } }
            define_method(:~) { ScriptOps.invert(self) }
            define_method(:/) { |other| Runar.send(:_script_div, self, other, 'OP_DIV') }
            define_method(:%) { |other| Runar.send(:_script_mod, self, other, 'OP_MOD') }
            define_method(:**) { |other| Runar.pow(self, other) }
          end
          # A ByteString is a hex String.
          refine String do
            %w[& | ^].each { |op| define_method(op) { |other| ScriptOps.bitwise_hex(op, self, other) } }
            define_method(:~) { ScriptOps.invert_hex(self) }
          end
        end)
      end
    end
  end
end
