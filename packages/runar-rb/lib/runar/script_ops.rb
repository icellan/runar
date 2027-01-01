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
# `RawNumber`. Another byte operator, `num2bin` or `pack` may consume it; any
# numeric read of it raises, as the script would fail.

# Evaluates a method definition inside a contract class with the refinements on.
# Defined at the top level on purpose: a string `class_eval` also searches the
# caller's lexical scope for constants, and from inside `module Runar` a contract
# would find Runar's own constants first. `outer` are the modules the class name
# is nested in, outermost first: each one adds itself to that scope, so the
# method still finds a sibling constant.
RUNAR_SCRIPT_OPS_EVAL = lambda do |outer, klass, source, file, line|
  evaluate = ->(mod, text, *at) { mod.class_eval(text, *at) }
  outer.each { |mod| evaluate = evaluate.call(mod, '->(mod, text, *at) { mod.class_eval(text, *at) }') }
  evaluate.call(klass, source, file, line)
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

      # `data[i]` on a ByteString, which is a hex String: the unsigned value of
      # one byte. The script fails when there is no byte at `i` (F-1420).
      def byte_at(data, index)
        index.refuse if index.is_a?(RawNumber)
        bytes = [data].pack('H*').bytes
        unless index.between?(0, bytes.length - 1)
          raise "index #{index} is outside a ByteString of #{bytes.length} bytes"
        end

        bytes[index]
      end

      # `array[i]` on a FixedArray: the script fails when there is no element at
      # `i`. Ruby would count a negative index from the end (F-0721).
      def check_array_index(array, index)
        index.refuse if index.is_a?(RawNumber)
        return if index.between?(0, array.length - 1)

        raise "index #{index} is outside a FixedArray of #{array.length} elements"
      end

      # The numeric value OP_NUM2BIN and OP_BIN2NUM (`pack`) take from a stack
      # item. They are the numeric opcodes that accept a non-minimal encoding.
      def num2bin_operand(value)
        value.is_a?(RawNumber) ? interpreter.decode_scriptnum_bytes(value.script_bytes) : value
      end

      # `value` as the state continuation writes it: OP_NUM2BIN turns a raw
      # number into a plain one. Arrays (FixedArray) are converted in place.
      def minimal(value)
        case value
        when RawNumber then num2bin_operand(value)
        when Array then value.frozen? ? value : value.map! { |v| minimal(v) }
        else value
        end
      end

      # Run a public method of a stateful contract. When the outermost call ends,
      # the state holds minimal numbers, as the next spend would read them.
      def spend(contract)
        return yield if contract.instance_variable_get(:@_runar_in_spend)

        contract.instance_variable_set(:@_runar_in_spend, true)
        begin
          yield
        ensure
          contract.remove_instance_variable(:@_runar_in_spend)
          contract.instance_variables.each do |name|
            value = contract.instance_variable_get(name)
            now = minimal(value)
            contract.instance_variable_set(name, now) unless now.equal?(value)
          end
        end
      end

      # Re-evaluate `klass`'s method `name` with Script's operators when its
      # source uses one of them.
      def rewrite(klass, name)
        method = klass.instance_method(name)
        file, line = method.source_location
        return if file == BASE_FILE # the gem's own base-class methods

        source = file && method_source(method, file, line, name)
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
        source = "using Runar::ScriptOps::Operators; #{source}"
        frozen = File.foreach(file).take_while { |l| l.start_with?('#') }.grep(/frozen[_-]string[_-]literal:/i).first
        source, line = "#{frozen}#{source}", line - 1 if frozen
        ::RUNAR_SCRIPT_OPS_EVAL.call(enclosing_modules(klass), klass, source, file, line)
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

      # The modules `A` and `A::B` for the class `A::B::C`.
      def enclosing_modules(klass)
        names = klass.name.to_s.split('::')[0...-1]
        names.each_index.map { |i| Object.const_get(names[0..i].join('::')) }
      end

      # The text of the method's `def`, up to the end position Ruby recorded for
      # it. Nil when the file does not hold that `def`.
      def method_source(method, file, line, name)
        return nil unless File.file?(file)

        iseq = RubyVM::InstructionSequence.of(method)
        first, column, last, last_column = iseq && iseq.to_a[4][:code_location]
        return nil unless first == line

        lines = File.foreach(file).drop(line - 1).take(last - first + 1)
        return nil unless lines.length == last - first + 1

        lines[-1] = lines[-1].byteslice(0, last_column)
        lines[0] = lines[0].byteslice(column..)
        text = lines.join
        text if text.match?(/\Adef\s+#{Regexp.escape(name.to_s)}(?![\w?!])/) && Ripper.sexp(text)
      end

      def script_operators?(source)
        return true if Ripper.sexp(source).flatten.any? { |t| %i[aref aref_field].include?(t) }

        Ripper.lex(source).any? do |_, type, token, _|
          type == :on_op && OPERATORS.include?(token.delete_suffix('='))
        end
      end

      def host_operators?(method)
        iseq = RubyVM::InstructionSequence.of(method)
        !iseq.nil? && iseq.disasm.match?(%r{mid:(<<|>>|&|\||\^|~|/|%|\*\*|\[\])[,>]})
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
          # `[]` on an Array is refined inside this module too, so these bodies do
          # not use it.
          refine Array do
            define_method(:[]) do |index, *rest|
              ScriptOps.check_array_index(self, index) if rest.empty? && ScriptOps.number?(index)
              super(index, *rest)
            end
            define_method(:[]=) do |index, *rest|
              ScriptOps.check_array_index(self, index) if rest.length == 1 && ScriptOps.number?(index)
              super(index, *rest)
            end
          end
          # A ByteString is a hex String.
          refine String do
            %w[& | ^].each { |op| define_method(op) { |other| ScriptOps.bitwise_hex(op, self, other) } }
            define_method(:~) { ScriptOps.invert_hex(self) }
            define_method(:[]) do |*args|
              args.length == 1 && ScriptOps.number?(args.first) ? ScriptOps.byte_at(self, args.first) : super(*args)
            end
          end
        end)
      end
    end
  end
end
