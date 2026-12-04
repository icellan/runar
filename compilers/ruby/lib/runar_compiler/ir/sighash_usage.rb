# frozen_string_literal: true

# F-0128: the @sighash field-usage rules (frontend/sighash_validate.rb, issue
# #123) on the --ir path.
#
# IR input skips the validator, so a public method declaring a relaxed
# sigHashType compiled even when it read a preimage field that mode zeroes or
# bound outputs that mode does not commit to. The rules are re-derived on the
# ANF in the source rule order, with diagnostics shared verbatim by all seven
# tiers (TS reference: packages/runar-compiler/src/passes/ir-sighash-usage.ts,
# which documents the ANF reading of each source usage and what the ANF cannot
# carry).
#
# Per public method that declares a sigHashType, walking its body at every
# depth and into each private method a method_call reaches:
#
#   hashPrevouts read    call extractHashPrevouts
#   hashSequence read    call extractHashSequence
#   hashOutputs read     call extractOutputHash / extractOutputs
#   prevout-script bind  load_param _prevOutScript_<digits>
#   output assertion     load_param _serialisedOutputs
#   state / data outputs add_output, add_raw_output / add_data_output, counted
#                        in the public method's own body only (a delegated
#                        output intrinsic keeps N-055's diagnostic)
#   state continuation   StatefulSmartContract and the N-101 shape's needs_change

require "set"
require_relative "stateful_scaffold"

module RunarCompiler
  module IR
    module SighashUsage
      PREVOUT_SCRIPT_WITNESS = /\A_prevOutScript_[0-9]+\z/.freeze

      Scan = Struct.new(:hash_prevouts, :hash_sequence, :hash_outputs, :prevout_script,
                        :output_asserts, :state_outputs, :data_outputs)

      def self.scan_method(program, method)
        scan = Scan.new([], [], [], 0, 0, 0, 0)
        privates = {}
        program.methods.each do |m|
          next if m.is_public || m.name == "constructor"

          privates[m.name] ||= m
        end
        visiting = Set.new
        walk = lambda do |bindings, in_helper|
          (bindings || []).each do |b|
            v = b.value
            case v.kind
            when "call"
              case v.func
              when "extractHashPrevouts" then scan.hash_prevouts << v.func
              when "extractHashSequence" then scan.hash_sequence << v.func
              when "extractOutputHash", "extractOutputs" then scan.hash_outputs << v.func
              end
            when "load_param"
              name = v.name.to_s
              scan.prevout_script += 1 if PREVOUT_SCRIPT_WITNESS.match?(name)
              scan.output_asserts += 1 if name == "_serialisedOutputs"
            when "add_output", "add_raw_output"
              scan.state_outputs += 1 unless in_helper
            when "add_data_output"
              scan.data_outputs += 1 unless in_helper
            when "method_call"
              target = privates[v.method.to_s]
              if target && !visiting.include?(target.name)
                visiting << target.name
                walk.call(target.body, true)
                visiting.delete(target.name)
              end
            when "if"
              walk.call(v.then, in_helper)
              walk.call(v.else_, in_helper)
            when "loop"
              walk.call(v.body, in_helper)
            end
          end
        end
        walk.call(method.body, false)
        scan
      end

      def self.method_violation(program, method, stateful)
        mode = method.sighash_type
        return nil if mode.nil?

        base = mode & 0x1F
        acp = (mode & 0x80) != 0
        p = "IR validation: method '#{method.name}' declares sigHashType #{mode}"
        scan = scan_method(program, method)
        needs_continuation = stateful && StatefulScaffold.shape(program, method)[0]

        if acp
          unless scan.hash_prevouts.empty?
            return "#{p}: '#{scan.hash_prevouts[0]}' reads hashPrevouts, which ANYONECANPAY zeroes; the covenant cannot constrain the input set"
          end
          if scan.prevout_script.positive?
            return "#{p}: 'extractPrevOutputScript' binds a companion input's prevout script, but ANYONECANPAY zeroes hashPrevouts, so the input set is unconstrained"
          end
        end
        if !(base == 0x01 && !acp) && !scan.hash_sequence.empty?
          return "#{p}: '#{scan.hash_sequence[0]}' reads hashSequence, which every mode other than SIGHASH_ALL zeroes"
        end
        if base == 0x02
          if needs_continuation
            return "#{p}: the method binds a state continuation through hashOutputs, but NONE commits to no outputs"
          end
          return "#{p}: '#{scan.hash_outputs[0]}' reads hashOutputs, which NONE zeroes" unless scan.hash_outputs.empty?
          if scan.output_asserts.positive?
            return "#{p}: 'requireOutputP2PKH' asserts an output, but NONE commits to no outputs"
          end

          n = scan.state_outputs + scan.data_outputs
          return "#{p}: the method emits #{n} output(s), but NONE commits to no outputs" if n.positive?
        end
        if base == 0x03
          if scan.output_asserts.positive?
            return "#{p}: 'requireOutputP2PKH' asserts an output at a fixed index, but SINGLE commits only to the output at this input's index"
          end

          mutate_only = needs_continuation && scan.state_outputs.zero? && scan.data_outputs.zero?
          state_outputs = if scan.state_outputs.positive? then scan.state_outputs
                          elsif needs_continuation then 1
                          else 0
                          end
          committed = state_outputs + scan.data_outputs
          if !mutate_only && committed > 1
            return "#{p}: SINGLE commits only to the output at this input's index, but the method binds #{committed} outputs"
          end
        end
        nil
      end

      # Raise the first @sighash field-usage violation, public methods in
      # declaration order. +parent_class+ is the declared or inferred one.
      def self.assert!(program, parent_class)
        stateful = parent_class == "StatefulSmartContract"
        program.methods.each do |m|
          next if !m.is_public || m.name == "constructor"

          err = method_violation(program, m, stateful)
          raise ArgumentError, err if err
        end
      end
    end
  end
end
