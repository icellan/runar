# frozen_string_literal: true

# F-0164 (part A) -- --ir operands must name an earlier binding on their
# path, and property names must be unique.
#
# Port of packages/runar-compiler/src/ir/ir-ref-scope.ts (shared rule and
# diagnostics, 7 tiers); read its header for the full spec. In short: S1 no
# two properties share a name; S2 every operand ref (stack lowering's
# collect_refs minus load_param.name and the method_call object, which
# lowering drops only when a slot of that name exists; an empty add_output
# preimage is exempt) names a binding made EARLIER in the same block or an
# enclosing one, an enclosing loop's iterVar, or a parameter (always in
# scope; F-0164 R2 stays OPEN, see ir-ref-scope.ts). Arm and loop-body
# bindings do not escape. S2 runs in the loader after every other IR rule;
# S1 runs after stack lowering (compiler.rb compile_from_program, IR input).

require "set"

module RunarCompiler
  module IR
    module RefScope
      def self.duplicate_property_message(prop)
        "IR validation: property '#{prop}' is declared more than once; " \
          "properties are resolved by name, so one declaration would stand in for the other"
      end

      def self.undefined_ref_message(method, binding, ref)
        "IR validation: method '#{method}': binding '#{binding}' reads '#{ref}', which no earlier binding on its path defines; " \
          "an operand must name a binding made before it in the same or an enclosing block (a parameter is read through load_param)"
      end

      def self.operands(v)
        case v.kind
        when "load_const"
          s = v.const_string
          s.is_a?(String) && s.start_with?("@ref:") ? [s[5..]] : []
        when "add_output"
          refs = [v.satoshis, *(v.state_values || [])]
          refs << v.preimage unless v.preimage.nil? || v.preimage == ""
          refs
        when "add_raw_output", "add_data_output"
          [v.satoshis, v.script_bytes]
        when "bin_op"
          [v.left, v.right]
        when "unary_op"
          [v.operand]
        when "call", "method_call"
          (v.args || []).dup
        when "if"
          [v.cond]
        when "assert", "update_prop"
          [v.value_ref]
        when "check_preimage", "deserialize_state"
          [v.preimage]
        when "array_literal"
          (v.elements || []).dup
        else
          []
        end
      end

      def self.check_block(bindings, outer, method)
        scope = outer.dup
        (bindings || []).each do |b|
          operands(b.value).each do |ref|
            unless ref.is_a?(String) && scope.include?(ref)
              raise ArgumentError, undefined_ref_message(method, b.name, ref.to_s)
            end
          end
          case b.value.kind
          when "if"
            check_block(b.value.then, scope, method)
            check_block(b.value.else_, scope, method)
          when "loop"
            check_block(b.value.body, scope | [b.value.iter_var], method)
          end
          scope << b.name
        end
      end

      # S1. Run after stack lowering, so a refusal lowering raises (an
      # unknown builtin such as bn254MultiPairing3) keeps its own message.
      def self.assert_unique_property_names!(program)
        seen = Set.new
        program.properties.each do |p|
          raise ArgumentError, duplicate_property_message(p.name) if seen.include?(p.name)

          seen << p.name
        end
      end

      # S2, methods in program order; the first refusal wins. Run after every
      # other IR rule, before stack lowering.
      def self.assert!(program)
        program.methods.each do |m|
          seed = Set.new((m.params || []).map(&:name))
          check_block(m.body, seed, m.name)
        end
      end
    end
  end
end
