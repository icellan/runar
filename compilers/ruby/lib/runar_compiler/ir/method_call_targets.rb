# frozen_string_literal: true

# F-0173 (CL-BUG-078): a method_call must name a private method.
#
# Stack lowering used to resolve a method_call that names no private method
# as the BUILTIN of that name, as if the node were a call. Every IR rule that
# guards a builtin (F-286 Rabin key provenance, D14 extractors, D26 locktime
# pin, arity, super only in the constructor) is keyed on kind "call", so the
# method_call spelling compiled past all of them to the same bytes (a
# spender-supplied Rabin modulus forged any signature). The lowerer now
# refuses that fall-through itself (the source path reaches it through
# `this.<publicName>(...)`); this gate refuses it earlier, at any depth, in
# every method, naming the method. No name is exempt: `this.getStateScript()`
# lowers to the get_state_script kind, never to a method_call. Shared
# diagnostic, 7 tiers.

module RunarCompiler
  module IR
    module MethodCallTargets
      def self.message(target)
        "method_call '#{target}' does not name a private method of this contract; " \
          "a builtin is a 'call', where the IR rules that guard it apply"
      end

      def self.error_message(method, target)
        "IR validation: method '#{method}': #{message(target)}"
      end

      def self.first_bad(bindings, privates)
        (bindings || []).each do |b|
          v = b.value
          if v.kind == "method_call" && !privates.include?(v.method)
            return v.method.to_s
          end
          [v.then, v.else_, v.body].each do |nested|
            hit = first_bad(nested, privates)
            return hit unless hit.nil?
          end
        end
        nil
      end

      def self.assert!(program)
        privates = program.methods.reject { |m| m.is_public || m.name == "constructor" }.map(&:name)
        program.methods.each do |m|
          hit = first_bad(m.body, privates)
          raise ArgumentError, error_message(m.name, hit) unless hit.nil?
        end
      end
    end
  end
end
