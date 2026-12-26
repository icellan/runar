# frozen_string_literal: true

# F-0164 (part A) -- --ir operands must name an earlier binding on their
# path, and property names must be unique.
#
# Port of packages/runar-compiler/src/ir/ir-ref-scope.ts (shared rule and
# diagnostics, 7 tiers); read its header for the full spec. In short: S1 no
# two properties share a name; S2 every operand ref (stack lowering's
# collect_refs minus load_param.name and the method_call object, which
# S4 covers; an empty add_output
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

      def self.helper_param_property_message(method, param)
        "IR validation: method '#{method}': parameter '#{param}' has the name of a property; " \
          "stack lowering resolves this.#{param} by name and would read the argument, " \
          "so the frontends bind it as '#{param}@local'"
      end

      # S3 (F-0409): a private method's parameter may not share a property's
      # name. Inlining pushes the argument under the parameter's name and
      # load_prop / load_param resolve by name, so this.<p> inside the helper
      # read the argument. Every frontend binds such a parameter as <p>@local
      # (N-016); this is that rule on the --ir boundary. The constructor is
      # exempt.
      def self.assert_helper_param_names!(program)
        props = Set.new(program.properties.map(&:name))
        program.methods.each do |m|
          next if m.is_public || m.name == "constructor"

          (m.params || []).each do |p|
            raise ArgumentError, helper_param_property_message(m.name, p.name) if props.include?(p.name)
          end
        end
      end

      def self.local_property_message(method, what, name)
        "IR validation: method '#{method}': #{what} '#{name}' has the name of a property; " \
          "stack lowering resolves this.#{name} by name and would read the #{what}, " \
          "so the frontends bind it as '#{name}@local'"
      end

      # S3 for bindings (F-0987): no binding or loop variable of a method may have a
      # property's name. Its slot would answer `load_prop`, and the state continuation,
      # in place of the property. Every frontend spells such a local `<p>@local`.
      # Runs after stack lowering, so a refusal lowering raises keeps its own message.
      def self.assert_local_names!(program)
        props = Set.new(program.properties.map(&:name))
        program.methods.each { |m| check_local_names(m.body, props, m.name) unless m.name == "constructor" }
      end

      def self.check_local_names(bindings, props, method)
        (bindings || []).each do |b|
          raise ArgumentError, local_property_message(method, "binding", b.name) if props.include?(b.name)

          v = b.value
          if v.kind == "loop" && props.include?(v.iter_var)
            raise ArgumentError, local_property_message(method, "loop variable", v.iter_var)
          end

          [v.then, v.else_, v.body].each { |n| check_local_names(n, props, method) }
        end
      end

      def self.if_results_message(method, binding, prop)
        "IR validation: method '#{method}': if '#{binding}' has an arm that writes this.#{prop}, but its " \
          "results do not list '#{prop}'; stack lowering keeps only the listed values, so the write would be lost"
      end

      # For S5: the properties a call to each method writes, itself or through the methods
      # it calls. The value says whether every such write sits in an `if` with results or
      # without an else arm: lowering then replaces the property's slot at the end of that
      # `if`, so the write is not a slot the calling arm leaves behind.
      def self.called_writes(program)
        writes = program.methods.to_h { |m| [m.name, {}] }
        changed = true
        while changed
          changed = false
          program.methods.each do |m|
            into = writes[m.name]
            scan_writes(m.body, false, writes).each do |prop, in_place|
              next if into.key?(prop) && (in_place || !into[prop])

              into[prop] = in_place
              changed = true
            end
          end
        end
        writes
      end

      # Every write the bindings make, with its +called_writes+ value.
      def self.scan_writes(bindings, in_place, called)
        (bindings || []).flat_map do |b|
          v = b.value
          case v.kind
          when "update_prop" then [[v.name, in_place]]
          when "method_call" then (called[v.method] || {}).map { |prop, kept| [prop, in_place || kept] }
          when "loop" then scan_writes(v.body, in_place, called)
          when "if"
            kept = in_place || (v.else_ || []).empty? || !(v.results || []).empty?
            scan_writes(v.then, kept, called) + scan_writes(v.else_, kept, called)
          else []
          end
        end
      end

      # S5: the `results` of an `if` must list every property its arms write, nested `if`
      # arms, loop bodies and the private methods the arms call included. Stack lowering
      # trims each arm to the listed results, so an unlisted write was dropped and the state
      # continuation committed to the old value. Without a list, both arms of an `if` with an
      # else arm must write the property themselves, not in a nested block or a called method;
      # a called method may also write it where lowering replaces the slot (see
      # called_writes), which is how the frontends emit a ternary that calls one. Without an
      # else arm lowering keeps the old values by name. The frontends build the list from the
      # same walk. The constructor is exempt.
      # Runs after stack lowering, so a refusal lowering raises keeps its own message.
      def self.assert_if_results!(program)
        called = called_writes(program)
        props = program.properties.map(&:name)
        program.methods.each { |m| check_if_results(m.body, m.name, props, called) unless m.name == "constructor" }
      end

      # The properties the bindings write themselves, not in a nested block.
      def self.own_writes(bindings)
        (bindings || []).select { |b| b.value.kind == "update_prop" }.map { |b| b.value.name }
      end

      # Returns every write the bindings make, in program order (the property, and its
      # called_writes value when a called method makes it), and checks each if in them.
      def self.check_if_results(bindings, method, props, called)
        (bindings || []).flat_map do |b|
          v = b.value
          case v.kind
          when "update_prop" then [[v.name, nil]]
          when "method_call"
            callee = called[v.method] || {}
            props.select { |p| callee.key?(p) }.map { |p| [p, callee[p]] }
          when "loop" then check_if_results(v.body, method, props, called)
          when "if"
            in_arms = check_if_results(v.then, method, props, called) + check_if_results(v.else_, method, props, called)
            results = v.results || []
            both = own_writes(v.then) & own_writes(v.else_)
            lost, = in_arms.find do |prop, in_place|
              if results.empty?
                !(v.else_ || []).empty? && !(in_place.nil? ? both.include?(prop) : in_place)
              else
                !results.include?(prop)
              end
            end
            raise ArgumentError, if_results_message(method, b.name, lost) if lost

            in_arms
          else []
          end
        end
      end

      def self.method_call_object_message(method, binding, object)
        "IR validation: method '#{method}': method_call '#{binding}' has object '#{object}', which is not " \
          "bound to @this only; stack lowering drops the value of that name before the call"
      end

      # S4 (F-0987): a method_call's object must be bound to `@this`, and to nothing
      # else, in its method. The object has no runtime value, so lowering drops the slot
      # of that name before it inlines the call. A value of that name was dropped, and a
      # later read then found an older one. A private method that does not bind the name
      # dropped its caller's value. An object that names nothing in the whole program
      # matches no slot and still compiles (F-0159, F-0164), unless it is empty or starts
      # with `_`, as unnamed and implicit slots do. The constructor is exempt.
      # One value of the name is allowed: a binding in the other arm of an `if` around the
      # call, when the call is the first one after an `@this` load in its own block. The
      # frontends number both arms from the same temporary, and the drop then takes that load.
      # Run again on the optimized program, which has bindings the EC optimizer named.
      def self.assert_method_call_objects!(program)
        props = Set.new(program.properties.map(&:name))
        callers = program.methods.reject { |m| m.name == "constructor" }
        callers.flat_map { |m| method_call_offenders(m, props) }.each do |method, name, object|
          next unless props.include?(object) || object.empty? || object.start_with?("_")

          raise ArgumentError, method_call_object_message(method, name, object)
        end
      end

      # Adds the method's names to +taken+; returns its calls whose object is not `@this` only.
      def self.method_call_offenders(method, taken)
        # Where each value is bound: n / -n for the then / else arm of the n-th `if`.
        values = Hash.new { |h, k| h[k] = [] }
        (method.params || []).each { |p| values[p.name] << [] }
        ifs = 0
        this_refs = Set.new
        calls = []
        walk = lambda do |bindings, arms|
          loads = Set.new # `@this` loads of this block that no call used yet
          (bindings || []).each do |b|
            v = b.value
            case v.kind
            when "method_call"
              calls << [b.name, v.object, arms, !loads.delete?(v.object).nil?]
            when "if"
              arm = (ifs += 1)
              (v.results || []).each { |r| values[r] << arms }
              walk.call(v.then, arms + [arm])
              walk.call(v.else_, arms + [-arm])
            when "loop"
              values[v.iter_var] << arms
              walk.call(v.body, arms)
            end
            if v.kind == "load_const" && v.const_string == "@this"
              this_refs << b.name
              loads << b.name
            else
              values[b.name] << arms
              loads.delete(b.name)
            end
          end
        end
        walk.call(method.body, [])
        taken.merge(values.keys).merge(this_refs)
        calls.reject do |_, object, arms, own_load|
          this_refs.include?(object) &&
            values.fetch(object, []).all? { |at| own_load && at.any? { |a| arms.include?(-a) } }
        end.map { |name, object, _, _| [method.name, name, object.to_s] }
      end

      # S3, S2, then S4, methods in program order; the first refusal wins. Run after
      # every other IR rule, before stack lowering.
      def self.assert!(program)
        assert_helper_param_names!(program)
        program.methods.each do |m|
          seed = Set.new((m.params || []).map(&:name))
          check_block(m.body, seed, m.name)
        end
        assert_method_call_objects!(program)
      end
    end
  end
end
