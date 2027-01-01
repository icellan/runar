# frozen_string_literal: true

require "set"
require_relative "../frontend/locktime_domain"
require_relative "preimage_rules"

# D26 on --ir input. Port of assertIrLocktimeDomain in
# packages/runar-compiler/src/passes/locktime-domain.ts: --ir skips typecheck,
# so the rule is re-derived from the ANF of every public method (stateless and
# stateful): a bin_op gate whose operand resolves (through load_const "@ref:"
# aliases) to a call extractLocktime, and an assert whose value resolves to a
# pin compare, or to the && lowering (a value +if+ whose else arm is the
# constant false) of a chain with a pin conjunct. Run right after the D15
# preimage rules.
module RunarCompiler
  module IR
    module LocktimeDomain
      LD = Frontend::LocktimeDomain

      # bs[i] is the ANF image of currentBlockHeight() (anf_lower.rb): a call
      # extractLocktime followed in the same block by load_const 500000000;
      # bin_op < (bs[i], that const); assert (that compare). The assert runs on
      # every path through the block before any later use, so the read is a
      # height by construction and the --ir path does not count it as a
      # locktime read (nothing derived from it is a gate), as the source path
      # does not count currentBlockHeight(). Its assert still counts as a pin.
      # Matches only that exact four-binding shape. Mirrors
      # isSelfPinnedLocktimeRead.
      def self.self_pinned_read?(bs, i)
        return false unless bs.is_a?(Array) && i + 3 < bs.length

        r, l, c, a = bs[i], bs[i + 1], bs[i + 2], bs[i + 3]
        return false if [r, l, c, a].any? { |b| b.value.nil? }

        rv, lv, cv, av = r.value, l.value, c.value, a.value
        rv.kind == "call" && rv.func == "extractLocktime" &&
          lv.kind == "load_const" && lv.const_bool.nil? && lv.const_big_int == 500_000_000 &&
          cv.kind == "bin_op" && cv.op == "<" && cv.left == r.name && cv.right == l.name &&
          av.kind == "assert" && av.value_ref == c.name
      end

      def self.reads?(bindings)
        (bindings || []).each_with_index.any? do |b, i|
          v = b.value
          next false if v.nil?

          case v.kind
          when "call" then v.func == "extractLocktime" && !self_pinned_read?(bindings, i)
          when "if" then reads?(v.then) || reads?(v.else_)
          when "loop" then reads?(v.body)
          else false
          end
        end
      end

      # The D26 text for the first public method with an unpinned gate.
      def self.error(program)
        methods = program.methods || []
        # Prefilter (as contract_reads_locktime?): no extractLocktime call that
        # is not currentBlockHeight()'s self-pinned one, no gate.
        return nil unless methods.any? { |m| reads?(m.body) }

        privates = {}
        methods.each { |m| privates[m.name] = m if !m.is_public && m.name != "constructor" }
        exits_of = {}
        in_progress = Set.new
        exits = nil
        helper = ->(name, levels) { privates[name] && exits.call(privates[name], levels) }
        # A helper's RETURN level: the level of its last binding (the value the
        # inlined call yields), given its argument levels. A cycle contributes NONE.
        returns_of = {}
        returns_in_progress = Set.new
        helper_return = nil
        helper_return = lambda do |name, arg_levels|
          m = privates[name]
          next nil unless m

          params, sig = LD.helper_params(m.params, arg_levels)
          key = [m.name, sig]
          next returns_of[key] if returns_of.key?(key)
          next LD::NONE if returns_in_progress.include?(key) || m.body.nil? || m.body.empty?

          returns_in_progress.add(key)
          lv = Gates.new(m, params, helper, helper_return).level_of(m.body[-1].name)
          returns_in_progress.delete(key)
          returns_of[key] = lv
        end
        exits = lambda do |m, arg_levels|
          params, sig = LD.helper_params(m.params, arg_levels)
          key = [m.name, sig]
          next exits_of[key] if exits_of.key?(key)
          next LD::FRESH if in_progress.include?(m.name)

          in_progress.add(m.name)
          ex = Gates.new(m, params, helper, helper_return).run(m.body, LD::FRESH)
          in_progress.delete(m.name)
          exits_of[key] = ex
        end
        methods.each do |m|
          next if !m.is_public || m.name == "constructor"
          return LD.locktime_domain_message(m.name) if LD.unpinned?(exits.call(m, []))
        end
        nil
      end

      def self.assert!(program)
        err = error(program)
        raise ArgumentError, "IR validation: #{err}" if err
      end

      def self.const_false_arm?(arm)
        return false unless arm.is_a?(Array) && arm.length == 1

        v = arm[0].value
        !v.nil? && v.kind == "load_const" && v.const_bool == false
      end

      class Gates
        def initialize(method, params, helper_exits, helper_return = nil)
          @helper_exits = helper_exits
          @param_names = (method.params || []).map(&:name)
          # Every binding of the method, by name (a name bound more than once
          # keeps all its values).
          @defs = {}
          # currentBlockHeight()'s reads (no locktime reads) and their bin_op <
          # compares, whose assert still pins the domain on its path (the pin
          # bounds the transaction's nLockTime, whichever read it is spelled
          # on). By identity.
          self_pinned = Set.new.compare_by_identity
          @self_pin_compares = Set.new.compare_by_identity
          index = lambda do |bs|
            (bs || []).each_with_index do |b, i|
              v = b.value
              next if v.nil?

              if LocktimeDomain.self_pinned_read?(bs, i)
                self_pinned << v
                @self_pin_compares << bs[i + 2].value
              end

              # Nested bindings first: an if value is read from its arms' last ones.
              if v.kind == "if"
                index.call(v.then)
                index.call(v.else_)
              elsif v.kind == "loop"
                index.call(v.body)
              end
              (@defs[b.name] ||= []) << v
            end
          end
          index.call(method.body)
          binds = []
          @defs.each { |n, vs| vs.each { |v| binds << [n, v] } }
          level_in = lambda do |v, env|
            of = ->(n) { env[n] || LD::NONE }
            r = PreimageRules.ref_target(v)
            next of.call(r) unless r.nil?

            args = v.args || []
            case v.kind
            when "call"
              if v.func == "extractLocktime"
                self_pinned.include?(v) ? LD::NONE : LD::DIRECT
              else
                LD.builtin_level(v.func, args.map(&of), args.map { |a| lit(a) })
              end
            when "load_param"
              # A reassigned parameter is bound under its own name, and read
              # back with load_param all the same (F-0459, X-0024).
              own = params[v.name] || LD::NONE
              env.key?(v.name) ? LD.join_levels([own, env[v.name]]) : own
            when "bin_op" then LD.binary_level(v.op, of.call(v.left), of.call(v.right), lit(v.left), lit(v.right))
            when "unary_op" then LD.unary_level(v.op, of.call(v.operand))
            when "if"
              t, e = [v.then, v.else_].map { |arm| arm.nil? || arm.empty? ? LD::NONE : of.call(arm[-1].name) }
              LD.ternary_level(of.call(v.cond), t, e, *value_arms(v))
            when "array_literal" then LD.builtin_level("", (v.elements || []).map(&of))
            when "method_call"
              # The inlined call yields the helper's return value: it carries
              # the helper's locktime taint into the caller.
              levels = args.map(&of)
              next LD::BOT if levels.include?(LD::BOT)

              helper_return&.call(v.method, levels) || LD::NONE
            else LD::NONE
            end
          end
          @taint = LD.solve_levels(binds, level_in)
        end

        def run(bs, states)
          s = states
          (bs || []).each do |b|
            v = b.value
            next if v.nil?

            case v.kind
            when "bin_op"
              s = LD.or_all(s, LD::G) if compare(v) == :gate
              s = LD.or_all(s, LD::G2) if LD.op_fails?(v.op, level(v.right))
            when "call"
              levels = (v.args || []).map { |a| level(a) }
              if v.func == "exit" && !levels.empty?
                s = LD.assert_states(s, levels[0], lit(v.args[0]))
              elsif LD.call_consumes?(v.func, levels)
                s = LD.or_all(s, LD::G2)
              end
            when "update_prop"
              s = LD.or_all(s, LD::G2) if LD.on?(level(v.value_ref), LD::BT | LD::BF)
            when "add_output"
              s = LD.or_all(s, LD::G2) if (v.state_values || []).any? { |a| LD.on?(level(a), LD::BT | LD::BF) }
            when "assert"
              s = LD.assert_states(s, level(v.value_ref), lit(v.value_ref))
              s = LD.or_all(s, LD::P) if asserted_pin?(v.value_ref, Set.new)
            when "method_call"
              ex = @helper_exits.call(v.method, (v.args || []).map { |a| level(a) })
              s = LD.compose(s, ex) if ex
            when "if"
              value_only = value_arms(v).any? { |l| !l.nil? } && !calls_helper?(v.then) && !calls_helper?(v.else_)
              s = LD.branch_states(s, level(v.cond), value_only, ->(x) { run(v.then, x) }, ->(x) { run(v.else_, x) })
            when "loop" then s |= run(v.body, s)
            end
          end
          s
        end

        # Taint level of one binding name (a helper's return: its last binding).
        def level_of(name)
          level(name)
        end

        private

        def level(name)
          @taint[name] || LD::NONE
        end

        # The boolean literal each arm of a VALUE if is (&&, ||, a ternary with
        # a literal arm), or nil. An arm that assigns a name the method binds
        # elsewhere (or a parameter) is a statement, not a value.
        def value_arms(v)
          return [nil, nil] if [v.then, v.else_].any? { |arm| arm.nil? || arm.empty? }

          [v.then, v.else_].map do |arm|
            b = arm[0]
            next nil if arm.length != 1 || b.value.nil? || b.value.kind != "load_const"

            (@defs[b.name] || []).length == 1 && !@param_names.include?(b.name) ? b.value.const_bool : nil
          end
        end

        # True iff a method_call sits anywhere in +bs+.
        def calls_helper?(bs)
          (bs || []).any? do |b|
            v = b.value
            next false if v.nil?

            v.kind == "method_call" || (v.kind == "if" && (calls_helper?(v.then) || calls_helper?(v.else_))) ||
              (v.kind == "loop" && calls_helper?(v.body))
          end
        end

        # The bigint or boolean constant a temp is bound to, or nil.
        def lit(name)
          seen = Set.new
          while !name.nil? && seen.add?(name)
            vs = @defs[name] || []
            return nil unless vs.length == 1 && vs[0].kind == "load_const"
            return vs[0].const_bool unless vs[0].const_bool.nil?
            return vs[0].const_big_int unless vs[0].const_big_int.nil?

            name = PreimageRules.ref_target(vs[0])
          end
          nil
        end

        def literal(name)
          v = lit(name)
          v.is_a?(Integer) ? v : nil
        end

        def compare(v)
          return :none unless v.kind == "bin_op"

          LD.classify_compare(v.op, v.left, v.right, method(:level), ->(x) { literal(x) })
        end

        # Does assert(name) imply a pin?
        def asserted_pin?(name, seen)
          return false if name.nil? || !seen.add?(name)

          vs = @defs[name] || []
          return false unless vs.length == 1

          v = vs[0]
          return true if compare(v) == :pin || @self_pin_compares.include?(v)

          r = PreimageRules.ref_target(v)
          return asserted_pin?(r, seen) unless r.nil?

          # a && b lowers to: if a then [..., b] else [false].
          if v.kind == "if" && LocktimeDomain.const_false_arm?(v.else_) && v.then.is_a?(Array) && !v.then.empty?
            return asserted_pin?(v.cond, seen) || asserted_pin?(v.then[-1].name, seen)
          end
          false
        end
      end
    end
  end
end
