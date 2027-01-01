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
        byte_ops = methods.any? { |m| byte_op?(m.body) }
        methods.each do |m|
          next if !m.is_public || m.name == "constructor"

          # F-0459: as SourceGates' @tied_props: the walk repeats until it stops growing.
          tied_props = Set.new
          ex = nil
          loop do
            before = tied_props.length
            ex = Helpers.new(privates, tied_props, byte_ops).exits(m, [])
            break if tied_props.length == before
          end
          return LD.locktime_domain_message(m.name) if LD.unpinned?(ex)
        end
        nil
      end

      # What a Gates asks about the private helpers its method calls (by name and
      # argument levels). Mirrors IrHelpers in locktime-domain.ts.
      def self.byte_op?(bs)
        (bs || []).any? do |b|
          v = b.value
          next false if v.nil?

          case v.kind
          when "bin_op", "unary_op" then LD.byte_op?(v.op)
          when "if" then byte_op?(v.then) || byte_op?(v.else_)
          when "loop" then byte_op?(v.body)
          end
        end
      end

      class Helpers
        # byte_ops (F-0459): does the program use a byte operator (see
        # LD.op_may_fail?)?
        attr_reader :privates, :tied_props, :byte_ops

        def initialize(privates, tied_props, byte_ops)
          @privates = privates
          @byte_ops = byte_ops
          @tied_props = tied_props
          @exits_of = {}
          @gates_of = {}
          @in_progress = Set.new
          @returns_reached = Set.new
          @numbers = {}
        end

        # The analysis of +m+ for these argument levels (nil inside a call cycle)
        # and its cache key.
        def gates(m, arg_levels)
          params, sig = LD.helper_params(m.params, arg_levels)
          key = [m.name, sig]
          unless @gates_of.key?(key)
            @gates_of[key] = nil
            @gates_of[key] = Gates.new(m, params, self)
          end
          [@gates_of[key], key]
        end

        def exits(m, arg_levels)
          g, key = gates(m, arg_levels)
          return @exits_of[key] if @exits_of.key?(key)
          return LD::FRESH if g.nil? || @in_progress.include?(m.name)

          @in_progress.add(m.name)
          ex = g.run(m.body, LD::FRESH)
          @in_progress.delete(m.name)
          @exits_of[key] = ex
        end

        # A helper's RETURN level: the level of its last binding (the value the
        # inlined call yields). A cycle contributes NONE.
        def returns(name, arg_levels)
          m = @privates[name]
          return LD::NONE if m.nil? || m.body.nil? || m.body.empty?

          g, = gates(m, arg_levels)
          g ? g.level_of(m.body[-1].name) : LD::NONE
        end

        # F-0459: the helper's parameters, by position, an equality ties.
        def tied(name, arg_levels)
          m = @privates[name]
          g, = gates(m, arg_levels) if m
          g ? g.tied : []
        end

        # F-0459: as SourceGates#reach_return.
        def reach_return(name)
          m = @privates[name]
          return if m.nil? || !@returns_reached.add?(name)

          g, = gates(m, [])
          g.reach([m.body[-1].name]) if g && m.body && !m.body.empty?
        end

        # F-0459: Gates#number? of the helper's return value.
        def returns_number?(name)
          m = @privates[name]
          return false if m.nil? || m.body.nil? || m.body.empty?

          unless @numbers.key?(name)
            @numbers[name] = false # a call cycle
            g, = gates(m, [])
            @numbers[name] = g ? g.number?(m.body[-1].name) : false
          end
          @numbers[name]
        end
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
        # F-0459: parameters, by position, an equality ties to the locktime.
        attr_reader :tied

        def initialize(method, params, helpers)
          @helpers = helpers
          # Parameters not declared boolean.
          @number_params = (method.params || []).reject { |p| p.type == "boolean" }.map(&:name)
          # The block each name is (last) bound in.
          @home = {}
          # F-0459: values an assert requires to be true (SourceGates#expr's +must+).
          @must = Set.new.compare_by_identity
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
              @home[b.name] = bs
            end
          end
          index.call(method.body)
          require_asserted(method.body)
          ties = Set.new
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
              own = LD.join_levels([own, LD::INC | LD::DEC]) if ties.include?(v.name)
              env.key?(v.name) ? LD.join_levels([own, env[v.name]]) : own
            when "load_prop" then LD.bits(helpers.tied_props.include?(v.name), LD::INC | LD::DEC)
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

              helpers.returns(v.method, levels)
            else LD::NONE
            end
          end
          names = (method.params || []).map(&:name)
          loop do
            @taint = LD.solve_levels(binds, level_in)
            before = helpers.tied_props.length
            reached = reach(equated)
            # A parameter's own level, its reassignments aside, as the source path solves it.
            fresh = names.select do |n|
              reached.include?(n) && !ties.include?(n) && LD.join_levels([params[n] || LD::NONE, level(n)]) == LD::NONE
            end
            ties.merge(fresh)
            next if !fresh.empty? || helpers.tied_props.length != before

            @tied = names.each_index.select { |i| reached.include?(names[i]) }
            break
          end
        end

        # F-0459: as SourceGates#reach, over temps; returns the parameters.
        def reach(roots)
          seen = Set.new
          params = Set.new
          work = roots.dup
          until work.empty?
            n = work.pop
            next unless seen.add?(n)

            (@defs[n] || []).each do |v|
              r = PreimageRules.ref_target(v)
              unless r.nil?
                work << r
                next
              end
              case v.kind
              when "load_param"
                params << v.name if @param_names.include?(v.name)
                work << v.name
              when "load_prop" then @helpers.tied_props << v.name
              when "bin_op" then work.push(v.left, v.right)
              when "unary_op" then work << v.operand
              when "call"
                # The read itself is no name.
                work.concat(v.args || []) unless v.func == "extractLocktime"
              when "method_call"
                @helpers.reach_return(v.method)
                work.concat(v.args || [])
              when "array_literal" then work.concat(v.elements || [])
              when "if"
                work << v.cond
                [v.then, v.else_].each { |arm| work << arm[-1].name unless arm.nil? || arm.empty? }
              end
            end
          end
          params
        end

        def run(bs, states)
          s = states
          (bs || []).each do |b|
            v = b.value
            next if v.nil?

            case v.kind
            when "bin_op"
              s = LD.or_all(s, LD::G) if compare(v) == :gate
              s = LD.or_all(s, LD::G2) if LD.op_fails?(v.op, level(v.left), level(v.right))
            when "unary_op"
              s = LD.or_all(s, LD::G2) if LD.op_fails?(v.op, level(v.operand), LD::NONE)
            when "call"
              levels = (v.args || []).map { |a| level(a) }
              if v.func == "exit" && !levels.empty?
                s = LD.assert_states(s, levels[0], lit(v.args[0]))
              elsif LD.call_consumes?(v.func, levels)
                s = LD.or_all(s, LD::G2)
              end
            when "update_prop"
              s = LD.or_all(s, LD::G2) if store_escapes?(v.name, v.value_ref)
            when "add_output"
              s = LD.or_all(s, LD::G2) if [v.satoshis, *v.state_values].any? { |a| LD.escapes?(level(a)) }
            when "add_raw_output", "add_data_output"
              s = LD.or_all(s, LD::G2) if [v.satoshis, v.script_bytes].any? { |a| LD.escapes?(level(a)) }
            when "assert"
              s = LD.assert_states(s, level(v.value_ref), lit(v.value_ref))
              s = LD.or_all(s, LD::P) if asserted_pin?(v.value_ref, Set.new)
            when "method_call"
              m = @helpers.privates[v.method]
              s = LD.compose(s, @helpers.exits(m, (v.args || []).map { |a| level(a) })) if m
            when "if"
              tl, el = value_arms(v)
              s = LD.branch_states(s, level(v.cond), @must.include?(v), [arm_of(v.then, tl), arm_of(v.else_, el)],
                                   ->(x) { run(v.then, x) }, ->(x) { run(v.else_, x) })
            when "loop" then s |= run(v.body, s)
            end
          end
          s
        end

        # Taint level of one binding name (a helper's return: its last binding).
        def level_of(name)
          level(name)
        end

        # May this value be a number (or byte string), not a boolean?
        def number?(name, seen = Set.new)
          return false unless seen.add?(name)

          (@defs[name] || []).any? do |v|
            r = PreimageRules.ref_target(v)
            next number?(r, seen) unless r.nil?

            case v.kind
            when "bin_op" then LD::PROPAGATE.include?(v.op)
            when "unary_op" then LD::PROPAGATE_UNARY.include?(v.op)
            when "call" then !LD.returns_boolean?(v.func)
            when "method_call" then @helpers.returns_number?(v.method)
            when "if" then [v.then, v.else_].any? { |arm| !(arm.nil? || arm.empty?) && number?(arm[-1].name, seen) }
            when "load_param" then @number_params.include?(v.name)
            end
          end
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

        # F-0459: marks the ifs an assert of the same block requires to be true: the
        # asserted one, and through it what each arm yields and (when the else arm
        # is the literal false, the && lowering) the condition.
        def require_asserted(bs)
          mark = lambda do |name, block|
            vs = @defs[name] || []
            next unless vs.length == 1 && vs[0].kind == "if" && @home[name].equal?(block)

            v = vs[0]
            @must << v
            mark.call(v.cond, block) if LocktimeDomain.const_false_arm?(v.else_)
            [v.then, v.else_].each { |arm| mark.call(arm[-1].name, arm) unless arm.nil? || arm.empty? }
          end
          (bs || []).each do |b|
            v = b.value
            next if v.nil?

            case v.kind
            when "assert" then mark.call(v.value_ref, bs)
            when "if"
              require_asserted(v.then)
              require_asserted(v.else_)
            when "loop" then require_asserted(v.body)
            end
          end
        end

        # F-0459: as SourceGates#equated: the names the method equates with a
        # locktime-derived value.
        def equated
          out = []
          @defs.each_value do |vs|
            vs.each do |v|
              args = v.args || []
              tests = []
              case v.kind
              when "bin_op"
                names = [v.left, v.right]
                next unless v.op == "===" || v.op == "!=="

                if names.any? { |n| [true, false].include?(lit(n)) } then tests = names
                elsif names.any? { |n| LD.carries?(level(n)) } then out.concat(names)
                end
              when "method_call"
                tied = @helpers.tied(v.method, args.map { |a| level(a) })
                args.each_with_index { |a, i| out << a if tied.include?(i) }
              when "call" then out << args[0] if v.func == "bool" && args[0] && LD.carries?(level(args[0]))
              when "update_prop" then out << v.value_ref if @helpers.tied_props.include?(v.name)
              when "if" then tests = [v.cond]
              when "unary_op" then tests = [v.operand] if v.op == "!"
              end
              # A number used as a boolean (hand-written IR only) is a compare with zero.
              out.concat(tests.select { |n| number?(n) && LD.carries?(level(n)) })
            end
          end
          out
        end

        # F-0459: as SourceGates#arm_of.
        def arm_of(bs, lit)
          arm = LD::Arm.new(lit, false, false)
          work = (bs || []).dup
          until work.empty?
            b = work.pop
            v = b.value
            next if v.nil?

            arm.active = arm.effect = true if (@defs[b.name] || []).length != 1 || @param_names.include?(b.name)
            case v.kind
            when "load_param", "load_prop", "load_const", "array_literal" then next
            when "unary_op" then arm.active = true if LD.op_may_fail?(v.op, nil, @helpers.byte_ops)
            when "bin_op" then arm.active = true if LD.op_may_fail?(v.op, direct_lit(v.right), @helpers.byte_ops)
            when "call" then arm.active = true if @helpers.byte_ops || !LD.never_fails?(v.func)
            when "if" then work.concat(v.then || []).concat(v.else_ || [])
            when "assert", "check_preimage", "get_state_script", "deserialize_state" then arm.active = true
            else arm.active = arm.effect = true
            end
          end
          arm
        end

        # The constant a temp is bound to itself (not through a local, as the
        # source path reads a literal).
        def direct_lit(name)
          v = (@defs[name] || [])[0]
          v && PreimageRules.ref_target(v).nil? ? lit(name) : nil
        end

        # F-0459: does storing +value+ in property +prop+ lose sight of the
        # locktime? An arm that stores the property's own value back stores
        # nothing: a store in one arm of a statement if is lowered to
        # prop = if c then value else prop.
        def store_escapes?(prop, value)
          vs = @defs[value] || []
          return false if !vs.empty? && vs.all? { |v| v.kind == "load_prop" && v.name == prop }

          v = vs[0]
          if vs.length == 1 && v.kind == "if" && [v.then, v.else_].none? { |arm| arm.nil? || arm.empty? } &&
             value_arms(v) == [nil, nil]
            return [v.then, v.else_].any? { |arm| store_escapes?(prop, arm[-1].name) }
          end
          LD.escapes?(level(value))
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
