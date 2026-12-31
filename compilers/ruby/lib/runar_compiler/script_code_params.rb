# frozen_string_literal: true

module RunarCompiler
  # F-0204 / F-0250: the artifact's `scriptCodeParams` and `scriptCodePaths`,
  # computed from the final ANF exactly as the TS reference
  # (packages/runar-ir-schema/src/script-code-params.ts, which documents the
  # rules) does.
  class ScriptCodeParams
    # No OP_CODESEPARATOR ran before the check.
    WHOLE = -1
    # Checked against more than one part of the script, whatever path a spend takes.
    UNDECIDED = -2
    # In a value's param set: on another path the value holds none of these params.
    MAYBE = "?"
    # More paths than this: record one empty path, which says that nothing is known.
    MAX_PATHS = 64

    NONE = [].freeze

    # @param code_separator_count [Integer] OP_CODESEPARATORs in the script
    # @return [Array(Array<Hash>, Array<Hash>)] params and paths; empty = the
    #   artifact leaves the field out
    def self.compute(program, code_separator_count)
      return [[], []] if code_separator_count.zero?

      new(program).compute(code_separator_count)
    end

    def initialize(program)
      @program = program
      @helpers = {}
      program.methods.each { |m| @helpers[m.name] = m if !m.is_public && m.name != "constructor" }
      @scan_memo = {}
      @raw_separator = false
      @emitted = 0      # separators written so far, in script order
      @prologue = false # one separator at the start serves every method
    end

    def compute(count)
      @program.methods.each { |m| check?(m.body) }
      return [[], []] if @raw_separator

      stateful = @program.parent_class == "StatefulSmartContract"
      entries, together = run
      if @emitted != count
        return [[], []] if !stateful || count != 1

        @prologue = true
        entries, together = run
      end
      if stateful
        names = public_methods_of_program.map(&:name)
        legacy = lambda do |method|
          i = names.index(method)
          i < count ? i : 0
        end
        return [[], []] if entries.all? { |e| e["separator"] == legacy.call(e["method"]) }
      end
      [entries, together]
    end

    private

    def public_methods_of_program
      @program.methods.select { |m| m.is_public && m.name != "constructor" }
    end

    # Whether a body (helpers included) contains a check_preimage; also notes a
    # raw_script that holds the byte 0xab.
    def check?(body)
      found = false
      (body || []).each do |b|
        v = b.value
        case v.kind
        when "check_preimage"
          found = true
        when "raw_script"
          @raw_separator = true if v.bytes.to_s.downcase.scan(/../).include?("ab")
        when "if"
          arms = [check?(v.then), check?(v.else_)]
          found ||= arms.any?
        when "loop"
          found = check?(v.body) || found
        when "method_call"
          next unless @helpers.key?(v.method)

          unless @scan_memo.key?(v.method)
            @scan_memo[v.method] = false # recursion is rejected by the validator
            @scan_memo[v.method] = check?(@helpers[v.method].body)
          end
          found ||= @scan_memo[v.method]
        end
      end
      found
    end

    def record(params, state)
      params.each { |p| @sites[p] = (@sites[p] || []) | [state] }
      return if params.include?(MAYBE) || state == UNDECIDED

      @must |= params.map { |p| [:type, @type_of[p], state] }
      @must |= [[:param, params[0], state]] if params.length == 1
    end

    # Keeps the paths that do not hold all params of another one. A path is a
    # sorted array of positions in @sigs.
    def set_paths(paths)
      paths = paths.uniq
      @paths = paths.reject { |p| paths.any? { |q| q != p && (q - p).empty? } }
      @paths_unknown ||= @paths.length > MAX_PATHS
      @paths = [[]] if @paths_unknown
    end

    # A signature check that reads one of `params`.
    def extend_paths(params)
      return if params.empty? || @paths_unknown

      read = params.map { |p| [@sigs.index(p)].compact }
      set_paths(@paths.flat_map { |path| read.map { |one| (path | one).sort } })
    end

    # Whether every path checks this param, or this type, at two parts.
    def conflicts?(kind, name)
      @must.count { |k, n, _| k == kind && n == name } > 1
    end

    # What a value holds after two paths meet.
    def join(one, other)
      one.empty? == other.empty? ? one | other : one | other | [MAYBE]
    end

    def last_of(body, env)
      last = (body || []).last
      last ? env.fetch(last.name, NONE) : NONE
    end

    def const_str(value)
      s = value.const_string.nil? ? value.raw_value : value.const_string
      s.is_a?(String) ? s : nil
    end

    # Walks one body; returns the separator in force after it.
    def walk(body, env, state)
      # Array literals of this body, element by element: checkMultiSig checks them all.
      elements = {}
      (body || []).each do |b|
        v = b.value
        out = NONE
        case v.kind
        when "load_const"
          s = const_str(v)
          out = env.fetch(s[5..], NONE) if s&.start_with?("@ref:")
        when "load_param"
          out = env.fetch("param #{v.name}", NONE)
        when "array_literal"
          elements[b.name] = (v.elements || []).map { |e| env.fetch(e, NONE) }
          out = elements[b.name].reduce(NONE, :|)
        when "bin_op"
          out = env.fetch(v.left, NONE) | env.fetch(v.right, NONE)
        when "unary_op"
          out = env.fetch(v.operand, NONE)
        when "call"
          args = v.args || []
          if %w[checkSig checkMultiSig].include?(v.func)
            unless args.empty?
              record(env.fetch(args[0], NONE), state)
              elements.fetch(args[0], [env.fetch(args[0], NONE)]).each { |t| extend_paths(t) }
            end
          else
            args.each { |a| out |= env.fetch(a, NONE) }
          end
        when "check_preimage"
          unless @prologue
            state = @emitted
            @emitted += 1
          end
          @preimages << env.fetch(v.preimage, NONE)
          record(@preimages.last, state)
        when "method_call"
          if (helper = @helpers[v.method])
            args = v.args || []
            inner = {}
            helper.params.each_with_index { |p, i| inner["param #{p.name}"] = env.fetch(args[i], NONE) }
            state = walk(helper.body, inner, state)
            out = last_of(helper.body, inner)
          end
        when "if"
          then_env = env.dup
          else_env = env.dup
          before_must = @must
          before_paths = @paths
          then_state = walk(v.then, then_env, state)
          after_then = @must
          then_paths = @paths
          @paths = before_paths
          @must = before_must
          else_state = walk(v.else_, else_env, state)
          @must &= after_then
          set_paths(then_paths + @paths)
          (then_env.keys | else_env.keys).each do |k|
            env[k] = join(then_env.fetch(k, NONE), else_env.fetch(k, NONE))
          end
          out = join(last_of(v.then, then_env), last_of(v.else_, else_env))
          state = then_state == else_state ? then_state : UNDECIDED
        when "loop"
          count = v.count || 0
          if check?(v.body)
            count.times { state = walk(v.body, env, state) }
          elsif count.positive?
            # No separator inside: repeat only until the aliases settle.
            size = -1
            loop do
              before = env.dup
              walk(v.body, env, state)
              before.each { |k, t| env[k] = join(env.fetch(k, NONE), t) }
              total = env.values.sum(&:length)
              break if total == size

              size = total
            end
          end
        end
        env[b.name] = out
      end
      state
    end

    def run
      @emitted = 0
      entries = []
      together = []
      public_methods_of_program.each do |m|
        @sites = {}
        @preimages = []
        @must = []
        @sigs = m.params.select { |p| p.type == "Sig" }.map(&:name)
        @paths = [[]]
        @paths_unknown = false
        @type_of = m.params.to_h { |p| [p.name, p.type] }
        env = m.params.to_h { |p| ["param #{p.name}", [p.name]] }
        walk(m.body, env, @prologue ? 0 : WHOLE)
        next unless @preimages.all? { |t| t.length == 1 && @type_of[t[0]] == "SigHashPreimage" }

        parts_of = { "Sig" => [], "SigHashPreimage" => [] }
        own = []
        branch_dependent = false
        m.params.each do |p|
          seen = @sites[p.name]
          next if seen.nil? || !parts_of.key?(p.type)

          separator = seen.length == 1 ? seen[0] : UNDECIDED
          branch_dependent ||= seen.include?(UNDECIDED) || (seen.length > 1 && !conflicts?(:param, p.name))
          parts_of[p.type] |= [separator]
          own << { "method" => m.name, "param" => p.name, "separator" => separator }
        end
        branch_dependent ||= parts_of.any? { |type, parts| parts.length > 1 && !conflicts?(:type, type) }
        next if branch_dependent

        entries.concat(own)
        next unless parts_of["Sig"].length > 1

        @paths.sort.each do |path|
          together << { "method" => m.name, "params" => path.map { |i| @sigs[i] } }
        end
      end
      [entries, together]
    end
  end
end
