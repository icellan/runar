# frozen_string_literal: true

module RunarCompiler
  # F-0204 / F-0250: the artifact's `scriptCodeParams`, computed from the final
  # ANF exactly as the TS reference
  # (packages/runar-ir-schema/src/script-code-params.ts, which documents the
  # rules) does.
  class ScriptCodeParams
    # No OP_CODESEPARATOR ran before the check.
    WHOLE = -1
    # Checked against more than one part of the script.
    UNDECIDED = -2

    NONE = [].freeze

    # @param code_separator_count [Integer] OP_CODESEPARATORs in the script
    # @return [Array<Hash>] empty = the artifact leaves the field out
    def self.compute(program, code_separator_count)
      return [] if code_separator_count.zero?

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
      return [] if @raw_separator

      stateful = @program.parent_class == "StatefulSmartContract"
      entries = run
      if @emitted != count
        return [] if !stateful || count != 1

        @prologue = true
        entries = run
      end
      if stateful
        names = public_methods_of_program.map(&:name)
        legacy = lambda do |method|
          i = names.index(method)
          i < count ? i : 0
        end
        return [] if entries.all? { |e| e["separator"] == legacy.call(e["method"]) }
      end
      entries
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
    end

    def const_str(value)
      s = value.const_string.nil? ? value.raw_value : value.const_string
      s.is_a?(String) ? s : nil
    end

    # Walks one body; returns the separator in force after it.
    def walk(body, env, state)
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
          (v.elements || []).each { |e| out |= env.fetch(e, NONE) }
        when "bin_op"
          out = env.fetch(v.left, NONE) | env.fetch(v.right, NONE)
        when "unary_op"
          out = env.fetch(v.operand, NONE)
        when "call"
          args = v.args || []
          if %w[checkSig checkMultiSig].include?(v.func)
            record(env.fetch(args[0], NONE), state) unless args.empty?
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
            last = (helper.body || []).last
            out = inner.fetch(last.name, NONE) if last
          end
        when "if"
          then_env = env.dup
          else_env = env.dup
          then_state = walk(v.then, then_env, state)
          else_state = walk(v.else_, else_env, state)
          env.replace(then_env.merge(else_env) { |_, a, c| a | c })
          [v.then, v.else_].each do |arm|
            last = (arm || []).last
            out |= env.fetch(last.name, NONE) if last
          end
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
              before.each { |k, t| env[k] = env.fetch(k, NONE) | t }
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
      public_methods_of_program.each do |m|
        @sites = {}
        @preimages = []
        env = m.params.to_h { |p| ["param #{p.name}", [p.name]] }
        walk(m.body, env, @prologue ? 0 : WHOLE)
        type_of = m.params.to_h { |p| [p.name, p.type] }
        next unless @preimages.all? { |t| t.length == 1 && type_of[t[0]] == "SigHashPreimage" }

        m.params.each do |p|
          seen = @sites[p.name]
          next if seen.nil? || !%w[Sig SigHashPreimage].include?(p.type)

          entries << {
            "method" => m.name, "param" => p.name, "separator" => seen.length == 1 ? seen[0] : UNDECIDED,
          }
        end
      end
      entries
    end
  end
end
