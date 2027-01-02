# frozen_string_literal: true

require "set"

module RunarCompiler
  # #244: which state properties a public method may change, computed from the
  # final ANF exactly as the TS reference
  # (packages/runar-compiler/src/artifact/invariant-state.ts, which documents
  # the rules) does.
  class InvariantState
    REF = "@ref:"

    # @return [Set<String>] the state properties a public method may change. A
    #   property not in it keeps its value in every continuation the contract builds.
    def self.changing_props(program)
      new(program).changing_props
    end

    def initialize(program)
      @program = program
      @state = program.properties.reject(&:readonly).map(&:name)
      @methods = program.methods.to_h { |m| [m.name, m] }
      @seen = Set.new
      @changing = Set.new
    end

    def changing_props
      @program.methods.each { |m| visit(m) if m.is_public && m.name != "constructor" }
      @changing
    end

    private

    def visit(method)
      return unless @seen.add?(method.name)

      defs = {} # nil value: bound more than once, or not by a binding
      values = []
      method.params.each { |p| define(defs, p.name, nil) }
      collect(method.body, defs, values)

      values.each do |v|
        case v.kind
        when "update_prop" then @changing << v.name
        when "add_output" then check_output(v.state_values || [], defs)
        when "method_call"
          callee = @methods[v.method]
          callee ? visit(callee) : @changing.merge(@state)
        when "raw_script" then @changing.merge(@state)
        end
      end
    end

    def define(defs, name, value)
      defs[name] = defs.key?(name) ? nil : value
    end

    def collect(body, defs, values)
      (body || []).each do |b|
        define(defs, b.name, b.value)
        values << b.value
        case b.value.kind
        when "if"
          collect(b.value.then, defs, values)
          collect(b.value.else_, defs, values)
        when "loop"
          define(defs, b.value.iter_var, nil)
          collect(b.value.body, defs, values)
        end
      end
    end

    def check_output(out, defs)
      return @changing.merge(@state) if out.length != @state.length

      @state.zip(out) { |name, ref| @changing << name if prop_of(ref, defs) != name }
    end

    # The property whose value +name+ holds, if that is certain.
    def prop_of(name, defs)
      (defs.size + 1).times do
        d = defs[name]
        return nil if d.nil?
        return d.name if d.kind == "load_prop"
        return nil unless d.kind == "load_const"

        const = d.const_string.nil? ? d.raw_value : d.const_string
        return nil unless const.is_a?(String) && const.start_with?(REF)

        name = const.delete_prefix(REF)
      end
      nil
    end
  end
end
