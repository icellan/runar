# frozen_string_literal: true

# Statements in a constructor body, or in a `.runar.go` / `.runar.rs` `init()`, that
# no compiled contract would carry.
#
# The constructor body is not compiled into the locking script. One statement in
# it sets a value: a top-level `this.p = x`, where `x` is a constructor parameter,
# which gives `p` its deploy-time slot. Every other write used to vanish without a
# word: `c: bigint = 0n` with `this.c = 5n` in the constructor deployed 0, and
# `if (c > 5n) { c = 5n; } this.c = c;` deployed the argument unclamped.
#
# `find` returns every such write, following calls to the contract's own methods.
# A bare name counts as a write when it is a parameter or a property (`.runar.sol`
# writes `c++` for `this.c++`) and no local of that name is in scope. A property
# that has no initializer and is never assigned a parameter is left out for its
# top-level writes: the "has no deploy-time value" check already refuses it.
#
# An output intrinsic (`this.addOutput(...)`) reached from the constructor is
# reported too: the constructor adds no output.
#
# An `assert` reached from the constructor is reported too: it does not check the
# deployment arguments.
#
# A call to any other built-in is reported too, whether or not its value is used:
# `safediv(1n, k)` looks like a zero check and checks nothing.
#
# The rule and the sentences are identical in all seven tiers.

require "set"
require_relative "ast_nodes"

module RunarCompiler
  module Frontend
    class ConstructorWrites
      # A statement in init() other than `property = value`.
      INIT_STATEMENT_MESSAGE =
        "init() may contain only 'property = value' assignments to declared properties; " \
        "any other statement in it would be ignored"

      # An exported `Init()` without parameters in .runar.go. It lowers to the name of
      # the init() hook and would be consumed as one, not kept as a public method (F-0093).
      INIT_EXPORTED_MESSAGE =
        "exported Init() is not the property-initializer hook: name it init() (unexported) to set " \
        "property defaults, or give it parameters to make it a public method"

      def self.write_message(name)
        "The constructor's write to '#{name}' would be ignored: the constructor body is not compiled " \
          "into the locking script, and only a top-level assignment of a constructor parameter to a " \
          "property sets a value. Give the property a literal initializer, or pass the value as a " \
          "constructor argument."
      end

      ASSERT_MESSAGE =
        "The constructor's assert would be ignored: the constructor body is not compiled into the locking script, so it d" \
        "oes not check the deployment arguments. Check them before deploying, or assert the condition in a public method."

      OUTPUT_INTRINSICS = %w[addOutput addRawOutput addDataOutput].freeze

      def self.output_message(name)
        "The constructor's call to '#{name}' would be ignored: the constructor body is not compiled " \
          "into the locking script, so it cannot add an output. Add the output in a public method."
      end

      def self.call_message(name)
        "The constructor's call to '#{name}' would be ignored: the constructor body is not compiled " \
          "into the locking script, so the call has no effect. Compute or check the value before " \
          "deploying, or make the call in a public method."
      end

      # [message, location] of every constructor statement that would be ignored.
      def self.find(contract)
        new(contract).find
      end

      def initialize(contract)
        @contract = contract
        @ctor = contract.constructor
        @params = @ctor.params.map(&:name).to_set
        @initialized = contract.properties.reject { |p| p.initializer.nil? }.map(&:name).to_set
        @methods = contract.methods.to_h { |m| [m.name, m] }
        @param_fed = @ctor.body.select do |s|
          s.is_a?(AssignmentStmt) && s.target.is_a?(PropertyAccessExpr) && param?(s.value, @params)
        end.map { |s| s.target.property }.to_set
        @out = []
        # [called own method, location of the constructor statement that reaches it]
        @calls = []
        # Set while a called method is walked: its writes are reported at the call.
        @call_loc = nil
      end

      def find
        block(@ctor.body, @params + @contract.properties.map(&:name), true)
        visited = Set.new
        until @calls.empty?
          name, loc = @calls.shift
          next unless visited.add?(name)

          @call_loc = loc
          block(@methods[name].body, Set.new, false)
        end
        @out
      end

      private

      # +e+ is a bare constructor parameter that no local shadows.
      def param?(e, in_scope)
        e.is_a?(Identifier) && @params.include?(e.name) && in_scope.include?(e.name)
      end

      def write(target, names, loc)
        target = target.object while target.is_a?(IndexAccessExpr)
        case target
        when PropertyAccessExpr
          @out << [self.class.write_message(target.property), @call_loc || loc]
        when Identifier
          @out << [self.class.write_message(target.name), @call_loc || loc] if names.include?(target.name)
        end
      end

      def call(name, loc)
        @calls << [name, @call_loc || loc] if @methods.key?(name)
      end

      def assertion(loc)
        @out << [ASSERT_MESSAGE, @call_loc || loc]
      end

      def builtin_call(name, loc)
        return if %w[super assert].include?(name) || @methods.key?(name)

        @out << [self.class.call_message(name), @call_loc || loc]
      end

      def output(name, loc)
        @out << [self.class.output_message(name), @call_loc || loc] if OUTPUT_INTRINSICS.include?(name)
      end

      def expr(e, names, loc)
        case e
        when IncrementExpr, DecrementExpr
          write(e.operand, names, loc)
          expr(e.operand, names, loc)
        when BinaryExpr
          expr(e.left, names, loc)
          expr(e.right, names, loc)
        when UnaryExpr
          expr(e.operand, names, loc)
        when CallExpr
          case e.callee
          when Identifier
            # A bare super(...) runs no method of the contract.
            call(e.callee.name, loc) unless e.callee.name == "super"
            builtin_call(e.callee.name, loc)
            assertion(loc) if e.callee.name == "assert"
          when PropertyAccessExpr, MemberExpr
            call(e.callee.property, loc)
            output(e.callee.property, loc)
            builtin_call(e.callee.property, loc) if e.callee.property == "getStateScript"
          end
          expr(e.callee, names, loc)
          (e.args || []).each { |a| expr(a, names, loc) }
        when MethodCallExpr
          call(e.method, loc)
          output(e.method, loc)
          builtin_call(e.method, loc) if e.method == "getStateScript"
          expr(e.object, names, loc)
          (e.args || []).each { |a| expr(a, names, loc) }
        when MemberExpr
          expr(e.object, names, loc)
        when TernaryExpr
          expr(e.condition, names, loc)
          expr(e.consequent, names, loc)
          expr(e.alternate, names, loc)
        when IndexAccessExpr
          expr(e.object, names, loc)
          expr(e.index, names, loc)
        when ArrayLiteralExpr
          (e.elements || []).each { |el| expr(el, names, loc) }
        end
      end

      def assignment(stmt, names, top)
        loc = stmt.source_location
        handled = top && stmt.target.is_a?(PropertyAccessExpr) &&
                  (param?(stmt.value, names) ||
                   (!@initialized.include?(stmt.target.property) && !@param_fed.include?(stmt.target.property)))
        write(stmt.target, names, loc) unless handled
        # A call as the target (`abs(a) = 5n`) is refused by the type checker.
        expr(stmt.target, names, loc) unless stmt.target.is_a?(CallExpr) || stmt.target.is_a?(MethodCallExpr)
        expr(stmt.value, names, loc)
      end

      def statement(stmt, names, top)
        case stmt
        when VariableDeclStmt
          expr(stmt.init, names, stmt.source_location)
        when AssignmentStmt
          assignment(stmt, names, top)
        when IfStmt
          expr(stmt.condition, names, stmt.source_location)
          block(stmt.then, names, false)
          block(stmt.else_, names, false)
        when ForStmt
          unless stmt.init.nil?
            expr(stmt.init.init, names, stmt.source_location)
            names -= [stmt.init.name]
          end
          expr(stmt.condition, names, stmt.source_location)
          statement(stmt.update, names, false)
          block(stmt.body, names, false)
        when ReturnStmt
          expr(stmt.value, names, stmt.source_location)
        when ExpressionStmt
          expr(stmt.expr, names, stmt.source_location)
        when AssertStmt
          assertion(stmt.source_location)
          expr(stmt.condition, names, stmt.source_location)
        end
      end

      def block(stmts, names, top)
        (stmts || []).each do |stmt|
          statement(stmt, names, top)
          names -= [stmt.name] if stmt.is_a?(VariableDeclStmt)
        end
      end
    end
  end
end
