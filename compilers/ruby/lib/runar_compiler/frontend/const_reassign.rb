# frozen_string_literal: true

# N-342 -- a +const+ local on the +.runar.ts+ surface cannot be reassigned;
# since N-344 the same holds for +.runar.rs+ (+let+ without +mut+) and
# +.runar.zig+ (+const+).
#
# spec/grammar.md section 9: "+const+ variables cannot be reassigned." The
# parser recorded +mutable = false+ for +const+ and nothing ever read it, so
# +const s = 1n; s = s + x;+ compiled. Refused, with one sentence in all seven
# tiers: +x = e+ (and the compound forms the parser desugars to it), +x+++ /
# +++x+ / +x--+ / +--x+, as a statement or anywhere inside an expression
# (F-0319), located at the enclosing statement, and a +const+ for-initializer,
# which the loop's own +i++ then advances. Element writes (+x[0] = e+) are not touched. Scoping
# follows blocks. Runs on the +.runar.ts+, +.runar.rs+ and +.runar.zig+
# parse results, whose parsers record the declaration kind faithfully: other
# surfaces spell immutability differently and several parsers record +mutable+
# as a constant.

require_relative "ast_nodes"
require_relative "diagnostic"

module RunarCompiler
  module Frontend
    module ConstReassign
      module_function

      # The one sentence every tier emits for reassigning const +name+.
      def message(name)
        "Cannot assign to '#{name}' because it is a constant."
      end

      def lookup(scopes, name)
        scopes.reverse_each do |scope|
          return scope[name] if scope.key?(name)
        end
        nil
      end

      def check_target(target, scopes, loc, out)
        return unless target.is_a?(Identifier)
        return unless lookup(scopes, target.name) == false

        out << Diagnostic.new(message: message(target.name), severity: Severity::ERROR, loc: loc)
      end

      # Reports every +++ / +--+ on a const local in +expr+, nested ones included.
      def check_expr(expr, scopes, loc, out)
        subs =
          case expr
          when IncrementExpr, DecrementExpr
            check_target(expr.operand, scopes, loc, out)
            [expr.operand]
          when BinaryExpr then [expr.left, expr.right]
          when UnaryExpr then [expr.operand]
          when CallExpr then [expr.callee, *expr.args]
          when MemberExpr then [expr.object]
          when TernaryExpr then [expr.condition, expr.consequent, expr.alternate]
          when IndexAccessExpr then [expr.object, expr.index]
          when ArrayLiteralExpr then expr.elements
          else []
          end
        subs.each { |sub| check_expr(sub, scopes, loc, out) }
      end

      def check_simple(stmt, scopes, out)
        case stmt
        when AssignmentStmt
          check_target(stmt.target, scopes, stmt.source_location, out)
          check_expr(stmt.target, scopes, stmt.source_location, out)
          check_expr(stmt.value, scopes, stmt.source_location, out)
        when ExpressionStmt
          check_expr(stmt.expr, scopes, stmt.source_location, out)
        when ReturnStmt
          check_expr(stmt.value, scopes, stmt.source_location, out)
        end
      end

      def walk(stmts, scopes, out)
        here = {}
        scopes.push(here)
        (stmts || []).each do |stmt|
          case stmt
          when VariableDeclStmt
            check_expr(stmt.init, scopes, stmt.source_location, out)
            here[stmt.name] = stmt.mutable ? true : false
          when IfStmt
            check_expr(stmt.condition, scopes, stmt.source_location, out)
            walk(stmt.then, scopes, out)
            walk(stmt.else_, scopes, out)
          when ForStmt
            loop_scope = {}
            check_expr(stmt.init&.init, scopes, stmt.source_location, out)
            loop_scope[stmt.init.name] = stmt.init.mutable ? true : false unless stmt.init.nil?
            scopes.push(loop_scope)
            check_expr(stmt.condition, scopes, stmt.source_location, out)
            check_simple(stmt.update, scopes, out)
            walk(stmt.body, scopes, out)
            scopes.pop
          else
            check_simple(stmt, scopes, out)
          end
        end
        scopes.pop
      end

      # A diagnostic for every reassigned +const+ local in +contract+.
      def check(contract)
        out = []
        walk(contract.constructor.body, [], out) unless contract.constructor.nil?
        (contract.methods || []).each { |m| walk(m.body, [], out) }
        out
      end
    end
  end
end
