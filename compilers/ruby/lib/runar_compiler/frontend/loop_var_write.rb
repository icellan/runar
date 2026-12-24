# frozen_string_literal: true

# F-0028 -- the loop variable is read-only inside the loop body.
#
# The unrolled loop takes its trip count from the loop header alone and binds
# the iterator to `start + k*step` at the top of every lap. A write to the
# iterator in the body (`i = e`, `i += e`, `i++`, `--i`) therefore changes
# nothing about which laps run: the source's skipped lap is still executed.
# With a signature or hash check in lap 0 and a permissive arm in lap 1, that
# phantom lap makes the predicate spendable by anyone (audit probe IterSkip).
#
# `find` returns the location of every such write. It is scope-aware, because
# shadowing the iterator is legal and compiles (N-046): a declaration of the
# iterator's name in a block hides it for the rest of that block (its own
# initializer still sees the loop variable), and a nested `for` declaring the
# same name hides it for that loop's condition, update and body.
#
# Two callers: the validator (diagnostics) and `lower_for_statement`
# (backstop, since ANF lowering is callable without validation). The rule and
# the sentence are identical in all seven tiers.

require_relative "ast_nodes"

module RunarCompiler
  module Frontend
    module LoopVarWrite
      module_function

      # The one sentence every tier emits for a write to loop variable +name+.
      def message(name)
        "Cannot assign to '#{name}' inside the loop body: the loop variable is read-only. " \
          "The unrolled loop binds it to start + k*step on every lap and takes its trip count " \
          "from the loop header alone, so a write to it in the body would not change which laps run"
      end

      def identifier_named?(expr, iter)
        expr.is_a?(Identifier) && expr.name == iter
      end

      def expr_writes(expr, iter, loc, out)
        case expr
        when IncrementExpr, DecrementExpr
          out << loc if identifier_named?(expr.operand, iter)
          expr_writes(expr.operand, iter, loc, out)
        when BinaryExpr
          expr_writes(expr.left, iter, loc, out)
          expr_writes(expr.right, iter, loc, out)
        when UnaryExpr
          expr_writes(expr.operand, iter, loc, out)
        when CallExpr
          expr_writes(expr.callee, iter, loc, out)
          (expr.args || []).each { |a| expr_writes(a, iter, loc, out) }
        when MethodCallExpr
          expr_writes(expr.object, iter, loc, out)
          (expr.args || []).each { |a| expr_writes(a, iter, loc, out) }
        when MemberExpr
          expr_writes(expr.object, iter, loc, out)
        when TernaryExpr
          expr_writes(expr.condition, iter, loc, out)
          expr_writes(expr.consequent, iter, loc, out)
          expr_writes(expr.alternate, iter, loc, out)
        when IndexAccessExpr
          expr_writes(expr.object, iter, loc, out)
          expr_writes(expr.index, iter, loc, out)
        when ArrayLiteralExpr
          (expr.elements || []).each { |el| expr_writes(el, iter, loc, out) }
        end
      end

      def statement_writes(stmt, iter, out)
        case stmt
        when VariableDeclStmt
          expr_writes(stmt.init, iter, stmt.source_location, out)
        when AssignmentStmt
          out << stmt.source_location if identifier_named?(stmt.target, iter)
          expr_writes(stmt.target, iter, stmt.source_location, out)
          expr_writes(stmt.value, iter, stmt.source_location, out)
        when IfStmt
          expr_writes(stmt.condition, iter, stmt.source_location, out)
          block_writes(stmt.then, iter, out)
          block_writes(stmt.else_, iter, out)
        when ForStmt
          unless stmt.init.nil?
            expr_writes(stmt.init.init, iter, stmt.source_location, out)
            # A nested loop declaring the same name owns it from here on.
            return if stmt.init.name == iter
          end
          expr_writes(stmt.condition, iter, stmt.source_location, out)
          statement_writes(stmt.update, iter, out)
          block_writes(stmt.body, iter, out)
        when ReturnStmt
          expr_writes(stmt.value, iter, stmt.source_location, out)
        when ExpressionStmt
          expr_writes(stmt.expr, iter, stmt.source_location, out)
        when AssertStmt
          expr_writes(stmt.condition, iter, stmt.source_location, out)
        end
      end

      def block_writes(stmts, iter, out)
        (stmts || []).each do |stmt|
          statement_writes(stmt, iter, out)
          # A declaration of the same name shadows the loop variable for the
          # rest of this block.
          return if stmt.is_a?(VariableDeclStmt) && stmt.name == iter
        end
      end

      # Locations of every write to the loop variable +iter+ in a loop +body+.
      def find(body, iter)
        out = []
        block_writes(body, iter, out)
        out
      end
    end
  end
end
