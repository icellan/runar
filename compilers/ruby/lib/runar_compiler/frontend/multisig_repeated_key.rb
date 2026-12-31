# frozen_string_literal: true

# F-0935 (warning): a key listed twice in one checkMultiSig key list.
#
# OP_CHECKMULTISIG treats every entry of the list as a separate key, so the
# holder of a key listed twice can supply two of the required signatures. This
# can be meant (a weighted signer), so it is a warning. Port of
# packages/runar-compiler/src/passes/multisig-repeated-key.ts; see its header for
# what the rule does not follow.

require_relative "ast_nodes"

module RunarCompiler
  module Frontend
    class MultiSigRepeatedKey
      # F-0935: the shared warning text.
      def self.message(method, key)
        "checkMultiSig() in method '#{method}' lists the key '#{key}' more than once; each listing counts as a " \
          "separate key, so the holder of that key can supply more than one of the required signatures"
      end

      # The F-0935 warning texts of a contract, in source order.
      def self.warnings(contract)
        contract.methods.each_with_object([]) { |m, out| new(m.name, out).stmts(m.body) }
      end

      def initialize(method, out)
        @method = method
        @out = out
        # Every array literal a local was given so far. Sets by identity:
        # `k = k` or `c ? k : k` must not grow them.
        @lists = {}
        # The literals already checked in this method.
        @checked = {}.compare_by_identity
      end

      def stmts(body)
        (body || []).each do |st|
          case st
          when VariableDeclStmt
            expr(st.init)
            give(st.name, st.init)
          when AssignmentStmt
            expr(st.value)
            give(st.target.name, st.value) if st.target.is_a?(Identifier)
          when IfStmt
            expr(st.condition)
            stmts(st.then)
            stmts(st.else_)
          when ForStmt then stmts(st.body)
          when ReturnStmt then expr(st.value)
          when ExpressionStmt then expr(st.expr)
          end
        end
      end

      private

      # What names a key: the first text is equal for equal keys, the second is shown.
      def key_of(e)
        case e
        when Identifier then ["local #{e.name}", e.name]
        when PropertyAccessExpr then ["this #{e.property}", e.property]
        when ByteStringLiteral then ["hex #{e.value.downcase}", e.value.downcase]
        when IndexAccessExpr
          base = key_of(e.object)
          return nil if base.nil? || !e.index.is_a?(BigIntLiteral)

          base.map { |s| "#{s}[#{e.index.value}]" }
        end
      end

      def collect(e, into)
        case e
        when ArrayLiteralExpr then into[e.elements] = true if e.elements
        when Identifier
          source = @lists[e.name]
          source.each_key { |keys| into[keys] = true } if source && !source.equal?(into)
        when TernaryExpr
          collect(e.consequent, into)
          collect(e.alternate, into)
        end
      end

      def give(name, value)
        collect(value, @lists[name] ||= {}.compare_by_identity)
      end

      def check(keys)
        return if @checked.key?(keys)

        @checked[keys] = true
        seen = {}
        keys.each do |k|
          id, shown = key_of(k)
          next if id.nil?

          if seen.key?(id)
            text = self.class.message(@method, shown)
            @out << text unless @out.include?(text)
          end
          seen[id] = true
        end
      end

      def expr(e)
        case e
        when CallExpr
          expr(e.callee)
          args = e.args || []
          args.each { |a| expr(a) }
          if e.callee.is_a?(Identifier) && e.callee.name == "checkMultiSig" && args.length == 2
            found = {}.compare_by_identity
            collect(args[1], found)
            found.each_key { |keys| check(keys) }
          end
        when BinaryExpr
          expr(e.left)
          expr(e.right)
        when UnaryExpr, IncrementExpr, DecrementExpr then expr(e.operand)
        when TernaryExpr
          expr(e.condition)
          expr(e.consequent)
          expr(e.alternate)
        when IndexAccessExpr
          expr(e.object)
          expr(e.index)
        when MemberExpr then expr(e.object)
        when ArrayLiteralExpr then (e.elements || []).each { |el| expr(el) }
        end
      end
    end
  end
end
