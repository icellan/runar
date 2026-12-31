# frozen_string_literal: true

require "set"
require_relative "ast_nodes"

module RunarCompiler
  module Frontend
    # How pass 4 must lower the array locals of one method body. Mirrors
    # +packages/runar-compiler/src/passes/array-locals.ts+.
    #
    # A local array (+const k = [a, b]+, only ever read by +checkMultiSig+) has
    # no slot of its own: stack lowering keeps the NAMES of its elements and
    # resolves them where the array is read. Two source shapes break that.
    #
    # - The array is reassigned in one arm of an +if+ and read after it. There is
    #   no slot the arms could merge, so the read saw the array from before. Such
    #   an array is +scalar+: pass 4 binds each element as an ordinary local and
    #   rebuilds the array at every read.
    # - An element is a local that is reassigned before the array is read. The
    #   read saw the new value. The element is copied when the array is built
    #   (+snapshots+).
    #
    # Every other array keeps the lowering, and the bytes, it always had.
    module ArrayLocals
      # +scalar+: source names of the arrays lowered element by element.
      # +snapshots+: array name => the locals copied when that array is built.
      Plan = Struct.new(:scalar, :snapshots)

      # +path+: the enclosing blocks, each +[id, :loop | :then | :else]+.
      Event = Struct.new(:kind, :name, :index, :path, :value)
      private_constant :Event

      def self.empty_plan
        Plan.new(Set.new, {})
      end

      # Whether +b+ can run after +a+: later in the text, or in a later lap of a
      # shared loop.
      def self.may_follow?(a, b)
        a.path.zip(b.path) do |pa, pb|
          break if pb.nil?

          if pa == pb
            return true if pa[1] == :loop

            next
          end
          return false if pa[0] == pb[0] # the two arms of one `if`

          break
        end
        b.index > a.index
      end
      private_class_method :may_follow?

      # Append every read, declaration and assignment of a bare local in +stmts+
      # to +events+, in source order.
      def self.collect(stmts, path, events, blocks)
        add = ->(kind, name, at, value = nil) { events << Event.new(kind, name, events.length, at, value) }
        reads = lambda do |expr, at|
          names = Set.new
          Frontend._collect_expression_reads(expr, names)
          names.each { |name| add.call(:read, name, at) }
        end
        stmts.each_with_index do |stmt, i|
          case stmt
          when VariableDeclStmt
            reads.call(stmt.init, path)
            add.call(:decl, stmt.name, path, stmt.init)
          when AssignmentStmt
            reads.call(stmt.value, path)
            if stmt.target.is_a?(Identifier)
              add.call(:assign, stmt.target.name, path, stmt.value)
            else
              reads.call(stmt.target, path)
            end
          when IfStmt
            reads.call(stmt.condition, path)
            id = blocks[:next]
            blocks[:next] += 1
            collect(stmt.then, [*path, [id, :then]], events, blocks)
            otherwise = stmt.else_ || []
            # `lower_statements` moves the statements after an early return into
            # the else arm.
            if otherwise.empty? && i + 1 < stmts.length && Frontend._branch_ends_with_return(stmt.then)
              collect(stmts[(i + 1)..], [*path, [id, :else]], events, blocks)
              return
            end
            collect(otherwise, [*path, [id, :else]], events, blocks)
          when ForStmt
            reads.call(stmt.init.init, path) if stmt.init
            inner = [*path, [blocks[:next], :loop]]
            blocks[:next] += 1
            reads.call(stmt.condition, inner)
            collect(stmt.body, inner, events, blocks)
          when ReturnStmt
            reads.call(stmt.value, path)
          when ExpressionStmt
            reads.call(stmt.expr, path)
          end
        end
      end
      private_class_method :collect

      # The array values an expression can evaluate to, looking through +?:+.
      def self.sources(expr)
        case expr
        when TernaryExpr then sources(expr.consequent) + sources(expr.alternate)
        when ArrayLiteralExpr, Identifier then [expr]
        else []
        end
      end
      private_class_method :sources

      # Repeat the block until +set+ stops growing.
      def self.grow(set)
        size = -1
        while size != set.size
          size = set.size
          yield
        end
      end
      private_class_method :grow

      # Plan one body. Names are matched by their source spelling, so a shadowing
      # declaration can only add an array to the plan, which costs bytes and
      # never correctness.
      #
      # +bound_params+ are the parameters pass 4 binds as locals (those an
      # inlined helper reassigns). Any other parameter is read through a fresh
      # copy.
      def self.plan(body, bound_params = [])
        plan = empty_plan
        events = []
        collect(body, [], events, { next: 0 })
        decls = events.select { |e| e.kind == :decl }
        assigns = events.select { |e| e.kind == :assign }
        reads = events.select { |e| e.kind == :read }
        sites = (decls + assigns).map { |e| [e, sources(e.value)] }

        # The locals that hold an array.
        arrays = Set.new
        grow(arrays) do
          sites.each do |e, vs|
            arrays << e.name if vs.any? { |v| v.is_a?(ArrayLiteralExpr) || arrays.include?(v.name) }
          end
        end
        return plan if arrays.empty?

        declared_outside = lambda do |name, block|
          decls.any? { |d| d.name == name && !d.path.include?(block) }
        end

        assigns.each do |w|
          next unless arrays.include?(w.name)

          # `k = c ? [..] : [..]` is an assignment in both arms of an `if`.
          plan.scalar << w.name if w.value.is_a?(TernaryExpr)
          # Assigned in an arm, read outside that arm (or by its next lap).
          arm = w.path.reverse.find { |b| b[1] != :loop }
          if arm && declared_outside.call(w.name, arm) && reads.any? do |r|
            r.name == w.name && may_follow?(w, r) && (!r.path.include?(arm) || r.index < w.index)
          end
            plan.scalar << w.name
          end
          # Built in one lap, read in the next before it is built again: the
          # names of its elements already mean the new lap's values.
          next unless w.value.is_a?(ArrayLiteralExpr)

          read_next_lap = w.path.any? do |b|
            b[1] == :loop && declared_outside.call(w.name, b) &&
              reads.any? { |r| r.name == w.name && r.index < w.index && r.path.include?(b) }
          end
          plan.scalar << w.name if read_next_lap
        end
        # The elements of an alias `k = j` are only known if `j` is scalar too.
        grow(plan.scalar) do
          sites.each do |e, vs|
            next unless plan.scalar.include?(e.name)

            vs.each { |v| plan.scalar << v.name if v.is_a?(Identifier) && arrays.include?(v.name) }
          end
        end

        local_names = Set.new(decls.map(&:name)) | bound_params
        sites.each do |e, vs|
          next if !arrays.include?(e.name) || plan.scalar.include?(e.name)

          # Every array that may share this one's elements.
          sharing = Set[e.name]
          grow(sharing) do
            sites.each do |s, others|
              sharing << s.name if others.any? { |v| v.is_a?(Identifier) && sharing.include?(v.name) }
            end
          end
          vs.each do |v|
            names = if v.is_a?(ArrayLiteralExpr)
                      v.elements.select { |x| x.is_a?(Identifier) }.map(&:name)
                    else
                      plan.scalar.include?(v.name) ? [v.name] : []
                    end
            names.each do |name|
              next unless local_names.include?(name)

              read_after_change = assigns.any? do |w|
                w.name == name && may_follow?(e, w) &&
                  reads.any? { |r| sharing.include?(r.name) && may_follow?(w, r) }
              end
              (plan.snapshots[e.name] ||= Set.new) << name if read_after_change
            end
          end
        end
        plan
      end
    end
  end
end
