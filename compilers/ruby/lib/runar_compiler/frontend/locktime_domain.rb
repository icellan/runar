# frozen_string_literal: true

# D26: a block-height locktime gate must pin the locktime domain. Port of
# packages/runar-compiler/src/passes/locktime-domain.ts (same rule and text in
# all seven tiers; see its header for the full rationale).
#
# Consensus reads an nLockTime below 500,000,000 as a block height and one at
# or above it as a Unix timestamp, so extractLocktime(p) >= H for a height H is
# passed at once by any timestamp-domain locktime.
#
# A GATE is a lower-bound compare on a locktime read (extractLocktime(...), a
# local bound to it, or a private helper's parameter a call passes it: a DIRECT
# read; currentBlockHeight() is not one, it asserts its own value < 500000000
# at the call, so it is a height by construction), unless the other side is a timestamp-domain
# literal (it pins the domain itself) or the vacuous >= 0. A value DERIVED
# from a read (arithmetic, bitwise, shift,
# unary - / ~, a ternary arm, a builtin taking a read, or a local some of whose
# bindings are not direct reads) is a gate under any lower bound and never a
# pin. A PIN is an asserted domain bound on a direct read: the asserted
# condition itself or a top-level && conjunct.
#
# The rule is PER PATH, with D18's walk shape (continuation_rules.rb) and two
# bits, gate seen / pin seen: every path through a public method that carries
# a gate must also carry a pin. The --ir path re-derives it in
# ir/locktime_domain.rb.
#
# F-0459: a lower bound also has spellings that are no lower-bound compare
# (!(lt < H), within, max(lt, H) === lt, -lt <= -H, if (lt < H) {
# assert(false) }). Each value carries a level (the DIRECT.. bits) saying
# whether a boolean's true / false outcome relies on a large locktime, and a
# second, stricter-only gate (G2) is charged where that outcome is consumed.
#
# Not seen here (full list in locktime-domain.ts): a locktime equated with
# continuationAmount() and a gate on that amount, which this source rule accepts
# (as do the other tiers except Go) and every --ir path refuses. And the plain
# read as a size argument, num2bin(x, lt), in every tier and on --ir.

require "set"
require_relative "ast_nodes"

module RunarCompiler
  module Frontend
    module LocktimeDomain
      # D26: the shared error text.
      def self.locktime_domain_message(method)
        "method '#{method}' compares extractLocktime against a lower bound without pinning the locktime domain: " \
          "consensus reads an nLockTime of 500000000 or more as a Unix timestamp, so on that path any such locktime " \
          "passes a block-height gate at once. On every path that compares, assert(extractLocktime(preimage) < " \
          "500000000n) for a block-height gate, or assert(extractLocktime(preimage) >= 500000000n) for a timestamp gate"
      end

      # The first nLockTime value consensus reads as a Unix timestamp.
      LOCKTIME_THRESHOLD = 500_000_000

      # Path-state bits: gate seen / pin seen.
      G = 1
      P = 2
      FRESH = Set[0].freeze

      # F-0459: gate by polarity seen / pin in any spelling seen / path cannot
      # complete. RET tags a returned state while the two arms of an if are walked.
      G2 = 4
      P2 = 8
      DEAD = 16
      RET = 32

      # Levels (F-0459): what a value says about the locktime, as a bit set.
      # Mirrors the "Levels" section of locktime-domain.ts.
      NONE = 0 # no locktime read
      DIRECT = 1 # the read itself
      # Derived from it: can grow / can shrink as the locktime grows.
      INC = 2
      DEC = 4
      # Derived so that even an EQUALITY on it can encode an order test.
      OPQ = 8
      # A boolean whose TRUE / FALSE outcome relies on a large locktime.
      BT = 16
      BF = 32
      # A boolean whose TRUE / FALSE outcome pins the locktime domain.
      PT = 64
      PF = 128
      ANY = INC | DEC | OPQ
      BOOL = BT | BF | PT | PF
      # A name whose bindings are not solved yet (solve_levels only).
      BOT = -1
      # Operators whose result derives from their operands (compares and logic do not).
      PROPAGATE = Set["+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>"].freeze
      PROPAGATE_UNARY = Set["-", "~"].freeze
      FLIP = { "<" => ">", "<=" => ">=", ">" => "<", ">=" => "<=" }.freeze

      def self.unpinned?(states)
        states.any? do |x|
          ((x & G) != 0 && (x & P).zero?) || ((x & G2) != 0 && (x & (P | P2 | DEAD)).zero?)
        end
      end

      def self.or_all(states, bits)
        states.map { |x| x | bits }.to_set
      end

      def self.compose(a, b)
        out = Set.new
        a.each { |x| b.each { |y| out.add(x | y) } }
        out
      end

      # Classify +lt op other+ (the locktime read on the left); +other+ is the
      # literal's value, or nil when it is not a bigint literal.
      def self.classify(op, other)
        if op == ">=" || op == ">"
          # `>= 0n` is vacuous (every locktime passes it): no gate. Only literal
          # 0: a negative bound is a negation in source but may be a literal in IR.
          return :none if op == ">=" && other == 0

          ts = !other.nil? && (op == ">=" ? other >= LOCKTIME_THRESHOLD : other >= LOCKTIME_THRESHOLD - 1)
          return ts ? :pin : :gate
        end
        return :none if other.nil?

        height = op == "<" ? other.positive? && other <= LOCKTIME_THRESHOLD : other >= 0 && other < LOCKTIME_THRESHOLD
        height ? :pin : :none
      end

      def self.bits(cond, value)
        cond ? value : 0
      end

      def self.on?(level, bit)
        (level & bit) != 0
      end

      # The value as a number operand: a direct read grows with itself; a
      # boolean is opaque.
      def self.num(lv)
        on?(lv, BOOL) ? ANY : bits(on?(lv, DIRECT), INC) | (lv & ANY)
      end

      def self.flip_dir(lv)
        (lv & OPQ) | bits(on?(lv, INC), DEC) | bits(on?(lv, DEC), INC)
      end

      # The value as a boolean: an opaque one may be an order test either way round.
      def self.as_bool(lv)
        (lv & BOOL) | bits(on?(lv, OPQ), BT | BF)
      end

      def self.not_bits(lv)
        b = as_bool(lv)
        bits(on?(b, BT), BF) | bits(on?(b, BF), BT) | bits(on?(b, PT), PF) | bits(on?(b, PF), PT)
      end

      # A derived number (not the read itself): the operand of a failing operation.
      def self.derived?(lv)
        lv.positive? && lv != DIRECT
      end

      # A number or byte string that carries the locktime (a boolean carries
      # only BOOL bits).
      def self.carries?(lv)
        lv.positive? && on?(lv, DIRECT | ANY)
      end

      # A value the analysis may not lose sight of: it carries the locktime, or
      # a boolean hazard.
      def self.escapes?(lv)
        lv.positive? && on?(lv, DIRECT | ANY | BT | BF)
      end

      # Level of a name with several bindings (or a helper with several returns).
      def self.join_levels(levels)
        return levels[0] if levels.length == 1

        seen = levels.reject { |l| l == BOT }
        return levels.empty? ? NONE : BOT if seen.empty?
        return DIRECT if seen.all? { |l| l == DIRECT }

        # Pins do not survive a join: two bindings may pin different domains.
        seen.reduce(NONE) { |a, l| a | bits(on?(l, DIRECT), INC) | (l & (ANY | BT | BF)) }
      end

      # Least solution of the names' levels from their bindings, order-blind;
      # +level+ (b, env) is the level of binding +b+.
      def self.solve_levels(binds, level)
        of = {}
        binds.each { |name, b| (of[name] ||= []) << b }
        env = of.transform_values { BOT }
        loop do
          changed = false
          of.each do |name, bs|
            lv = join_levels(bs.map { |b| level.call(b, env) })
            next if lv == env[name]

            env[name] = lv
            changed = true
          end
          break unless changed
        end
        # A name bound only to itself has no value: fail closed.
        env.transform_values { |lv| lv == BOT ? ANY : lv }
      end

      NEGATE = { "<" => ">=", "<=" => ">", ">" => "<=", ">=" => "<" }.freeze

      # Boolean bits of +l op r+; +lower_is_gate+ counts what the first rule
      # already charges at the compare.
      def self.order_bits(op, l, r, ll, rl, lower_is_gate)
        side = lambda do |lv, o, other|
          lower = o == ">=" || o == ">"
          next 0 if lv == NONE

          if lv == DIRECT
            lit = other.is_a?(Integer) ? other : nil
            t = classify(o, lit)
            f = classify(NEGATE[o], lit)
            next bits(t == :gate && lower_is_gate, BT) | bits(t == :pin, PT) |
                 bits(f == :gate, BF) | bits(f == :pin, PF)
          end
          n = num(lv)
          next bits(lower_is_gate, BT) | bits(on?(n, DEC), BF) if lower

          bits(on?(n, DEC), BT) | bits(on?(n, INC), BF)
        end
        side.call(l, op, rl) | side.call(r, FLIP[op], ll)
      end

      # Level of +c ? t : e+; a literal arm makes it a boolean value of +c+
      # (&& / || are two such shapes). +tl+ / +el+ are the arms' literals.
      def self.ternary_level(c, t, e, tl, el)
        return BOT if [c, t, e].include?(BOT)

        out = on?(t | e, BOOL) ? (t | e) & ANY : num(t) | num(e)
        out |= (t | e) & (BT | BF)
        return out unless [true, false].include?(tl) || [true, false].include?(el)

        b = as_bool(c)
        ct = on?(b, BT)
        cf = on?(b, BF)
        out |= BT if (tl != false && el != true && ct) || (el != false && tl != true && cf)
        out |= BF if (tl != true && el != false && ct) || (el != true && tl != false && cf)
        # A pin needs the outcome to have ONE way: two ways may pin two domains.
        if (el == false && tl != false && (on?(b, PT) || on?(t, PT))) ||
           (tl == false && el != false && (on?(b, PF) || on?(e, PT)))
          out = (out | PT) & ~BT
        end
        if (el == true && tl != true && (on?(b, PT) || on?(t, PF))) ||
           (tl == true && el != true && (on?(b, PF) || on?(e, PF)))
          out = (out | PF) & ~BF
        end
        out
      end

      def self.positive_literal?(lit)
        lit.is_a?(Integer) && lit.positive?
      end

      # Level of a binary operation from its operands' levels and literal values.
      def self.binary_level(op, l, r, ll = nil, rl = nil)
        return BOT if l == BOT || r == BOT
        return ternary_level(l, r, NONE, rl, false) if op == "&&"
        return ternary_level(l, NONE, r, true, rl) if op == "||"
        return NONE if l == NONE && r == NONE
        return order_bits(op, l, r, ll, rl, false) if FLIP.key?(op)

        case op
        when "===", "!=="
          same = op == "==="
          return rl == same ? as_bool(l) : not_bits(l) if [true, false].include?(rl)
          return ll == same ? as_bool(r) : not_bits(r) if [true, false].include?(ll)

          bits(on?(l | r, OPQ | BT | BF), BT | BF)
        when "+" then num(l) | num(r)
        when "-" then num(l) | flip_dir(num(r))
        when "*"
          if positive_literal?(rl) then num(l)
          elsif positive_literal?(ll) then num(r)
          else ANY
          end
        when "/" then positive_literal?(rl) ? num(l) | OPQ : ANY
        else bits(PROPAGATE.include?(op), ANY)
        end
      end

      def self.unary_level(op, lv)
        return lv if lv == BOT || lv == NONE

        case op
        when "!" then not_bits(lv)
        when "-" then flip_dir(num(lv))
        else bits(PROPAGATE_UNARY.include?(op), ANY)
        end
      end

      # Hashes and signature checks: an equality on the result is an equality on
      # the argument, whatever it encodes.
      HASH_BUILTINS = Set[
        "sha256", "ripemd160", "hash160", "hash256", "sha256Compress", "sha256Finalize", "blake3Compress", "blake3Hash",
        "checkSig", "checkMultiSig"
      ].freeze
      # Builtins whose result is a boolean.
      def self.returns_boolean?(name)
        %w[within bool checkSig checkMultiSig checkPreimage].include?(name) || name.start_with?("verify") ||
          name.end_with?("OnCurve")
      end

      # Encodings: exact for the read itself. An encoding of a DERIVED number is
      # opaque: bin2num(cat(num2bin(x, 4n), toByteString('00'))) === x is x >= 0.
      ENCODE_BUILTINS = Set[
        "num2bin", "bin2num", "int2str", "pack", "unpack", "cat", "reverseBytes", "toByteString"
      ].freeze

      # Level of a builtin call.
      def self.builtin_level(name, args, lits = [])
        return BOT if args.include?(BOT)
        return NONE if args.all? { |a| a == NONE }

        if name == "within" && args.length == 3
          # within(x, lo, hi) is x >= lo && x < hi.
          b = order_bits(">=", args[0], args[1], lits[0], lits[1], true) |
              order_bits("<", args[0], args[2], lits[0], lits[2], true)
          return INC | DEC | (b & (BF | PT)) | bits(!on?(b, PT), b & BT)
        end
        opaque = args.any? { |a| on?(a, OPQ | BOOL) }
        return INC | DEC | bits(opaque, BT | BF) if name == "bool"
        return args.reduce(OPQ) { |a, l| a | num(l) } if name == "min" || name == "max"
        return INC | DEC | bits(opaque, OPQ) if HASH_BUILTINS.include?(name) || name.start_with?("verify")
        return INC | DEC | bits(args.any? { |a| derived?(a) }, OPQ) if ENCODE_BUILTINS.include?(name)

        ANY
      end

      # Builtins that cannot fail the script, whatever their arguments (audited;
      # every other one may).
      SAFE_BUILTINS = Set[
        "sha256", "ripemd160", "hash160", "hash256", "len", "cat", "pack", "unpack", "bin2num", "toByteString",
        "abs", "min", "max", "within", "sign", "bool"
      ].freeze
      # Builtins that fail only when this argument is zero.
      FAILS_ZERO = { "safediv" => 1, "safemod" => 1, "divmod" => 1, "mulDiv" => 2, "ecModReduce" => 1 }.freeze

      def self.never_fails?(name)
        SAFE_BUILTINS.include?(name)
      end

      # Does this builtin call consume a boolean hazard, or may it fail for a
      # small locktime?
      def self.call_consumes?(name, args)
        return true if args.any? { |a| on?(a, BT | BF) }
        return on?(args[FAILS_ZERO[name]] || NONE, OPQ) if FAILS_ZERO.key?(name)

        !never_fails?(name) && args.any? { |a| derived?(a) }
      end

      # Does this operator fail for a small locktime? A zero divisor; or an
      # operator on the BYTES of a value: OP_AND / OP_OR / OP_XOR abort when
      # their operands differ in length, and the length of a number is its
      # magnitude. OP_LSHIFT / OP_RSHIFT / OP_INVERT abort by themselves only on
      # a negative count, but all of them can leave a number that is not minimally
      # encoded, which aborts the next numeric opcode where that is enforced.
      #
      # One that computes with a boolean hazard (only --ir can: b & 0, 1 / !b) is
      # read as one that does.
      def self.op_fails?(op, l, r)
        return false if ["===", "!==", "&&", "||", "!"].include?(op)
        return true if [l, r].any? { |lv| lv.positive? && on?(lv, BT | BF) }

        case op
        when "/", "%" then on?(r, OPQ)
        when "&", "|", "^", "~" then carries?(l) || carries?(r)
        when "<<", ">>" then carries?(l) || derived?(r)
        else false
        end
      end

      # May this operator fail at all, given its right operand's literal?
      #
      # A byte operator anywhere in the contract can leave a number that is not
      # minimally encoded, in a local, a property, a helper's parameter or return
      # value, and the next numeric opcode aborts on it. Where it flows is not
      # followed: in such a contract every operator and builtin counts as able to fail.
      def self.op_may_fail?(op, rl, byte_ops)
        return true if byte_ops

        n = rl.is_a?(Integer) ? rl : nil
        case op
        when "/", "%" then n.nil? || n <= 0
        else byte_op?(op)
        end
      end

      # An operator on the bytes of a value (see op_fails?).
      def self.byte_op?(op)
        ["&", "|", "^", "~", "<<", ">>"].include?(op)
      end

      # Is there a byte operator anywhere in this source AST?
      def self.source_byte_op?(root)
        work = [root]
        until work.empty?
          x = work.pop
          if x.is_a?(Array) then work.concat(x)
          elsif x.is_a?(Struct)
            return true if (x.is_a?(BinaryExpr) || x.is_a?(UnaryExpr)) && byte_op?(x.op)

            work.concat(x.to_a)
          end
        end
        false
      end

      # Output intrinsics: what they are given leaves the analysis.
      OUTPUTS = Set["addOutput", "addRawOutput", "addDataOutput"].freeze

      # States after assert(v).
      def self.assert_states(s, lv, lit)
        return or_all(s, DEAD) if lit == false

        b = as_bool(lv)
        or_all(s, bits(on?(b, BT), G2) | bits(on?(b, PT), P2))
      end

      # What the walk needs to know about one arm of an if / ternary / && / ||:
      # the boolean literal it is (or nil), whether it may fail the script or has
      # an effect, and whether it has an effect (or calls a private helper, which
      # may).
      Arm = Struct.new(:lit, :active, :effect)

      # States through +if (c) then else alt+. An arm is charged when the
      # condition enters it on a large locktime, unless the whole is a boolean
      # VALUE of the condition (one arm a literal), which carries the outcome
      # itself. Such an arm is charged all the same when it has an effect, or when
      # the OTHER arm may fail the script: completing through this one then says
      # something the value does not. Not when it is the literal +false+ of a
      # value an assert requires (+must+): that path fails too. An arm that cannot
      # complete asserts the other outcome. Mirrors branchStates in
      # locktime-domain.ts.
      def self.branch_states(s, cond, must, arms, then_walk, alt_walk)
        c = as_bool(cond)
        a0, a1 = arms
        value = !a0.lit.nil? || !a1.lit.nil?
        charged = ->(arm, other) { !value || arm.effect || (other.active && !(must && arm.lit == false)) }
        t = then_walk.call(or_all(s, bits(on?(c, BT) && charged.call(a0, a1), G2)))
        e = alt_walk.call(or_all(s, bits(on?(c, BF) && charged.call(a1, a0), G2)))
        if t.all? { |x| on?(x, DEAD) } && on?(c, PF)
          e = or_all(e, P2)
        elsif e.all? { |x| on?(x, DEAD) } && on?(c, PT)
          t = or_all(t, P2)
        end
        t | e
      end

      # Each tainted side is read as the left one. A direct read classifies
      # against the other side's literal; a derived value is a gate under any
      # lower bound and never a pin. A gate on either side wins over a pin.
      def self.classify_compare(op, left, right, level, literal)
        return :none unless FLIP.key?(op)

        side = lambda do |lv, o, other|
          if lv == DIRECT then classify(o, literal.call(other))
          elsif lv != NONE then o == ">=" || o == ">" ? :gate : :none
          else :none
          end
        end
        a = side.call(level.call(left), op, right)
        b = side.call(level.call(right), FLIP[op], left)
        return :gate if a == :gate || b == :gate

        a == :pin || b == :pin ? :pin : :none
      end

      # A helper's tainted parameters from its call's argument levels, and the
      # cache-key signature (the level of every parameter).
      def self.helper_params(params, arg_levels)
        out = {}
        (params || []).each_with_index do |p, i|
          lv = arg_levels[i] || NONE
          out[p.name] = lv if lv != NONE
        end
        [out, (params || []).map { |p| out[p.name] || NONE }]
      end

      # -----------------------------------------------------------------
      # Source path
      # -----------------------------------------------------------------

      def self.call_to?(e, name)
        e.is_a?(CallExpr) && e.callee.is_a?(Identifier) && e.callee.name == name
      end

      # Bare callees anf_lower.rb's _lower_call_expr takes as an intrinsic BEFORE
      # it looks the name up among the private methods: a private helper of that
      # name called bare is never emitted, the intrinsic is (F-0175). Kept equal
      # to the lowerer by
      # conformance/negatives/f0175-bare-helper-locktime-domain-parity.test.ts.
      LOWERER_FIRST = [
        # F-0175 lowerer-first: begin
        "toByteString", # only with one byte-string literal argument
        "super",
        "assert",
        "checkPreimage", # only with at least one argument
        "extractPrevOutputScript",
        "requireOutputP2PKH",
        "continuationAmount",
        "currentBlockHeight",
        "asm",
        # F-0175 lowerer-first: end
      ].freeze

      # True when the lowerer emits the intrinsic for this bare call, not a
      # private helper.
      def self.lowers_as_intrinsic?(name, args)
        return false unless LOWERER_FIRST.include?(name)
        return args.length == 1 && args[0].is_a?(ByteStringLiteral) if name == "toByteString"
        return args.length >= 1 if name == "checkPreimage"

        true
      end

      # The private helper a call names, as the ANF lowerer resolves it: this.h /
      # member h, or a bare h (F-0175) unless the lowerer takes that bare call as
      # an intrinsic first; nil for any other callee.
      def self.helper_call_name(e)
        callee = e.callee
        return callee.property if callee.is_a?(PropertyAccessExpr) || callee.is_a?(MemberExpr)
        return callee.name if callee.is_a?(Identifier) && !lowers_as_intrinsic?(callee.name, e.args || [])

        nil
      end

      # currentBlockHeight() pins itself (anf_lower.rb); mirrors locktime-domain.ts.
      def self.read?(e)
        call_to?(e, "extractLocktime")
      end

      # Prefilter: does any method call extractLocktime?
      # Without a read there is no gate, so the path walk is skipped.
      def self.contract_reads_locktime?(contract)
        seen = lambda do |node|
          return true if read?(node)

          node.to_h.each_value do |v|
            if v.is_a?(Array)
              return true if v.any? { |x| x.is_a?(Struct) && seen.call(x) }
            elsif v.is_a?(Struct) && seen.call(v)
              return true
            end
          end
          false
        end
        (contract.methods || []).any? { |m| (m.body || []).any? { |st| seen.call(st) } }
      end

      # The shared error text for a currentBlockHeight() compare against a
      # timestamp-domain bound.
      def self.current_block_height_timestamp_message(method)
        "method '#{method}' compares currentBlockHeight() against a Unix-timestamp bound: currentBlockHeight() asserts " \
          "its value is below 500000000 (a block height), so this compare can never pass and an output gated on it " \
          "could never be spent. Use extractLocktime(this.txPreimage) for a timestamp gate"
      end

      # True iff +method+ contains, anywhere, a lower-bound compare of a direct
      # currentBlockHeight() call (or a local every binding of which is one)
      # against a timestamp-domain bigint literal
      # (>= N, N >= 500000000; > N, N >= 499999999; or reversed).
      # currentBlockHeight() asserts its value is below 500000000, so such a
      # compare can never pass. Mirrors comparesCurrentBlockHeightToTimestamp.
      def self.compares_current_block_height_to_timestamp?(method)
        lit = ->(x) { x.is_a?(BigIntLiteral) ? x.value : nil }
        # Locals bound only to currentBlockHeight() (every declaration/assignment).
        cbh_only = {}
        bind = lambda do |name, value|
          cbh_only[name] = cbh_only.fetch(name, true) && call_to?(value, "currentBlockHeight")
        end
        collect = lambda do |stmts|
          (stmts || []).each do |st|
            case st
            when VariableDeclStmt then bind.call(st.name, st.init)
            when AssignmentStmt then bind.call(st.target.name, st.value) if st.target.is_a?(Identifier)
            when IfStmt
              collect.call(st.then)
              collect.call(st.else_) if st.else_
            when ForStmt
              collect.call([st.init]) if st.init
              collect.call(st.body)
            end
          end
        end
        collect.call(method.body)
        is_cbh = ->(e) { call_to?(e, "currentBlockHeight") || (e.is_a?(Identifier) && cbh_only.fetch(e.name, false)) }
        hit = lambda do |e|
          return false unless e.is_a?(BinaryExpr) && FLIP.key?(e.op)
          return true if is_cbh.call(e.left) && [">=", ">"].include?(e.op) &&
                         classify(e.op, lit.call(e.right)) == :pin

          f = FLIP[e.op]
          is_cbh.call(e.right) && [">=", ">"].include?(f) && classify(f, lit.call(e.left)) == :pin
        end
        seen = lambda do |node|
          return true if hit.call(node)

          node.to_h.each_value do |v|
            if v.is_a?(Array)
              return true if v.any? { |x| x.is_a?(Struct) && seen.call(x) }
            elsif v.is_a?(Struct) && seen.call(v)
              return true
            end
          end
          false
        end
        (method.body || []).any? { |st| seen.call(st) }
      end

      # D26 (source path): some path through public +method+ carries an unpinned gate.
      def self.unpinned_gate?(contract, method)
        SourceGates.new(contract).unpinned?(method)
      end

      # The bigint or boolean literal +e+ is, or nil.
      def self.source_lit(e)
        e.is_a?(BigIntLiteral) || e.is_a?(BoolLiteral) ? e.value : nil
      end

      # The boolean literal +e+ is, or nil.
      def self.bool_lit(e)
        e.is_a?(BoolLiteral) ? e.value : nil
      end

      # Level of a source expression, given the levels of the names in scope.
      # +helper_return+ (name, arg_levels) is a private helper's return level
      # (nil when +name+ is no private helper); +tied_props+ as in SourceGates. Each operand is read once (#326).
      def self.expr_level(e, names, helper_return, tied_props)
        return NONE if e.nil?
        return DIRECT if read?(e)

        of = ->(x) { expr_level(x, names, helper_return, tied_props) }
        case e
        when Identifier then names[e.name] || bits(tied_props.include?(e.name), INC | DEC)
        when PropertyAccessExpr then bits(tied_props.include?(e.property), INC | DEC)
        when BinaryExpr
          binary_level(e.op, of.call(e.left), of.call(e.right), source_lit(e.left), source_lit(e.right))
        when UnaryExpr then unary_level(e.op, of.call(e.operand))
        # F-0177: a ++/-- value carries its operand's taint, as `t + 1n` does.
        when IncrementExpr, DecrementExpr then binary_level("+", of.call(e.operand), NONE)
        when TernaryExpr
          ternary_level(of.call(e.condition), of.call(e.consequent), of.call(e.alternate),
                        source_lit(e.consequent), source_lit(e.alternate))
        when IndexAccessExpr then builtin_level("", [of.call(e.object), of.call(e.index)])
        when ArrayLiteralExpr then builtin_level("", (e.elements || []).map(&of))
        when CallExpr
          # A private helper's return carries the locktime taint into the
          # caller (inlined, this.height() IS its returned expression). A bare
          # h(...) naming a private method is that helper too (F-0175), as the
          # ANF lowerer resolves it.
          levels = (e.args || []).map(&of)
          return BOT if levels.include?(BOT)

          name = helper_call_name(e)
          lv = (helper_return.call(name, levels) if name)
          # A builtin (identifier callee) derives from its arguments.
          lv = builtin_level(e.callee.name, levels, e.args.map { |a| source_lit(a) }) if lv.nil? && e.callee.is_a?(Identifier)
          lv || NONE
        else NONE
        end
      end

      # Every return expression of a method body (if arms and loop bodies included).
      def self.return_expressions(body)
        out = []
        work = [body || []]
        until work.empty?
          work.pop.each do |st|
            case st
            when ReturnStmt then out << st.value unless st.value.nil?
            when IfStmt
              work << (st.then || [])
              work << st.else_ if st.else_
            when ForStmt then work << (st.body || [])
            end
          end
        end
        out
      end

      # F-0178: every parameter of m, at the level its call passes it (NONE for
      # a public method's, or an untainted argument). Each is one binding of
      # its name, so a parameter that is also assigned a locktime read is
      # DERIVED (bound to both), never DIRECT. Mirrors seedParams in
      # locktime-domain.ts.
      def self.seed_params(m, params)
        (m.params || []).to_h { |p| [p.name, params.fetch(p.name, NONE)] }
      end

      # F-0178: the method body with every shadowing declaration alpha-renamed,
      # as the ANF lowerer's declare_local renames it (N-046): a declaration (a
      # local or a loop variable) whose name is already in scope (a parameter,
      # a local of an enclosing block or declared earlier in this one, a loop
      # variable) is bound under the fresh `<name>@<n>` for the rest of its
      # block, and every use it binds is renamed with it. A declaration that
      # collides with nothing keeps its name, as the lowerer keeps it. Without
      # this a block-scoped `y = extract_locktime(p)` lent its taint to the
      # parameter `y` it shadows, and an assert on the spender's `y` counted as
      # the domain pin. A call's identifier callee is a function name, never
      # renamed. Mirrors scopedBody in locktime-domain.ts.
      #
      # Round 2 (N-016 local_name): a declaration that collides with nothing in
      # scope but shares a contract PROPERTY's name is bound as `<name>@local`,
      # as the lowerer binds it, so a bare read of the property outside the
      # declaration's block is not mistaken for the local (and its locktime
      # taint).
      def self.scoped_body(m, props = Set.new)
        seq = 0
        scopes = [(m.params || []).to_h { |p| [p.name, p.name] }]
        lookup = lambda do |name|
          scopes.reverse_each { |sc| return sc[name] if sc.key?(name) }
          name
        end
        declare = lambda do |name|
          binding = props.include?(name) ? "#{name}@local" : name
          if scopes.any? { |sc| sc.key?(name) }
            seq += 1
            binding = "#{name}@#{seq}"
          end
          scopes.last[name] = binding
          binding
        end
        expr = nil
        node = lambda do |v|
          if v.is_a?(Array)
            v.map { |x| node.call(x) }
          elsif v.is_a?(Struct) && !v.is_a?(SourceLocation)
            expr.call(v)
          else
            v
          end
        end
        expr = lambda do |e|
          next e unless e.is_a?(Struct)

          out = e.dup
          if e.is_a?(Identifier)
            out.name = lookup.call(e.name)
            next out
          end
          e.each_pair do |k, v|
            next if e.is_a?(CallExpr) && k == :callee && v.is_a?(Identifier)

            out[k] = node.call(v)
          end
          out
        end
        stmt = nil
        block = lambda do |list|
          next nil if list.nil?

          scopes.push({})
          out = list.map { |x| stmt.call(x) }
          scopes.pop
          out
        end
        stmt = lambda do |st|
          case st
          when VariableDeclStmt
            # The initializer is read before the new name is bound.
            out = st.dup
            out.init = expr.call(st.init)
            out.name = declare.call(st.name)
            out
          when IfStmt
            out = st.dup
            out.condition = expr.call(st.condition)
            out.then = block.call(st.then)
            out.else_ = block.call(st.else_)
            out
          when ForStmt
            # The loop variable is scoped to the loop (header and body).
            scopes.push({})
            out = st.dup
            out.init = stmt.call(st.init) if st.init
            out.condition = expr.call(st.condition)
            out.body = block.call(st.body)
            out.update = stmt.call(st.update) if st.update
            scopes.pop
            out
          when Struct
            # Assignment, return, expression and assert statements: their
            # expressions only.
            out = st.dup
            st.each_pair { |k, v| out[k] = node.call(v) }
            out
          else
            st
          end
        end
        (m.body || []).map { |x| stmt.call(x) }
      end

      # Every binding of the method's locals (declaration or assignment, anywhere
      # in the body), on the alpha-renamed body (scoped_body). Order-blind on
      # purpose within a name, as the ANF names every binding the same.
      def self.local_bindings(body)
        binds = []
        visit = lambda do |stmts|
          (stmts || []).each do |st|
            case st
            when VariableDeclStmt then binds << [st.name, st.init]
            when AssignmentStmt then binds << [st.target.name, st.value] if st.target.is_a?(Identifier)
            when IfStmt
              visit.call(st.then)
              visit.call(st.else_) if st.else_
            when ForStmt
              visit.call([st.init]) if st.init
              visit.call(st.body)
              visit.call([st.update]) if st.update
            end
          end
        end
        visit.call(body)
        # F-0177: `t++` / `--t` (anywhere, at any depth) is one more binding of
        # the local `t`, derived from it, exactly as `t = t + 1n` is.
        incs = lambda do |node|
          if node.is_a?(Array)
            node.each { |x| incs.call(x) }
          elsif node.is_a?(Struct)
            if (node.is_a?(IncrementExpr) || node.is_a?(DecrementExpr)) && node.operand.is_a?(Identifier)
              binds << [node.operand.name, node]
            end
            node.to_h.each_value { |v| incs.call(v) }
          end
        end
        incs.call(body)
        binds
      end

      class SourceGates
        def initialize(contract)
          @privates = {}
          (contract.methods || []).each { |m| @privates[m.name] = m if m.visibility == "private" }
          # F-0459: does the contract use a byte operator (see op_may_fail?)?
          @byte_ops = LocktimeDomain.source_byte_op?((contract.methods || []).map(&:body))
          # F-0178 round 2: the contract's property names (see scoped_body).
          @props = Set.new((contract.properties || []).map(&:name))
          # Helper exits, by helper name and the taint level of each parameter.
          @helper_exits = {}
          @in_progress = Set.new
          @locals = {}
          # Analyses, by helper key (name + argument levels); nil while in
          # progress: [body, locals' levels, parameters by position an equality
          # ties to a locktime-derived value].
          @analyses = {}
          # F-0459: properties an equality ties to a locktime-derived value, in
          # the public method being checked or a helper it calls. Grows while that
          # method is walked; the walk repeats until it does not.
          @tied_props = Set.new
          @returns_reached = Set.new
          @helper_return = method(:helper_return)
        end

        # Some path through public +method+ carries an unpinned gate.
        def unpinned?(method)
          loop do
            @analyses.clear
            @helper_exits.clear
            @returns_reached.clear
            before = @tied_props.length
            ex = exits(method, {}, [:public, method.name])
            return LocktimeDomain.unpinned?(ex) if @tied_props.length == before
          end
        end

        # Level of a private helper's return value: DIRECT when every return
        # expression is a direct read, DERIVED when some is tainted, else NONE
        # (the rule a local with several bindings follows). A call cycle
        # contributes NONE. Mirrors SourceGates.helperReturn.
        def helper_return(name, arg_levels)
          m = @privates[name]
          return nil unless m

          params, sig = LocktimeDomain.helper_params(m.params, arg_levels)
          key = [m.name, sig]
          a = analyse(m, params, key)
          return NONE unless a

          LocktimeDomain.join_levels(LocktimeDomain.return_expressions(a[0]).map { |r| level_in(r, a[1]) })
        end

        def exits(method, params, key)
          a = analyse(method, params, key)
          return FRESH unless a

          saved = @locals
          @locals = a[1]
          live, returned = stmts(a[0], FRESH)
          @locals = saved
          live | returned
        end

        private

        def level_in(e, names)
          LocktimeDomain.expr_level(e, names, @helper_return, @tied_props)
        end

        def level(e)
          level_in(e, @locals)
        end

        # The expressions each parameter (none) and local is bound to.
        def name_bindings(m, body)
          names = (m.params || []).map { |p| [p.name, []] }.to_h
          LocktimeDomain.local_bindings(body).each { |n, e| (names[n] ||= []) << e }
          names
        end

        # The analysis of +m+; nil inside a call cycle (the validator refuses
        # those). Mirrors SourceGates.analyse.
        def analyse(m, params, key)
          return @analyses[key] if @analyses.key?(key)

          @analyses[key] = nil
          body = LocktimeDomain.scoped_body(m, @props)
          names = name_bindings(m, body)
          binds = LocktimeDomain.seed_params(m, params).map { |n, lv| [n, lv] }
          names.each { |n, es| es.each { |e| binds << [n, e] } }
          loop do
            locals = LocktimeDomain.solve_levels(binds, ->(b, env) { b.is_a?(Integer) ? b : level_in(b, env) })
            before = @tied_props.length
            reached = reach(names, equated(body, locals))
            fresh = (m.params || []).map(&:name).select { |n| reached.include?(n) && locals[n] == NONE }
            fresh.each { |n| binds << [n, INC | DEC] }
            next if !fresh.empty? || @tied_props.length != before

            tied = (m.params || []).each_index.select { |i| reached.include?(m.params[i].name) }
            return @analyses[key] = [body, locals, tied]
          end
        end

        # F-0459: what the body equates with a locktime-derived value: both sides
        # of an === / !==, the argument of bool() (a compare with zero), what it
        # passes to a helper that does so, and what it stores in a property so
        # tied.
        def equated(body, locals)
          out = []
          work = [body]
          until work.empty?
            x = work.pop
            if x.is_a?(Array)
              work.concat(x)
              next
            end
            next unless x.is_a?(Struct)

            case x
            when BinaryExpr
              if (x.op == "===" || x.op == "!==") && !x.left.is_a?(BoolLiteral) && !x.right.is_a?(BoolLiteral) &&
                 [x.left, x.right].any? { |e| LocktimeDomain.carries?(level_in(e, locals)) }
                out.push(x.left, x.right)
              end
            when CallExpr
              args = x.args || []
              h = @privates[LocktimeDomain.helper_call_name(x)]
              if h
                params, sig = LocktimeDomain.helper_params(h.params, args.map { |a| level_in(a, locals) })
                a = analyse(h, params, [h.name, sig])
                out.concat(args.each_with_index.select { |_, i| a[2].include?(i) }.map(&:first)) if a
              elsif LocktimeDomain.call_to?(x, "bool") && args[0] && LocktimeDomain.carries?(level_in(args[0], locals))
                out << args[0]
              end
            when AssignmentStmt
              out << x.value if x.target.is_a?(PropertyAccessExpr) && @tied_props.include?(x.target.property)
            end
            work.concat(x.to_a)
          end
          out
        end

        # Every name the expressions are computed from, through locals; adds the
        # properties to @tied_props.
        def reach(names, roots)
          seen = Set.new
          work = roots.dup
          until work.empty?
            x = work.pop
            case x
            when Array then work.concat(x)
            when Identifier
              next unless seen.add?(x.name)

              if names.key?(x.name)
                work.concat(names[x.name])
              elsif @props.include?(x.name)
                @tied_props << x.name
              end
            when PropertyAccessExpr then @tied_props << x.property
            when CallExpr
              # The read itself is no name.
              next if LocktimeDomain.read?(x)

              h = @privates[LocktimeDomain.helper_call_name(x)]
              reach_return(h) if h
              work.concat(x.args || [])
            when Struct then work.concat(x.to_a)
            end
          end
          seen
        end

        # Ties the properties a helper's return value is computed from.
        def reach_return(m)
          return unless @returns_reached.add?(m.name)

          body = LocktimeDomain.scoped_body(m, @props)
          reach(name_bindings(m, body), LocktimeDomain.return_expressions(body))
        end

        def compare(e)
          return :none unless e.is_a?(BinaryExpr)

          LocktimeDomain.classify_compare(
            e.op, e.left, e.right, method(:level),
            ->(x) { x.is_a?(BigIntLiteral) ? x.value : nil }
          )
        end

        def asserted_pin?(e)
          return true if compare(e) == :pin
          return asserted_pin?(e.left) || asserted_pin?(e.right) if e.is_a?(BinaryExpr) && e.op == "&&"

          false
        end

        def stmts(list, states)
          live = states
          returned = Set.new
          (list || []).each do |st|
            break if live.empty?

            l, r = stmt(st, live)
            returned |= r
            live = l
          end
          [live, returned]
        end

        def stmt(st, states)
          none = Set.new
          case st
          when AssignmentStmt
            s = expr(st.value, expr(st.target, states))
            # F-0459: a value stored in a property leaves the analysis.
            s = LocktimeDomain.or_all(s, G2) if !st.target.is_a?(Identifier) && LocktimeDomain.escapes?(level(st.value))
            [s, none]
          when ExpressionStmt then [expr(st.expr, states), none]
          when VariableDeclStmt then [expr(st.init, states), none]
          when ReturnStmt then [none, st.value ? expr(st.value, states) : states]
          when IfStmt
            c = expr(st.condition, states)
            arm = lambda do |body|
              lambda do |s|
                live, returned = stmts(body, s)
                live | LocktimeDomain.or_all(returned, RET)
              end
            end
            branch = Arm.new(nil, true, true)
            out = LocktimeDomain.branch_states(c, level(st.condition), false, [branch, branch], arm.call(st.then), arm.call(st.else_))
            returned, live = out.partition { |x| (x & RET) != 0 }
            [live.to_set, returned.map { |x| x & ~RET }.to_set]
          when ForStmt
            il, ir = st.init ? stmt(st.init, states) : [states, none]
            c = expr(st.condition, il)
            c = LocktimeDomain.or_all(c, G2) if (LocktimeDomain.as_bool(level(st.condition)) & (BT | BF)) != 0
            bl, br = stmts(st.body, c)
            ul, ur = st.update ? stmt(st.update, bl) : [bl, none]
            [c | ul, ir | br | ur]
          else [states, none]
          end
        end

        # +must+: an assert requires +e+ to be true (F-0459).
        def expr(e, states, must = false)
          case e
          when CallExpr
            s = states
            s = expr(e.callee, s) if e.callee && !e.callee.is_a?(Identifier)
            args = e.args || []
            is_assert = LocktimeDomain.call_to?(e, "assert")
            args.each { |a| s = expr(a, s, is_assert) }
            if (is_assert || LocktimeDomain.call_to?(e, "exit")) && args[0]
              s = LocktimeDomain.assert_states(s, level(args[0]), LocktimeDomain.source_lit(args[0]))
              return is_assert && asserted_pin?(args[0]) ? LocktimeDomain.or_all(s, P) : s
            end

            # A bare h(...) resolves to the private method first, as the ANF
            # lowerer resolves it (F-0175): it is how the Solidity, Move, Java,
            # Go, Rust, Python and Zig surfaces spell a helper call.
            name = LocktimeDomain.helper_call_name(e)
            h = name && @privates[name]
            levels = args.map { |a| level(a) }
            # F-0459: a value committed in an output leaves the analysis.
            if !e.callee.is_a?(Identifier) && OUTPUTS.include?(name)
              return levels.any? { |lv| LocktimeDomain.escapes?(lv) } ? LocktimeDomain.or_all(s, G2) : s
            end
            return LocktimeDomain.compose(s, helper(h, levels)) if h

            builtin = e.callee.is_a?(Identifier) ? e.callee.name : ""
            LocktimeDomain.call_consumes?(builtin, levels) ? LocktimeDomain.or_all(s, G2) : s
          when BinaryExpr
            # The right operand of && / || runs on some paths only: union the
            # paths that skip it with the paths through it, as the ternary case
            # does (F-0175 review B2). Otherwise a pin helper there pinned every path.
            if e.op == "&&" || e.op == "||"
              # F-0459: `a && b` is `a ? b : false`, `a || b` is `a ? true : b`.
              conj = e.op == "&&"
              left = expr(e.left, states, must && conj)
              arms = [arm_of(e.right), Arm.new(!conj, false, false)]
              walks = [->(s) { expr(e.right, s, must) }, ->(s) { s }]
              arms, walks = [arms, walks].map(&:reverse) unless conj
              LocktimeDomain.branch_states(left, level(e.left), must, arms, *walks)
            else
              s = expr(e.right, expr(e.left, states))
              return LocktimeDomain.or_all(s, G2) if LocktimeDomain.op_fails?(e.op, level(e.left), level(e.right))

              compare(e) == :gate ? LocktimeDomain.or_all(s, G) : s
            end
          when UnaryExpr
            s = expr(e.operand, states)
            LocktimeDomain.op_fails?(e.op, level(e.operand), NONE) ? LocktimeDomain.or_all(s, G2) : s
          when IncrementExpr, DecrementExpr
            s = expr(e.operand, states)
            stored = !e.operand.is_a?(Identifier) && LocktimeDomain.escapes?(level(e.operand))
            stored ? LocktimeDomain.or_all(s, G2) : s
          when TernaryExpr
            c = expr(e.condition, states, must && LocktimeDomain.bool_lit(e.alternate) == false)
            LocktimeDomain.branch_states(c, level(e.condition), must, [arm_of(e.consequent), arm_of(e.alternate)],
                                         ->(s) { expr(e.consequent, s, must) }, ->(s) { expr(e.alternate, s, must) })
          when IndexAccessExpr
            s = expr(e.index, expr(e.object, states))
            LocktimeDomain.derived?(level(e.index)) ? LocktimeDomain.or_all(s, G2) : s
          when MemberExpr then expr(e.object, states)
          when ArrayLiteralExpr
            s = states
            (e.elements || []).each { |el| s = expr(el, s) }
            s
          else states
          end
        end

        # F-0459: what +e+ is as one arm of a boolean value (see branch_states).
        def arm_of(e)
          arm = Arm.new(LocktimeDomain.bool_lit(e), false, false)
          work = [e]
          until work.empty?
            x = work.pop
            if x.is_a?(Array)
              work.concat(x)
              next
            end
            next unless x.is_a?(Struct)

            case x
            when CallExpr
              if @privates.key?(LocktimeDomain.helper_call_name(x)) then arm.active = arm.effect = true
              elsif !x.callee.is_a?(Identifier) || @byte_ops || !LocktimeDomain.never_fails?(x.callee.name) then arm.active = true
              end
            when BinaryExpr
              byte_ops = @byte_ops && x.op != "&&" && x.op != "||"
              arm.active = true if LocktimeDomain.op_may_fail?(x.op, LocktimeDomain.source_lit(x.right), byte_ops)
            when UnaryExpr then arm.active = true if LocktimeDomain.op_may_fail?(x.op, nil, @byte_ops)
            when IndexAccessExpr then arm.active = true unless x.index.is_a?(BigIntLiteral)
            when IncrementExpr, DecrementExpr then arm.active = arm.effect = true
            end
            work.concat(x.to_a)
          end
          arm
        end

        def helper(m, arg_levels)
          params, sig = LocktimeDomain.helper_params(m.params, arg_levels)
          key = [m.name, sig]
          cached = @helper_exits[key]
          return cached if cached
          # Recursion is refused by the validator; a cycle contributes nothing.
          return FRESH if @in_progress.include?(m.name)

          @in_progress.add(m.name)
          ex = exits(m, params, key)
          @in_progress.delete(m.name)
          @helper_exits[key] = ex
        end
      end
    end
  end
end
