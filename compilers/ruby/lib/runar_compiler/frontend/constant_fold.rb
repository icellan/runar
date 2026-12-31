# frozen_string_literal: true

# Constant folding pass for ANF IR.
#
# Evaluates compile-time-known expressions and replaces them with +load_const+
# bindings.  Constants are propagated through the binding chain so downstream
# operations can be folded too.
#
# Direct port of compilers/python/runar_compiler/frontend/constant_fold.py.

require "json"
require_relative "../ir/types"
require_relative "dce"

module RunarCompiler
  module Frontend
    module ConstantFold
      # Upper end of the domain pow is exact on, shared with the emitted script
      # (codegen/stack.rb#_lower_pow unrolls exactly this many conditional
      # multiplies and enforces the bound with
      # OP_DUP <0> <33> OP_WITHIN OP_VERIFY) and with the reference interpreter.
      POW_FOLD_EXPONENT_LIMIT = 32

      # Unroll count of the emitted gcd loop (codegen/stack.rb). Past it the
      # script aborts (F-0049), so the folder declines there (N-029). log2 is exact for every n > 0 since N-103.
      GCD_FOLD_ITERATIONS = 256

      # -----------------------------------------------------------------
      # Constant environment
      # -----------------------------------------------------------------
      #
      # Constants are represented as [type_tag, value] pairs:
      #   ["int", int_value]
      #   ["bool", bool_value]
      #   ["str", str_value]

      # -----------------------------------------------------------------
      # Binary operation evaluation
      # -----------------------------------------------------------------

      # @param op    [String]
      # @param left  [Array(String, Object)]
      # @param right [Array(String, Object)]
      # @return [Array(String, Object), nil]
      def self.eval_bin_op(op, left, right)
        # Arithmetic/bitwise/comparison on ints
        if left[0] == "int" && right[0] == "int"
          a = left[1]
          b = right[1]
          case op
          when "+"  then return ["int", a + b]
          when "-"  then return ["int", a - b]
          when "*"  then return ["int", a * b]
          when "/"
            return nil if b == 0
            # Truncated division (toward zero), matching JS BigInt semantics
            return ["int", _trunc_div(a, b)]
          when "%"
            return nil if b == 0
            # Remainder matching JS BigInt (sign follows dividend)
            return ["int", a - _trunc_div(a, b) * b]
          when "===" then return ["bool", a == b]
          when "!==" then return ["bool", a != b]
          when "<"   then return ["bool", a < b]
          when ">"   then return ["bool", a > b]
          when "<="  then return ["bool", a <= b]
          when ">="  then return ["bool", a >= b]
          # OP_AND/OP_OR/OP_XOR/OP_LSHIFT/OP_RSHIFT operate on the operands' raw
          # script-number BYTES, not their numeric value — native integer
          # folding produces results that differ from the deployed script (e.g.
          # 255 << 1 is 254 on-chain, not 510; 255 & 1 aborts). Never fold them;
          # return nil so codegen emits the opcode and runtime byte-array
          # semantics govern. (Matches constant-fold.ts + the ANF interpreter's
          # scriptnum_* helpers.)
          when "&", "|", "^", "<<", ">>" then return nil
          else
            return nil
          end
        end

        # Boolean operations
        if left[0] == "bool" && right[0] == "bool"
          a_b = left[1]
          b_b = right[1]
          case op
          when "&&"  then return ["bool", a_b && b_b]
          when "||"  then return ["bool", a_b || b_b]
          when "===" then return ["bool", a_b == b_b]
          when "!==" then return ["bool", a_b != b_b]
          else
            return nil
          end
        end

        # String (ByteString) operations
        if left[0] == "str" && right[0] == "str"
          a_s = left[1]
          b_s = right[1]
          case op
          when "+"
            return nil unless valid_hex?(a_s) && valid_hex?(b_s)
            return ["str", a_s + b_s]
          # F-160: OP_EQUAL compares the DECODED bytes and hex decoding
          # ignores case, so 'aa' === 'AA' is true on-chain.
          when "===" then return ["bool", hex_equal?(a_s, b_s)]
          when "!==" then return ["bool", !hex_equal?(a_s, b_s)]
          else
            return nil
          end
        end

        # Cross-type equality
        return ["bool", false] if op == "==="
        return ["bool", true]  if op == "!=="

        nil
      end
      private_class_method :eval_bin_op

      # Truncated division toward zero (matching JS BigInt semantics).
      def self._trunc_div(a, b)
        q = a.abs / b.abs
        q = -q if (a < 0) ^ (b < 0)
        q
      end
      private_class_method :_trunc_div

      def self.valid_hex?(s)
        /\A[0-9a-fA-F]*\z/.match?(s)
      end
      private_class_method :valid_hex?

      # Compares two ByteString literals as bytes: case-insensitively when both
      # are hex, by exact text otherwise.
      def self.hex_equal?(a, b)
        return a.downcase == b.downcase if valid_hex?(a) && valid_hex?(b)

        a == b
      end
      private_class_method :hex_equal?

      # -----------------------------------------------------------------
      # Unary operation evaluation
      # -----------------------------------------------------------------

      def self.eval_unary_op(op, operand)
        if operand[0] == "bool"
          return ["bool", !operand[1]] if op == "!"
          return nil
        end

        if operand[0] == "int"
          n = operand[1]
          case op
          when "-" then return ["int", -n]
          # OP_INVERT flips the operand's script-number bytes, not native ~n.
          # Never fold; return nil so codegen emits the opcode. (Matches
          # constant-fold.ts + the ANF interpreter's scriptnum_invert helper.)
          when "~" then return nil
          when "!" then return ["bool", n == 0]
          else
            return nil
          end
        end

        nil
      end
      private_class_method :eval_unary_op

      # -----------------------------------------------------------------
      # Builtin call evaluation (pure math functions only)
      # -----------------------------------------------------------------

      def self.eval_builtin_call(func_name, const_args)
        int_args = []
        const_args.each do |a|
          return nil unless a[0] == "int"
          int_args << a[1]
        end

        case func_name
        when "abs"
          return nil unless int_args.size == 1
          return ["int", int_args[0].abs]

        when "min"
          return nil unless int_args.size == 2
          return ["int", [int_args[0], int_args[1]].min]

        when "max"
          return nil unless int_args.size == 2
          return ["int", [int_args[0], int_args[1]].max]

        when "safediv"
          return nil unless int_args.size == 2 && int_args[1] != 0
          return ["int", _trunc_div(int_args[0], int_args[1])]

        when "safemod"
          return nil unless int_args.size == 2 && int_args[1] != 0
          a, b = int_args[0], int_args[1]
          return ["int", a - _trunc_div(a, b) * b]

        when "clamp"
          return nil unless int_args.size == 3
          val, lo, hi = int_args[0], int_args[1], int_args[2]
          # The script is `<val> <lo> OP_MAX <hi> OP_MIN`: min(max(val, lo), hi).
          # That differs from [lo, [val, hi].min].max once lo > hi (N-029).
          return ["int", [[val, lo].max, hi].min]

        when "sign"
          return nil unless int_args.size == 1
          n = int_args[0]
          if n > 0
            return ["int", 1]
          elsif n < 0
            return ["int", -1]
          else
            return ["int", 0]
          end

        when "pow"
          return nil unless int_args.size == 2
          base, exp = int_args[0], int_args[1]
          # Decline outside the domain the emitted script GUARANTEES and
          # ENFORCES (codegen/stack.rb#_lower_pow: 0 <= exp <= 32, the number of
          # unrolled conditional multiplies). The old bound was 256, which
          # folded exponents the script CLAMPED to 32 — so for 33 <= exp <= 256
          # the fold-ON and fold-OFF scripts accepted mutually exclusive inputs
          # (R-169, the pow half).
          return nil if exp < 0 || exp > POW_FOLD_EXPONENT_LIMIT
          result = 1
          exp.times { result *= base }
          return ["int", result]

        when "mulDiv"
          return nil unless int_args.size == 3 && int_args[2] != 0
          tmp = int_args[0] * int_args[1]
          return ["int", _trunc_div(tmp, int_args[2])]

        when "percentOf"
          return nil unless int_args.size == 2
          tmp = int_args[0] * int_args[1]
          return ["int", _trunc_div(tmp, 10_000)]

        when "sqrt"
          return nil unless int_args.size == 1
          n = int_args[0]
          return nil if n < 0
          # Decline outside the domain the emitted script GUARANTEES and
          # ENFORCES (codegen/stack.rb _lower_sqrt): n >= 0 and n encodable in
          # <= 62 script bytes, i.e. n < 2**495. Outside it the compiled script
          # aborts, so folding to a value here would make sqrt(k) mean one thing
          # folded and another executed - R-169 at the other end of the domain.
          return nil if n.bit_length > 495
          return ["int", 0] if n == 0
          # Integer square root via Newton's method
          x = n
          y = (x + 1) / 2
          while y < x
            x = y
            y = (x + n / x) / 2
          end
          return ["int", x]

        when "gcd"
          return nil unless int_args.size == 2
          a, b = int_args[0].abs, int_args[1].abs
          # The script runs at most GCD_FOLD_ITERATIONS Euclid steps; if that
          # is not enough it aborts (F-0049). Decline, so the abort survives (N-029).
          GCD_FOLD_ITERATIONS.times do
            break if b == 0
            a, b = b, a % b
          end
          return nil if b != 0
          return ["int", a]

        when "divmod"
          return nil unless int_args.size == 2 && int_args[1] != 0
          return ["int", _trunc_div(int_args[0], int_args[1])]

        when "log2"
          return nil unless int_args.size == 1
          n = int_args[0]
          # The script aborts for n <= 0 (N-103): decline, so the abort survives.
          return nil if n <= 0
          return ["int", n.bit_length - 1]

        when "bool"
          return nil unless int_args.size == 1
          return ["bool", int_args[0] != 0]
        end

        nil
      end
      private_class_method :eval_builtin_call

      # -----------------------------------------------------------------
      # ANF Value <-> ConstValue conversion
      # -----------------------------------------------------------------

      # Extract a constant value from a load_const ANFValue.
      # @return [Array(String, Object), nil]
      def self.anf_value_to_const(value)
        return nil unless value.kind == "load_const"

        # Skip @ref: aliases -- they are binding references, not real constants
        if value.const_string && value.const_string.start_with?("@ref:")
          return nil
        end

        # Check bool BEFORE int
        unless value.const_bool.nil?
          return ["bool", value.const_bool]
        end
        unless value.const_big_int.nil?
          return ["int", value.const_big_int]
        end
        unless value.const_int.nil?
          return ["int", value.const_int]
        end
        unless value.const_string.nil?
          return ["str", value.const_string]
        end

        # Try to decode from raw_value
        raw = value.raw_value
        return nil if raw.nil?

        case raw
        when true, false
          return ["bool", raw]
        when Integer
          return ["int", raw]
        when Float
          return ["int", raw.to_i]
        when String
          return nil if raw.start_with?("@ref:")
          return ["str", raw]
        end

        nil
      end
      private_class_method :anf_value_to_const

      # Convert a ConstValue to a load_const ANFValue.
      def self.const_to_anf_value(cv)
        tag, val = cv
        v = IR::ANFValue.new(kind: "load_const")

        case tag
        when "int"
          # Mirror _make_load_const_int: oversize bigints get the canonical
          # JS BigInt `"...n"` decimal-string discriminator so cross-tier
          # JSON consumers (Go encoding/json) round-trip without precision
          # loss. Without this, fold-collapsed 256-bit values (e.g. an
          # `EC_N - 1` constant from the optimizer) would be silently
          # truncated by the consumer.
          v.raw_value = if val.is_a?(Integer)
                          JSON.generate(Frontend._bigint_json_value(val))
                        else
                          JSON.generate(val)
                        end
          v.const_big_int = val
          v.const_int = val
        when "bool"
          v.raw_value = JSON.generate(val)
          v.const_bool = val
        when "str"
          v.raw_value = JSON.generate(val)
          v.const_string = val
        end

        v
      end
      private_class_method :const_to_anf_value

      # -----------------------------------------------------------------
      # Fold bindings
      # -----------------------------------------------------------------

      def self.fold_bindings(bindings, env)
        bindings.map { |b| fold_binding(b, env) }
      end
      private_class_method :fold_bindings

      # Every name bound in +bindings+, including inside nested if arms and
      # loop bodies.
      def self.bound_names(bindings, out = [])
        bindings.each do |b|
          out << b.name
          case b.value.kind
          when "if"
            bound_names(b.value.then || [], out)
            bound_names(b.value.else_ || [], out)
          when "loop"
            bound_names(b.value.body || [], out)
          end
        end
        out
      end
      private_class_method :bound_names

      def self.fold_binding(binding, env)
        folded_value = fold_value(binding.value, env)

        # If the folded value is a load_const, register in the environment.
        #
        # A name may be bound more than once (reassignment, or a user local
        # that shares a compiler temp's name). The env must track the LATEST
        # binding: a rebinding to a non-constant drops the old constant, or
        # later uses would fold with a value the name no longer holds (N-064).
        #
        # N-397: an `@ref:<t>` alias (what `const x = 7n` lowers to) is not
        # itself a constant, but when its target currently holds one the
        # alias holds the same value, so later uses of the alias fold too.
        # The binding stays an alias; the prune removes it if the fold
        # orphaned it.
        cv = anf_value_to_const(folded_value)
        if cv.nil? && folded_value.kind == "load_const"
          ref = folded_value.const_string.nil? ? folded_value.raw_value : folded_value.const_string
          if ref.is_a?(String) && ref.start_with?("@ref:")
            cv = env[ref[5..]]
          end
        end
        if cv.nil?
          env.delete(binding.name)
        else
          env[binding.name] = cv
        end

        IR::ANFBinding.new(
          name: binding.name,
          value: folded_value,
          source_loc: binding.source_loc
        )
      end
      private_class_method :fold_binding

      # -----------------------------------------------------------------
      # Fold a single value
      # -----------------------------------------------------------------

      # Kinds that fall through fold_value unchanged. Listing them
      # explicitly lets us raise UnknownANFKindError on any kind that
      # isn't a known fold case, so a forgotten dispatch-site update fails
      # loudly instead of silently corrupting downstream passes.
      FOLD_VALUE_PASSTHROUGH_KINDS = %w[
        assert
        update_prop
        check_preimage
        deserialize_state
        add_output
        add_raw_output
        add_data_output
        array_literal
        get_state_script
      ].freeze

      def self.fold_value(value, env)
        kind = value.kind

        return value if kind == "load_const" || kind == "load_param" || kind == "load_prop"

        if kind == "bin_op"
          left_const = env[value.left]
          right_const = env[value.right]
          if left_const && right_const
            result = eval_bin_op(value.op, left_const, right_const)
            return const_to_anf_value(result) if result
          end
          return value
        end

        if kind == "unary_op"
          operand_const = env[value.operand]
          if operand_const
            result = eval_unary_op(value.op, operand_const)
            return const_to_anf_value(result) if result
          end
          return value
        end

        if kind == "call"
          if value.args && value.args.all? { |a| env.key?(a) }
            const_args = value.args.map { |a| env[a] }
            folded = eval_builtin_call(value.func, const_args)
            return const_to_anf_value(folded) if folded
          end
          return value
        end

        return value if kind == "method_call"

        if kind == "if"
          # Fold both arms independently, ALWAYS -- including when the
          # condition is a compile-time constant.
          #
          # This pass used to "optimise" a statically-known condition by
          # blanking the untaken arm (else_ = []) while LEAVING the `if` node
          # itself in place, and by propagating the taken arm's constants into
          # the enclosing env.  Both halves were unsound:
          #
          #   * An arm is not a free-floating binding list -- it carries a
          #     STACK-SHAPE CONTRACT that ANF lowering establishes and stack
          #     lowering depends on.  For two or more branch-merged locals both
          #     arms end with the identical __merge$<i> result block, which is
          #     how lower_if learns K and adopts the K results by name.
          #     Blanking one arm makes the merged-result count 0, the N>=2
          #     name-matched reconcile cannot fire, and ONE stack slot is
          #     registered for K physical results -- every post-branch operand
          #     then resolves one or more slots off.  At K=2 that miscompiled
          #     SILENTLY: the deployed script accepted spends the source
          #     rejects and rejected spends the source accepts.  At K=1 it
          #     surfaced as "value not found on stack", a compile-time
          #     rejection of source that compiles with folding disabled.
          #   * Propagating the taken arm's constants outward is only sound if
          #     the other arm is really gone.  The `if` node survives this
          #     pass, so both arms are still emitted and either can run.
          #
          # Correct dead-arm elimination would have to delete the `if` and
          # splice the live arm into the parent, re-establishing the parent's
          # shape.  That is a lowering-level rewrite, not a fold, so it does
          # not live here.  The bytes given up are the statically-dead arm's
          # ops, which never execute.
          then_env = env.dup
          else_env = env.dup
          folded_then = fold_bindings(value.then || [], then_env)
          folded_else = fold_bindings(value.else_ || [], else_env)
          # N-064: a name either arm rebinds may hold the arm's value after
          # the if (that is how a branch reassigns a local), so the enclosing
          # env's constant for it is stale past this point.
          bound_names(value.else_ || [], bound_names(value.then || [])).each { |n| env.delete(n) }
          new_v = IR::ANFValue.new(kind: "if")
          new_v.cond = value.cond
          new_v.then = folded_then
          new_v.else_ = folded_else
          # The declared result list survives folding untouched: folding an
          # arm's bindings cannot change WHICH slots the arm leaves, and
          # dropping the list would silently return the +if+ to the
          # single-result reconcile it was migrated off.
          new_v.results = value.results
          return new_v
        end

        if kind == "loop"
          # N-064: the body runs once per iteration, so a name it rebinds
          # holds the entry constant only in iteration 0 -- it is not a
          # constant inside the body, nor after the loop.
          rebound = bound_names(value.body || [])
          body_env = env.dup
          rebound.each { |n| body_env.delete(n) }
          # F-0092: the iteration variable shadows any outer binding of the
          # same name inside the body (stack lowering resolves a body read of
          # it to the per-iteration slot), so an outer constant must not fold it.
          body_env.delete(value.iter_var)
          folded_body = fold_bindings(value.body || [], body_env)
          rebound.each { |n| env.delete(n) }
          new_v = IR::ANFValue.new(kind: "loop")
          new_v.count = value.count
          new_v.body = folded_body
          new_v.iter_var = value.iter_var
          new_v.start = value.start
          new_v.step = value.step
          return new_v
        end

        if kind == "raw_script"
          # Opaque byte span -- never folded. Bytes are byte-canonical and
          # the peephole optimizer treats it as a hard barrier.
          return value
        end

        # Terminal / side-effecting kinds pass through.  Anything not in
        # the explicit allowlist is a forgotten dispatch-site update:
        # fail loudly so the regression is caught at the first binding
        # instead of leaking an unhandled variant into Stack IR / hex.
        return value if FOLD_VALUE_PASSTHROUGH_KINDS.include?(kind)

        raise ::RunarCompiler::IR::UnknownANFKindError.new(kind, "constant-fold.foldValue")
      end
      private_class_method :fold_value

      # -----------------------------------------------------------------
      # Side-effect detection
      # -----------------------------------------------------------------

      # R-262: this list and SIDE_EFFECT_FREE_KINDS below used to be a second,
      # hand-maintained copy of DCE's. They had already drifted: R-140 taught
      # DCE to decide `if` and `loop` by RECURSING into their arms instead of
      # treating them as unconditionally side-effecting, and this copy kept the
      # old flat entries. Harmless only because nothing in lib/ calls the two
      # functions below — the tests do, to pin the F-003 unknown-kind guard and
      # its cross-tier location strings.
      #
      # Derived from DCE now, so a change there reaches here. The `if`/`loop`
      # difference is deliberate and is the whole reason this is a superset
      # rather than an alias: this folder does NOT recurse into arms, so a flat
      # entry is what keeps it from raising UnknownANFKindError on a legitimate
      # conditional.
      SIDE_EFFECT_KINDS = (
        ::RunarCompiler::Frontend::DCE::SIDE_EFFECT_KINDS + %w[if loop]
      ).freeze

      # Kinds known to have no observable side effects.  Listed explicitly
      # so an unknown kind raises UnknownANFKindError instead of silently
      # being treated as side-effect-free (which would cause DCE to drop
      # a new side-effecting variant).
      # R-262: identical to DCE's list, so it IS DCE's list.
      SIDE_EFFECT_FREE_KINDS = ::RunarCompiler::Frontend::DCE::SIDE_EFFECT_FREE_KINDS

      # Return true if this value kind has observable side effects.
      def self.has_side_effect(value)
        kind = value.kind
        return true  if SIDE_EFFECT_KINDS.include?(kind)
        return false if SIDE_EFFECT_FREE_KINDS.include?(kind)

        raise ::RunarCompiler::IR::UnknownANFKindError.new(kind, "constant-fold.hasSideEffect")
      end

      # -----------------------------------------------------------------
      # Reference collection
      # -----------------------------------------------------------------

      # Walk an ANFValue and collect all binding name references.
      #
      # Uses an explicit kind dispatch so an unknown variant raises
      # UnknownANFKindError instead of silently contributing zero refs
      # (which would cause DCE to drop a live binding).
      def self.collect_refs_from_value(value, used)
        case value.kind
        when "load_param", "load_prop", "get_state_script"
          # No refs.
        when "load_const"
          if value.const_string && value.const_string.start_with?("@ref:")
            used.add(value.const_string[5..])
          end
        when "bin_op"
          used.add(value.left)  if value.left
          used.add(value.right) if value.right
        when "unary_op"
          used.add(value.operand) if value.operand
        when "call"
          value.args&.each { |a| used.add(a) }
        when "method_call"
          used.add(value.object) if value.object
          value.args&.each { |a| used.add(a) }
        when "if"
          used.add(value.cond) if value.cond
          value.then&.each  { |b| collect_refs_from_value(b.value, used) }
          value.else_&.each { |b| collect_refs_from_value(b.value, used) }
        when "loop"
          value.body&.each { |b| collect_refs_from_value(b.value, used) }
        when "assert", "update_prop"
          used.add(value.value_ref) if value.value_ref
        when "check_preimage", "deserialize_state"
          used.add(value.preimage) if value.preimage
        when "add_output"
          used.add(value.satoshis) if value.satoshis
          value.state_values&.each { |sv| used.add(sv) }
          used.add(value.preimage) if value.preimage
        when "add_raw_output", "add_data_output"
          used.add(value.satoshis)     if value.satoshis
          used.add(value.script_bytes) if value.script_bytes
        when "array_literal"
          value.elements&.each { |e| used.add(e) }
        when "raw_script"
          # Opaque: no SSA operand refs.
        else
          # Exhaustiveness guard.  A silent no-op would let DCE drop a
          # live binding because its refs go uncollected.
          raise ::RunarCompiler::IR::UnknownANFKindError.new(value.kind, "constant-fold.collectRefsFromValue")
        end
      end

      # -----------------------------------------------------------------
      # Public API
      # -----------------------------------------------------------------

      def self.fold_method(method)
        env = {}
        folded_body = fold_bindings(method.body, env)
        IR::ANFMethod.new(
          name: method.name,
          params: method.params.dup,
          body: folded_body,
          is_public: method.is_public,
          # Issue #123: preserve the declared @sighash mode across folding so
          # the artifact assembler can still stamp the ABI sigHashType. (The
          # per-node check_preimage sighash_flag survives via fold_value's
          # passthrough of the same object.)
          sighash_type: method.sighash_type
        )
      end
      private_class_method :fold_method

      # Apply constant folding to an ANF program.
      #
      # Evaluates compile-time-known expressions and replaces them with
      # +load_const+ bindings.  Does NOT run dead binding elimination --
      # that is handled separately by the EC optimizer's DCE pass.
      #
      # @param program [IR::ANFProgram]
      # @return [IR::ANFProgram]
      def self.fold_constants(program)
        # F-0253: a fold drops reads of its operands, which moves the slots
        # that a positional asm() span pops. Those methods are not folded.
        positional = DCE.positional_methods(program)
        IR::ANFProgram.new(
          contract_name: program.contract_name,
          properties: program.properties.dup,
          methods: program.methods.map { |m| positional.include?(m.name) ? m : fold_method(m) },
          parent_class: program.parent_class
        )
      end

      # +fold_constants+ followed by removal of the operand bindings the fold
      # orphaned (N-138).
      #
      # +fold_constants+ rewrites +t1 = -t0+ to the constant +t1 = -1+ but
      # leaves +t0 = 1+ in place, and stack lowering then pushes it and drops it
      # again (+51 4f 7b 7c a0 77+ for +a > -1n+). Only names that some binding
      # referenced BEFORE folding are removal candidates, so a binding that was
      # already dead is left exactly as it was. +fold_constants+ itself stays a
      # pure rewrite.
      #
      # @param program [IR::ANFProgram]
      # @return [IR::ANFProgram]
      def self.fold_constants_and_prune(program)
        folded = fold_constants(program)
        positional = DCE.positional_methods(program)
        program.methods.zip(folded.methods).each do |before, after|
          next if positional.include?(before.name) # F-0253

          candidates = Set.new
          before.body.each { |b| DCE.collect_refs(b.value, candidates) }
          DCE.eliminate_dead_bindings(after, candidates)
        end
        folded
      end
    end
  end
end
