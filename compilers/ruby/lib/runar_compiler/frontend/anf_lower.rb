# frozen_string_literal: true

# ANF lowering pass for the Runar compiler.
#
# Lowers a type-checked Runar AST to A-Normal Form IR.
# Direct port of compilers/python/runar_compiler/frontend/anf_lower.py.
#
# This is the most complex frontend pass. Every expression is recursively
# flattened into a sequence of let-bindings (ANFBinding) with fresh temp
# names (t0, t1, ...).

require "json"
require "set"
require_relative "../ir/types"
require_relative "../ir/loader"
require_relative "ast_nodes"
require_relative "array_locals"
require_relative "sighash_directive"
require_relative "typecheck"
require_relative "validator"
require_relative "loop_var_write"

module RunarCompiler
  module Frontend
    # SIGHASH_ALL | SIGHASH_FORKID — the default @sighash mode (issue #123).
    # Byte-identical to the historically-pinned covenant binding blob.
    SIGHASH_DEFAULT = SighashDirective::SIGHASH_DEFAULT

    # -------------------------------------------------------------------
    # Public API
    # -------------------------------------------------------------------

    # Lower a type-checked Runar AST to ANF IR.
    #
    # Matches the TypeScript reference compiler's 04-anf-lower.ts exactly.
    #
    # @param contract [ContractNode]
    # @return [IR::ANFProgram]
    def self.lower_to_anf(contract)
      # D12 FE-F1: operator lowering reads the operand family typecheck records
      # on the AST. The compiler always type-checks first; a caller handing
      # this public entry point a contract that never went through the type
      # checker gets it run here (its diagnostics are the caller's business),
      # so the types still come from the checker and never from a guess. A
      # node the checker could not type keeps no annotation and is refused
      # below.
      Frontend.type_check(contract) if _has_untyped_operator(contract)
      # D25: the same for the twin-input binding. A caller that assembles its
      # own pipeline and skips ContinuationBinding.inject would otherwise
      # lower a mixed contract with no _spentOutpointHash, leaving its
      # continuations unbound. Idempotent: a contract that already carries the
      # field is returned unchanged, so the compiler's own path is unaffected.
      contract = ContinuationBinding.inject(contract)
      properties = _lower_properties(contract)
      methods = _lower_methods(contract)

      # Post-pass: lift update_prop from if-else branches into flat conditionals.
      # Mirrors the TS reference compiler's liftBranchUpdateProps (04-anf-lower.ts line 50).
      methods.each do |m|
        m.body = _lift_branch_update_props(m.body, _lift_mutable_props(contract), !m.is_public)
        _drop_terminal_if_results(m.body) if m.is_public
      end

      IR::ANFProgram.new(
        contract_name: contract.name,
        properties: properties,
        methods: methods,
        parent_class: contract.parent_class
      )
    end

    # -------------------------------------------------------------------
    # Typed operators (D12 FE-F1)
    # -------------------------------------------------------------------

    # Does any operator whose lowering needs an operand type lack one?
    def self._has_untyped_operator(node)
      case node
      when Array
        node.any? { |n| _has_untyped_operator(n) }
      when Struct
        if node.respond_to?(:operand_type) && node.operand_type.nil? &&
           ((node.is_a?(BinaryExpr) && TYPED_BINARY_OPS.include?(node.op)) ||
            (node.is_a?(UnaryExpr) && node.op == "~"))
          return true
        end
        node.members.any? { |m| _has_untyped_operator(node[m]) }
      else
        false
      end
    end

    # D12 FE-F1: the operand family typecheck recorded on an operator node.
    # There is deliberately no fallback. The previous heuristic
    # (+_is_byte_typed_expr+) defaulted to numeric whenever it could not see a
    # byte type -- a ternary, a helper result, +this.arr[i]+, a bitwise result,
    # or a local built from one -- and compiled byte-string +++ to OP_ADD and
    # +===+ to OP_NUMEQUAL. A node without the annotation was never
    # type-checked, so it is refused.
    def self._require_operand_type(op, operand_type)
      if operand_type.nil?
        raise "ANF lowering: operator '#{op}' carries no operand type from the type checker; " \
              "run type_check on the contract before lower_to_anf (refusing to guess byte string vs number)"
      end
      operand_type
    end
    # Not private: called by LoweringContext methods

    # -------------------------------------------------------------------
    # Properties
    # -------------------------------------------------------------------

    # Properties the constructor assigns a constructor PARAMETER to.
    #
    # These get their value from the deploy-time argument, so any initializer
    # on them is a default the argument overrides -- carrying it into
    # +initial_value+ would bake the default into the artifact and silently
    # discard the argument (NEW-001). The property must instead stay in the
    # constructor slot list so the SDK writes the argument.
    #
    # Deliberately narrow in three ways.
    #
    # 1. Only a BARE parameter reference counts. +this.a = 5n+ assigns a
    #    literal, not an argument, and keeps its initializer.
    # 2. The property<->parameter mapping must be ONE-TO-ONE. The artifact
    #    model is positional, so a parameter feeding two properties has no
    #    representation -- that shape is already undeployable today when
    #    written without initializers, and belongs to NEW-002.
    # 3. A property assigned more than once in the constructor is skipped, for
    #    the same reason.
    #
    # @param contract [ContractNode]
    # @return [Hash{String=>true}]
    def self._constructor_assigned_properties(contract)
      ctor = contract.constructor
      return {} if ctor.nil?

      params = ctor.params.map(&:name)
      prop_to_params = {}
      param_to_props = {}

      ctor.body.each do |stmt|
        next unless stmt.is_a?(AssignmentStmt)
        next unless stmt.target.is_a?(PropertyAccessExpr)

        prop = stmt.target.property
        value = stmt.value
        unless value.is_a?(Identifier) && params.include?(value.name)
          # Not a constructor argument: never strip this property.
          prop_to_params[prop] ||= []
          next
        end
        (prop_to_params[prop] ||= []) << value.name
        (param_to_props[value.name] ||= []) << prop
      end

      out = {}
      prop_to_params.each do |prop, ps|
        uniq = ps.uniq
        next unless uniq.length == 1
        next unless param_to_props[uniq.first].uniq.length == 1

        out[prop] = true
      end
      out
    end
    private_class_method :_constructor_assigned_properties

    # @param contract [ContractNode]
    # @return [Array<IR::ANFProperty>]
    def self._lower_properties(contract)
      ctor_assigned = _constructor_assigned_properties(contract)
      contract.properties.map do |prop|
        anf_prop = IR::ANFProperty.new(
          name: prop.name,
          type: _type_node_to_string(prop.type),
          readonly: prop.readonly
        )
        if !prop.initializer.nil? && !ctor_assigned[prop.name]
          anf_prop.initial_value = _extract_literal_value(prop.initializer)
          _check_state_bigint_magnitude(anf_prop)
        end
        # Propagate the FixedArray-expansion marker so the artifact assembler
        # can re-group the synthetic scalar run back into a logical FixedArray
        # state field.
        if prop.respond_to?(:synthetic_array_chain) && !prop.synthetic_array_chain.nil?
          anf_prop.synthetic_array_chain = prop.synthetic_array_chain
        end
        anf_prop
      end
    end
    private_class_method :_lower_properties

    # Magnitude a bigint state field gets: +num2bin-le8+ is a fixed 8-byte
    # little-endian SIGN-MAGNITUDE word, so bytes 0..6 plus the low 7 bits of
    # byte 7 carry the magnitude and 0x80 of byte 7 carries the sign.
    STATE_BIGINT_MAGNITUDE_LIMIT = 1 << 63

    # Reject a MUTABLE bigint property initialised beyond the 8-byte state word.
    #
    # The state section writes every bigint field with OP_NUM2BIN 8, which
    # cannot represent a magnitude of 2**63 or more. Nothing used to check: the
    # compiler stamped +encoding: "num2bin-le8"+ on the field and carried the
    # initializer verbatim, the SDK wrote the low 8 bytes of it into the
    # deployed state section, and the covenant then rebuilt the continuation
    # with its own OP_NUM2BIN 8 -- which produces different bytes -- so
    # hash256(outputs) never matched and the UTXO was permanently unspendable.
    # It deployed cleanly, with no diagnostic at compile time or deploy time.
    #
    # This catches the statically-known half. Values that only exist at call
    # time are stopped by the SDK serializer (packages/runar-rb/lib/runar/sdk/state.rb).
    #
    # READONLY properties are deliberately exempt: they are baked into the
    # locking script as script-number pushes, never into the state section, and
    # BSV script numbers are arbitrary-precision after Genesis.
    #
    # @param prop [IR::ANFProperty]
    # @return [void]
    def self._check_state_bigint_magnitude(prop)
      return if prop.readonly
      return unless ["bigint", "int"].include?(prop.type)

      value = prop.initial_value
      return unless value.is_a?(Integer)
      return if value.abs < STATE_BIGINT_MAGNITUDE_LIMIT

      raise ArgumentError,
            "Cannot compile state property '#{prop.name}' initialised to #{value}: " \
            "it does not fit the fixed 8-byte sign-magnitude state word (magnitude " \
            "must be < 2^63). Reduce the value, or make the property readonly if it " \
            "is a constant rather than state."
    end
    private_class_method :_check_state_bigint_magnitude

    # @param expr [Expression]
    # @return [String, Integer, Boolean, nil]
    def self._extract_literal_value(expr)
      return expr.value if expr.is_a?(BigIntLiteral)
      return expr.value if expr.is_a?(BoolLiteral)
      return expr.value if expr.is_a?(ByteStringLiteral)
      if expr.is_a?(UnaryExpr) && expr.op == "-"
        return -expr.operand.value if expr.operand.is_a?(BigIntLiteral)
      end
      # `toByteString('<hex>')` IS the ByteStringLiteral production (see
      # spec/grammar.md section 11 and the peer check in validator.rb). UNWRAP
      # it so `initial_value` holds the bare value, byte-identical to what the
      # bare `'<hex>'` spelling produces. Without this the validator would
      # accept the property and this method would return nil for it -- silently
      # DROPPING the default rather than storing a call node. Literal argument
      # only.
      return expr.args[0].value if Frontend.to_byte_string_literal?(expr)

      nil
    end
    private_class_method :_extract_literal_value

    # -------------------------------------------------------------------
    # Methods
    # -------------------------------------------------------------------

    # @param contract [ContractNode]
    # @return [Array<IR::ANFMethod>]
    def self._lower_methods(contract)
      result = []

      # Lower constructor
      ctor_ctx = LoweringContext.new(contract)
      ctor_ctx.lift_untrusted_inputs = true
      contract.constructor.params.each do |p|
        ctor_ctx.register_param_type(p.name, _type_node_to_string(p.type))
      end
      ctor_ctx.array_plan = ArrayLocals.plan(contract.constructor.body)
      ctor_ctx.lower_statements(contract.constructor.body)
      result << IR::ANFMethod.new(
        name: "constructor",
        params: _lower_params(contract.constructor.params),
        body: ctor_ctx.bindings,
        is_public: false
      )

      # Issue #109: readonly fields carrying a +/** @embedAlways */+ directive
      # must survive DCE into the locking script. A readonly field no method
      # references lowers to no +load_prop+, so no constructor slot is emitted
      # and the field's deploy-time bytes vanish. Inject a +load_prop+ + a
      # +@ref:+ alias (the exact shape +const _bind = this.field;+ produces)
      # into the first public method's body — the alias keeps the +load_prop+
      # alive through dead-binding DCE, and stack lowering threads the pushed
      # value through and cleans it up at method end. One slot in the deployed
      # script suffices; every spending branch shares it.
      embed_fields = contract.properties.select { |p| p.readonly && _embed_always?(p) }
      embed_injected = false

      # Lower each method
      contract.methods.each do |method|
        method_ctx = LoweringContext.new(contract)
        method_ctx.lift_untrusted_inputs = method.visibility != "public"

        # Issue #123: a non-default @sighash mode drives the OP_PUSH_TX binding
        # flag for any checkPreimage (auto-injected below, or a manual call) in
        # this method. Omitted for the default so the ANF (and pinned binding
        # blob) is unchanged.
        method_sighash = method.respond_to?(:sighash_type) ? method.sighash_type : nil
        if !method_sighash.nil? && method_sighash != SIGHASH_DEFAULT
          method_ctx.sighash_flag = method_sighash
        end
        # Ports #170: `@bindingVariant all` selects the compact binding for
        # every checkPreimage in this method (auto-injected or manual).
        method_ctx.binding_variant = "all" if method.respond_to?(:binding_variant) && method.binding_variant == "all"

        # Register the developer-declared param types scoped to this method
        # before lowering its body, so byte-type analysis sees only this
        # method's params (issue #34).
        method.params.each do |p|
          method_ctx.register_param_type(p.name, _type_node_to_string(p.type))
        end

        # Register the declared param NAMES so a bare identifier resolves to
        # load_param before falling through to load_prop (#130). Without this,
        # a param whose name collides with a mutable state property lowered to
        # the stale deserialized property value instead of the witness param.
        # Explicit this.x is unaffected: PropertyAccessExpr lowering checks
        # property? before param? (below), so a stored property still wins.
        method.params.each do |p|
          method_ctx.add_param(p.name)
          # N-016: a private helper's parameter is not part of any ABI, so one
          # that shadows a property is bound under the collision-proof local
          # name. (A PUBLIC parameter keeps its ABI name.) N-360: a public one
          # the body REASSIGNS is renamed too -- its rebinding is merged out of
          # an if by name, where a property result of the same name would
          # capture it. The ABI keeps the source name either way.
          if method_ctx.property?(p.name) &&
             (method.visibility == "private" || Frontend._statements_reassign(method.body, p.name))
            method_ctx.rename_private_param(p.name)
          end
        end

        if contract.parent_class == "StatefulSmartContract" && method.visibility == "public"
          # Determine if this method verifies hashOutputs (needs change output support).
          # Methods that use addOutput / addDataOutput or mutate state need hashOutputs
          # verification.
          has_data_output = _method_has_add_data_output(method, contract)
          needs_continuation = (
            _method_mutates_state(method, contract) ||
            _method_has_add_output(method, contract) ||
            has_data_output
          )
          # N-038: under a SIGHASH_SINGLE base BIP-143 commits hashOutputs to the
          # same-index output only, so the change output is not committed and the
          # method takes no _changePKH / _changeAmount.
          needs_change_output = needs_continuation &&
                                ((method_sighash.nil? ? SIGHASH_DEFAULT : method_sighash) & 0x1F) != 0x03

          # Register implicit parameters
          if needs_change_output
            method_ctx.add_param("_changePKH")
            method_ctx.add_param("_changeAmount")
            method_ctx.register_param_type("_changePKH", "Ripemd160")
            method_ctx.register_param_type("_changeAmount", "bigint")
          end
          # Single-output continuation needs _newAmount to allow changing the UTXO satoshis.
          # Methods that emit only data outputs (no addOutput) still run the
          # single-output continuation path for their state continuation, so
          # they also need _newAmount.
          needs_new_amount = (_method_mutates_state(method, contract) || has_data_output) &&
                             !_method_has_add_output(method, contract)
          if needs_new_amount
            method_ctx.add_param("_newAmount")
            method_ctx.register_param_type("_newAmount", "bigint")
          end
          method_ctx.add_param("txPreimage")
          method_ctx.register_param_type("txPreimage", "SigHashPreimage")

          # Issue #123: the declared per-method sighash mode (default ALL|FORKID).
          # Drives BOTH the OP_PUSH_TX binding flag (so the derived sig re-computes
          # the tx sighash under this mode) AND the runtime preimage-type assert.
          sighash_mode = method_sighash.nil? ? SIGHASH_DEFAULT : method_sighash
          is_default_sighash = sighash_mode == SIGHASH_DEFAULT

          # Inject checkPreimage(txPreimage) at the start
          preimage_ref = method_ctx.emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = "txPreimage" })
          check_result = method_ctx.emit(IR::ANFValue.new(kind: "check_preimage").tap do |v|
            v.preimage = preimage_ref
            # Omit for the default so the ANF (and pinned binding blob) is unchanged.
            v.sighash_flag = sighash_mode unless is_default_sighash
            v.binding_variant = method_ctx.binding_variant
          end)
          method_ctx.emit(_make_assert(check_result))

          # GAP-302 / #123: pin the sighash type to the declared mode. The
          # auto-injected covenant verifies a real tx preimage, but without this
          # check the spend could use a DIFFERENT sighash flag than declared that
          # zeroes out preimage fields the contract (or its continuation) relies
          # on (hashOutputs / hashPrevouts / hashSequence). The value defaults to
          # 0x41 (SIGHASH_ALL|FORKID) so existing contracts emit byte-identical ANF.
          sig_hash_preimage_ref = method_ctx.emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = "txPreimage" })
          sig_hash_type_ref = method_ctx.emit(_make_call("extractSigHashType", [sig_hash_preimage_ref]))
          expected_sig_hash_ref = method_ctx.emit(_make_load_const_int(sighash_mode))
          sig_hash_ok_ref = method_ctx.emit(IR::ANFValue.new(kind: "bin_op").tap do |v|
            v.op = "==="
            v.left = sig_hash_type_ref
            v.right = expected_sig_hash_ref
          end)
          method_ctx.emit(_make_assert(sig_hash_ok_ref))

          # Deserialize mutable state from the preimage's scriptCode
          has_state_prop = contract.properties.any? { |p| !p.readonly }
          if has_state_prop
            preimage_ref3 = method_ctx.emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = "txPreimage" })
            method_ctx.emit(IR::ANFValue.new(kind: "deserialize_state").tap { |v| v.preimage = preimage_ref3 })
          end

          # Issue #109: preserve @embedAlways fields at the first user-statement
          # position (after the checkPreimage/deserialize preamble), mirroring
          # where a `const _bind = this.field;` idiom would sit.
          if !embed_injected && embed_fields.any?
            _emit_embed_always_preservation(method_ctx, embed_fields)
            embed_injected = true
          end

          # Lower the developer's method body
          method_ctx.array_plan = ArrayLocals.plan(method.body)
          method_ctx.lower_statements(method.body)

          # Determine state continuation type.
          #
          # === Continuation-hash construction ===
          #
          # Outputs are concatenated in the following order before hashing
          # with hash256:
          #   1. state outputs  (addOutput / addRawOutput, via addOutputRef)
          #   2. data outputs   (addDataOutput, via addDataOutputRef)
          #   3. change output  (P2PKH to _changePKH, value = _changeAmount)
          #
          # For the "single-output" fast path (no addOutput, but state mutates
          # or a data output is emitted), the state output is computed on the
          # fly from (preimage, stateScript, _newAmount); data outputs are
          # inserted BETWEEN the single state output and the change output.
          add_output_refs = method_ctx.get_add_output_refs
          add_data_output_refs = method_ctx.get_add_data_output_refs
          if add_output_refs.any? || add_data_output_refs.any? || _method_mutates_state(method, contract)
            # F-024 (R14): the default single-output continuation carries the
            # spender-chosen +_newAmount+ into the new state UTXO. Without this
            # check a spender sets +_newAmount = 1+ and pays the rest of the
            # input value to their own change output -- the committed outputs
            # then match the covenant's hash exactly. Value may grow (a
            # deposit) but never shrink below the input amount. addOutput /
            # addRawOutput methods size their outputs explicitly and terminal
            # methods have no continuation. Mirrors 04-anf-lower.ts.
            if add_output_refs.empty?
              amount_preimage_ref = method_ctx.emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = "txPreimage" })
              input_amount_ref = method_ctx.emit(_make_call("extractAmount", [amount_preimage_ref]))
              new_amount_check_ref = method_ctx.emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = "_newAmount" })
              amount_ok_ref = method_ctx.emit(IR::ANFValue.new(kind: "bin_op").tap do |v|
                v.op = ">="
                v.left = new_amount_check_ref
                v.right = input_amount_ref
              end)
              method_ctx.emit(_make_assert(amount_ok_ref))
            end

            # Build the P2PKH change output for hashOutputs verification
            #
            # #116: the SDK's buildCallTransaction OMITS the change output when
            # change <= 0 (an exact-cover call) and passes _changeAmount = 0.
            # Gate the change segment on _changeAmount != 0 at runtime so the
            # hashed output set matches the SDK at the exact-zero boundary -- the
            # segment is the P2PKH change output when non-zero, and empty bytes
            # (cat with empty is a no-op) when zero, reproducing the omission.
            # For any change > 0 the hashed bytes are unchanged; only the emitted
            # script gains the guard.
            # N-038: under a SIGHASH_SINGLE base no change segment exists
            # (hashOutputs = hash256(output[inputIndex])).
            change_output_ref = nil
            if needs_change_output
              change_pkh_ref = method_ctx.emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = "_changePKH" })
              change_amount_ref = method_ctx.emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = "_changeAmount" })
              zero_ref = method_ctx.emit(_make_load_const_int(0))
              change_nonzero_ref = method_ctx.emit(IR::ANFValue.new(kind: "bin_op").tap do |v|
                v.op = "!=="
                v.left = change_amount_ref
                v.right = zero_ref
              end)
              change_then_ctx = method_ctx.sub_context
              change_then_ctx.emit(_make_call("buildChangeOutput", [change_pkh_ref, change_amount_ref]))
              method_ctx.sync_counter(change_then_ctx)
              change_else_ctx = method_ctx.sub_context
              change_else_ctx.emit(_make_load_const_string(""))
              method_ctx.sync_counter(change_else_ctx)
              change_output_ref = method_ctx.emit(IR::ANFValue.new(kind: "if").tap do |v|
                v.cond = change_nonzero_ref
                v.then = change_then_ctx.bindings
                v.else_ = change_else_ctx.bindings
              end)
            end
            cat_change = lambda do |acc|
              next acc if change_output_ref.nil?

              method_ctx.emit(_make_call("cat", [acc, change_output_ref]))
            end

            if add_output_refs.any?
              # Multi-output continuation: concat all state outputs, then all
              # data outputs, then change output, then hash.
              accumulated = add_output_refs[0]
              (1...add_output_refs.length).each do |i|
                accumulated = method_ctx.emit(_make_call("cat", [accumulated, add_output_refs[i]]))
              end
              add_data_output_refs.each do |data_ref|
                accumulated = method_ctx.emit(_make_call("cat", [accumulated, data_ref]))
              end
              accumulated = cat_change.call(accumulated)
              hash_ref = method_ctx.emit(_make_call("hash256", [accumulated]))
              preimage_ref2 = method_ctx.emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = "txPreimage" })
              output_hash_ref = method_ctx.emit(_make_call("extractOutputHash", [preimage_ref2]))
              eq_ref = method_ctx.emit(IR::ANFValue.new(kind: "bin_op").tap do |v|
                v.op = "==="
                v.left = hash_ref
                v.right = output_hash_ref
                v.result_type = "bytes"
              end)
              method_ctx.emit(_make_auto_injected_state_check_assert(eq_ref))
            else
              # Single-output continuation: build raw output bytes, then
              # splice in any declared data outputs, then concat with
              # change, then hash.
              # D25: a bound contract first records the spent outpoint in
              # its hidden last state field, so this continuation differs
              # from every other input's and no two inputs can share one
              # output list.
              if method_ctx.binds_outpoint?
                binding_ref = _emit_outpoint_binding(method_ctx)
                method_ctx.emit(_make_update_prop(ContinuationBinding::TWIN_BINDING_FIELD, binding_ref))
              end
              state_script_ref = method_ctx.emit(IR::ANFValue.new(kind: "get_state_script"))
              preimage_ref2 = method_ctx.emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = "txPreimage" })
              new_amount_ref = method_ctx.emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = "_newAmount" })
              contract_output_ref = method_ctx.emit(_make_call("computeStateOutput", [preimage_ref2, state_script_ref, new_amount_ref]))
              accumulated = contract_output_ref
              add_data_output_refs.each do |data_ref|
                accumulated = method_ctx.emit(_make_call("cat", [accumulated, data_ref]))
              end
              all_outputs = cat_change.call(accumulated)
              hash_ref = method_ctx.emit(_make_call("hash256", [all_outputs]))
              preimage_ref4 = method_ctx.emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = "txPreimage" })
              output_hash_ref = method_ctx.emit(_make_call("extractOutputHash", [preimage_ref4]))
              eq_ref = method_ctx.emit(IR::ANFValue.new(kind: "bin_op").tap do |v|
                v.op = "==="
                v.left = hash_ref
                v.right = output_hash_ref
                v.result_type = "bytes"
              end)
              method_ctx.emit(_make_auto_injected_state_check_assert(eq_ref))
            end
          end

          # Build augmented params list for ABI (filter out StatefulContext params)
          augmented_params = _lower_params(
            method.params.reject { |p| _is_stateful_context_param(p) }
          )
          augmented_params.each { |ap| ap.name = method_ctx.param_slot(ap.name) }
          if needs_change_output
            augmented_params << IR::ANFParam.new(name: "_changePKH", type: "Ripemd160")
            augmented_params << IR::ANFParam.new(name: "_changeAmount", type: "bigint")
          end
          if needs_new_amount
            augmented_params << IR::ANFParam.new(name: "_newAmount", type: "bigint")
          end
          augmented_params << IR::ANFParam.new(name: "txPreimage", type: "SigHashPreimage")

          # Intent sub-covenant intrinsic auto-injected witness params
          # (BSVM Phase 13). Appended AFTER txPreimage so unlocking scripts
          # push them adjacent to the preimage anchor. Mirrors Go ordering.
          method_ctx.method_scope.auto_injected_params.each do |p|
            augmented_params << p
          end

          result << IR::ANFMethod.new(
            name: method.name,
            params: augmented_params,
            body: method_ctx.bindings,
            is_public: true,
            sighash_type: method_sighash
          )
        else
          # Issue #109: stateless public methods (and stateless contracts'
          # spending entry points) are lowered here — inject @embedAlways
          # preservation into the first PUBLIC one before its body.
          if !embed_injected && embed_fields.any? && method.visibility == "public"
            _emit_embed_always_preservation(method_ctx, embed_fields)
            embed_injected = true
          end
          method_ctx.array_plan = ArrayLocals.plan(method.body)
          method_ctx.lower_statements(method.body)
          augmented = _lower_params(
            method.params.reject { |p| _is_stateful_context_param(p) }
          )
          augmented.each { |ap| ap.name = method_ctx.param_slot(ap.name) }
          # Private methods can also call the intent intrinsics; capture
          # their auto-injected witness params so a public method that
          # inlines this private picks them up via the shared methodScope.
          # The non-inlined ABI is still informative for callees.
          method_ctx.method_scope.auto_injected_params.each do |p|
            augmented << p
          end
          result << IR::ANFMethod.new(
            name: method.name,
            params: augmented,
            body: method_ctx.bindings,
            is_public: method.visibility == "public",
            sighash_type: method_sighash
          )
        end
      end

      result
    end
    private_class_method :_lower_methods

    # D25: +sha256(extractOutpoint(txPreimage))+, the value a bound contract
    # stores in its hidden last state field in every continuation it makes
    # (mirrors +emitOutpointBinding+ in stateful-scaffold.ts). Returns the
    # hash's binding name.
    def self._emit_outpoint_binding(ctx)
      preimage_ref = ctx.emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = "txPreimage" })
      outpoint_ref = ctx.emit(_make_call("extractOutpoint", [preimage_ref]))
      ctx.emit(_make_call("sha256", [outpoint_ref]))
    end

    # True when a property carries the +/** @embedAlways */+ directive (#109).
    # PropertyNode gained the +embed_always+ field with the directive; guard
    # +respond_to?+ so ANF lowering still works on AST nodes from formats /
    # code paths that predate the field.
    def self._embed_always?(prop)
      prop.respond_to?(:embed_always) && prop.embed_always == true
    end
    private_class_method :_embed_always?

    # Issue #109: emit the DCE-surviving preservation +load_prop+ for each
    # +@embedAlways+ readonly field into the given (public) method context.
    #
    # The injected +load_prop+ carries +preserve = true+, so has_side_effect? in
    # dce.rb keeps it even though nothing references it; stack lowering then
    # emits the field's constructor-slot placeholder and NIPs the unused value
    # off the stack at method end. The field's bytes therefore remain in the
    # deployed locking script for downstream recovery.
    #
    # This used to emit an alias pair instead -- the +load_prop+ plus a
    # +load_const("@ref:<t>")+ whose only job was to make the +load_prop+ look
    # referenced. That survives ONE DCE sweep but not the fixed-point loop in
    # dce.rb: sweep 1 drops the now-unreferenced alias, sweep 2 then drops the
    # +load_prop+ it was protecting, and both halves vanish. Marking the node
    # itself does not depend on a referencing binding surviving. Mirrors the Zig
    # reference (compilers/zig/src/passes/anf_lower.zig).
    def self._emit_embed_always_preservation(ctx, fields)
      fields.each do |field|
        ctx.emit(IR::ANFValue.new(kind: "load_prop").tap do |v|
          v.name = field.name
          v.preserve = true
        end)
      end
    end
    private_class_method :_emit_embed_always_preservation

    # Check if a parameter is a StatefulContext parameter (should be filtered from ANF).
    def self._is_stateful_context_param(param)
      param.type.is_a?(Frontend::CustomType) && param.type.name == "StatefulContext"
    end
    private_class_method :_is_stateful_context_param

    # N-016: suffix of the binding name of a local that shadows a property.
    SHADOW_LOCAL_SUFFIX = "@local"

    # @param params [Array<ParamNode>]
    # @return [Array<IR::ANFParam>]
    def self._lower_params(params)
      params.map do |p|
        IR::ANFParam.new(name: p.name, type: _type_node_to_string(p.type))
      end
    end
    private_class_method :_lower_params

    # -------------------------------------------------------------------
    # Lowering context
    # -------------------------------------------------------------------

    # Per-method bookkeeping shared between a LoweringContext and all its
    # sub-contexts (if/else branches, ternaries). The ABI-augmentation pass
    # in _lower_methods reads auto_injected_params after the method body is
    # lowered to append witness params to the final ABI. Mirrors the Go
    # reference compiler's methodScopeT struct.
    class MethodScope
      attr_reader :auto_injected_params

      def initialize
        @auto_injected_params = []
        @auto_injected_set = {}
        # N-046 / N-047: the last `<name>@<n>` suffix handed out in this
        # method, shared by every sub-context and inlined helper body.
        @shadow_seq = 0
        # F-0167: the binding names declared by each inlined helper body being
        # lowered (innermost last), and every binding name an inlined body that
        # has already been left declared in this method. A helper that ends on a
        # named local hands the caller that local's NAME as the call's value, and
        # the helper's scope is gone by the time a second inline in the same
        # expression declares the same name, so `this.h(a) + this.h(b)` read the
        # second binding twice. A declaration in an inlined body is therefore
        # renamed when a FINISHED inlined body already bound its name. A body's
        # names join the set only when the body is left, so sibling scopes inside
        # one body keep their names, and a helper inlined once keeps its IR.
        @inlined_bodies = []
        @inlined_binding_names = {}
      end

      attr_reader :inlined_bodies, :inlined_binding_names

      # N-046: a method-unique `<name>@<n>` binding name.
      def next_shadow_name(name)
        @shadow_seq += 1
        "#{name}@#{@shadow_seq}"
      end

      # Idempotent: second call with the same name is a no-op.
      def record_auto_injected_param(name, type)
        return if @auto_injected_set[name]
        @auto_injected_set[name] = true
        @auto_injected_params << IR::ANFParam.new(name: name, type: type)
      end
    end

    # Manages temp variable generation and binding emission.
    #
    # Mirrors the Go lowerCtx struct exactly.
    class LoweringContext
      # @return [Array<IR::ANFBinding>]
      attr_reader :bindings

      # F-0169: this context lowers a method that is not public (a private
      # helper that stays a method_call, or the constructor). Its parameters
      # and the properties it reads hold whatever its caller passed or stored,
      # so the lift trusts none of them (see _lift_seed_written).
      attr_accessor :lift_untrusted_inputs

      # @return [IR::SourceLocation, nil]
      attr_accessor :current_source_loc

      def initialize(contract)
        @bindings = []
        @lift_untrusted_inputs = false
        @counter = 0
        @contract = contract
        @local_names = Set.new
        @param_names = Set.new
        # Method-scoped parameter types: name => type string. Populated once
        # per method/constructor before its body is lowered, and shared into
        # if/else sub-contexts. The byte-type analysis reads ONLY this hash so
        # a local in one method never matches a same-named param of a DIFFERENT
        # method. Mirrors the per-method scoping of the TS reference compiler.
        @param_types = {}
        @add_output_refs = []
        @add_data_output_refs = []
        @local_aliases = {}
        # N-016: private-helper params renamed because they shadow a property,
        # and loop variables in scope whose name is a property's.
        @renamed_private_params = {}
        @shadowing_loop_vars = Set.new
        # N-046 / N-047: source name -> binding name of a declaration that
        # reused a name already bound in an enclosing scope (an outer local, a
        # parameter, a loop variable, or, inside an inlined helper, a caller
        # local). Copied by value into sub-contexts, so the rename ends with the
        # declaring block.
        @scope_renames = {}
        # Method name => properties it writes; see +props_written_by+.
        @props_written_by = {}
        # N-046: source names of the loop variables in scope.
        @loop_vars = Set.new
        # How the array locals of the body being lowered are bound (see
        # array_locals.rb).
        @array_plan = ArrayLocals.empty_plan
        # Array locals bound element by element: binding name => element count.
        @scalar_arrays = {}
        # The other array locals in scope, by binding name. They have no stack
        # slot.
        @slotless_arrays = Set.new
        @current_source_loc = nil
        # Param substitution stack used when inlining a private method's body
        # directly into this context. Mirrors TS / Go reference compilers'
        # paramAliasStack — see _inline_private_method_call below for usage.
        @param_alias_stack = {}
        # Intent sub-covenant intrinsic bookkeeping (BSVM Phase 13). Shared
        # with sub-contexts (if/else branches) so witness-param registrations
        # inside a branch surface at the parent method's ABI. Mirrors the
        # Go reference compiler's methodScopeT.
        @method_scope = MethodScope.new
        # Issue #123: non-default @sighash flag for this method (nil = default).
        @sighash_flag = nil
        # Ports #170: the method's non-default @bindingVariant ("all"), or nil.
        @binding_variant = nil
        # True in every context produced by +sub_context+ -- inside an if arm, a
        # loop body, or an inlined helper's block -- and false only in the
        # context a method's own body is lowered into.
        @nested = false
        # R-072: see the +did_emit_hash_outputs_check+ accessor below.
        @did_emit_hash_outputs_check = false
        # N-202: see the +enclosing_loop_count+ accessor below.
        @enclosing_loop_count = 1
      end

      # @return [MethodScope] shared per-method bookkeeping for intent intrinsics
      attr_reader :method_scope

      # Issue #123: the declared non-default +@sighash+ flag for the method being
      # lowered, so a MANUAL +checkPreimage(pre)+ call binds under the same mode
      # as the method's declared sighash. nil = default ALL|FORKID.
      attr_accessor :sighash_flag

      # Ports #170: the method's non-default +@bindingVariant+ ("all"), or nil
      # for the default lowS. Inherited by sub-contexts like +sighash_flag+.
      attr_accessor :binding_variant

      # True in every context produced by +sub_context+. +_lift_branch_update_props+
      # walks method.body and does NOT recurse, so an +if+ its recogniser accepts
      # is only actually REWRITTEN at method top level.
      attr_accessor :nested

      # How the array locals of the body being lowered are bound (ArrayLocals).
      attr_accessor :array_plan

      # R-072. +requireOutputP2PKH+ emits its
      # +hash256(_serialisedOutputs) === extractOutputHash(txPreimage)+
      # commitment at most once per CONTROL-FLOW PATH, so this lives on the
      # context and deliberately NOT on +method_scope+ (which is shared by
      # reference).
      #
      # +sub_context+ copies the parent's value in, because a commitment on a
      # dominating path really has been established by the time the nested block
      # runs; the copy means writes inside the block stay there, so an +if+'s two
      # arms cannot latch the flag for each other. Exactly one arm executes on
      # chain, and the arm-local per-output assertion only compares a substring
      # of the spender-supplied +_serialisedOutputs+ witness: an arm without its
      # own commitment constrains nothing about the transaction's real outputs,
      # and the bond it claims to enforce can be satisfied with invented bytes.
      attr_accessor :did_emit_hash_outputs_check

      # N-202: the product of the counts of every for-loop enclosing the block
      # this context lowers (1 at method top level). Copied unchanged into if /
      # ternary arms; a loop body gets +enclosing * count+. The per-loop
      # MAX_LOOP_COUNT check bounds one loop; this bounds the unrolled work
      # along a nesting path, the rule the --ir loader applies (F-283).
      attr_accessor :enclosing_loop_count

      # Push an alias for a parameter name, used while inlining the body of
      # a private method into this context: identifier references to that
      # param resolve to the caller's arg ref instead of emitting load_param.
      def push_param_alias(name, alias_ref)
        (@param_alias_stack[name] ||= []) << alias_ref
      end

      def pop_param_alias(name)
        stack = @param_alias_stack[name]
        return if stack.nil? || stack.empty?
        stack.pop
        @param_alias_stack.delete(name) if stack.empty?
      end

      def get_param_alias(name)
        stack = @param_alias_stack[name]
        return nil if stack.nil? || stack.empty?
        stack.last
      end

      # Look up a private method by name; returns the MethodNode or nil.
      def get_private_method(name)
        @contract.methods.find do |m|
          m.name == name && m.name != "constructor" && m.visibility != "public"
        end
      end

      # The properties a call to +name+ writes, in contract declaration order.
      # @return [Array<String>]
      def props_written_by(name)
        @props_written_by[name] ||= Frontend._props_written_by(get_private_method(name), @contract)
      end

      # Refuse a call to a private method whose argument count does not match
      # that method's parameter count.
      #
      # R-189: typecheck resolves a BARE-IDENTIFIER call against the builtin
      # table first, while ANF lowering resolves it against the contract's
      # private methods first. A private method that shadows a builtin name
      # with a different arity -- `private min(a, b, c)` called as `min(x, y)`
      # -- therefore passes the arity check for `min` the BUILTIN and then
      # lowers as `min` the METHOD. Nothing forbids the shadowing.
      #
      # Downstream, params and args were zipped pairwise up to the shorter of
      # the two, so the surplus was dropped on the floor: the extra argument
      # was evaluated and discarded, or the unbound parameter compiled to a
      # dangling reference. When the unbound parameter happened to be UNUSED
      # the contract compiled clean -- an arity mismatch silently accepted.
      # When it was used, it surfaced two passes later as "method parameter
      # 'c' is not on the stack", naming a pass the author never wrote in.
      #
      # Refused here, where both counts are known, on every call form
      # (`m(x)`, `this.m(x)`, member `this.m(x)`) and for both the inlined and
      # the method_call lowering path.
      def check_private_call_arity(name, arg_refs)
        method = get_private_method(name)
        return if method.nil?
        return if method.params.size == arg_refs.size

        raise ArgumentError,
              "private method '#{name}' expects #{method.params.size} " \
              "argument(s), got #{arg_refs.size}."
      end

      # Whether a call to `name` should be ANF-inlined rather than emitted as
      # a method_call. True iff `name` is a private method that (transitively)
      # emits state outputs (addOutput / addRawOutput) or data outputs
      # (addDataOutput). Those refs MUST appear in the caller's binding stream
      # so they participate in the continuation hash; without ANF-level
      # inlining they would live in a sibling ANF method and the public
      # method's continuation hash would miss them.
      #
      # Mutation-only private helpers (no output intrinsics) are intentionally
      # NOT inlined — state mutation flows through state continuity.
      def should_inline_private?(name)
        m = get_private_method(name)
        return false if m.nil?
        # N-070: a helper that calls requireOutputP2PKH is inlined too, so the
        # _serialisedOutputs witness lands on the public method. N-315: the
        # same for extractPrevOutputScript and _prevOutScript_<i>.
        RunarCompiler::Frontend.send(:_method_has_add_output, m, @contract) ||
          RunarCompiler::Frontend.send(:_method_has_add_data_output, m, @contract) ||
          RunarCompiler::Frontend.send(:_method_calls_require_output_p2pkh, m, @contract, false) ||
          RunarCompiler::Frontend.send(:_method_calls_extract_prev_output_script, m, @contract)
      end

      # Inline a private method's body directly into this context. Mirrors
      # TS/Go/Rust/Python reference compilers' inlinePrivateMethodCall.
      def inline_private_method_call(method_name, arg_refs)
        method = get_private_method(method_name)
        if method.nil?
          this_ref = emit(Frontend._make_load_const_string("@this"))
          return emit(IR::ANFValue.new(kind: "method_call").tap do |v|
            v.object = this_ref
            v.method = method_name
            v.args = arg_refs
          end)
        end

        # N-362: a parameter the body reassigns is not aliased -- a write cannot
        # rebind an alias, so the helper read the caller's argument after it and
        # the write landed on the caller's same-named variable. It is bound as a
        # local of the helper below.
        aliased_params = []
        reassigned = []
        n = [method.params.size, arg_refs.size].min
        n.times do |i|
          param_name = method.params[i].name
          if Frontend._statements_reassign(method.body, param_name)
            reassigned << i
            next
          end
          push_param_alias(param_name, arg_refs[i])
          aliased_params << param_name
        end

        # N-047: the helper body is its own lexical scope. Its locals are
        # declared against the caller's (a collision is alpha-renamed by
        # declare_local) and go out of scope when it returns.
        caller_scope = enter_inlined_scope
        # N-362: `let <param> = <arg>` for each reassigned parameter (spec 6.3).
        reassigned.each do |i|
          param = method.params[i]
          binding_name = declare_local(param.name)
          add_local(binding_name)
          emit_named(binding_name, Frontend._make_load_const_string("@ref:#{arg_refs[i]}"))
        end
        start_index = @bindings.size
        @array_plan = ArrayLocals.plan(method.body, reassigned.map { |i| method.params[i].name })
        lower_statements(method.body)
        leave_inlined_scope(caller_scope)
        end_index = @bindings.size

        aliased_params.reverse_each { |p| pop_param_alias(p) }

        return @bindings[end_index - 1].name if end_index > start_index

        # R-290: the body emitted nothing, so there is no value for the caller
        # to reference.
        #
        # Refuse it. The alternative is what was here before: a `load_const "@void"`
        # sentinel that no tier's stack lowering recognises (unlike `@this`, which IS
        # special-cased). It survived pass 4 and died in pass 6's hex decoder —
        # "invalid byte: U+0040 '@'" in Go, "invalid hex string length: 5" in Rust —
        # messages that name neither the method nor the problem, and that only fire
        # because the string happens to be odd-length and non-hex. An even-length
        # sentinel would decode to zeros in the Rust decoder's
        # `from_str_radix(..).unwrap_or(0)` and reach the script.
        #
        # Reachable from source that parses, validates and type-checks: declare a public
        # method BEFORE two same-named privates. The side-effect summary resolves the
        # name through a last-wins map and caches the OUTPUT-EMITTING one, so
        # `shouldInlinePrivate` says yes; `getPrivateMethod` returns the FIRST match,
        # whose body is empty. Measured pre-fix: `--emit-ir` exit 0 with `@void` in the
        # IR, `--hex` exit 1 with the hex-decoder message.
        raise ArgumentError,
              "private method '#{method_name}' was inlined but produced no " \
              "bindings, so the call site has no value to reference."
      end

      # Generate a fresh temp name.
      # @return [String]
      def fresh_temp
        name = "t#{@counter}"
        @counter += 1
        name
      end

      # Emit a binding and return its name.
      # @param value [IR::ANFValue]
      # @return [String]
      def emit(value)
        name = fresh_temp
        binding = IR::ANFBinding.new(name: name, value: value)
        binding.source_loc = @current_source_loc if @current_source_loc
        @bindings << binding
        name
      end

      # Emit a binding with a specific name.
      # @param name [String]
      # @param value [IR::ANFValue]
      def emit_named(name, value)
        binding = IR::ANFBinding.new(name: name, value: value)
        binding.source_loc = @current_source_loc if @current_source_loc
        @bindings << binding
      end

      # Register a local variable name.
      def add_local(name)
        @local_names.add(name)
      end

      # @return [Boolean]
      def local?(name)
        @local_names.include?(name)
      end

      # Register a parameter name.
      def add_param(name)
        @param_names.add(name)
      end

      # Register the type of a parameter scoped to the current method/constructor.
      # Read back by get_param_type for byte-type analysis.
      def register_param_type(name, type)
        @param_types[name] = type
      end

      # @return [Boolean]
      def param?(name)
        @param_names.include?(name)
      end

      # Set an alias for a local variable (used when if-statement branches
      # reassign the same local).
      def set_local_alias(local_name, binding_name)
        @local_aliases[local_name] = binding_name
      end

      # @return [String]
      def get_local_alias(local_name)
        @local_aliases.fetch(local_name, "")
      end

      # D25: the contract carries the hidden spent-outpoint field.
      def binds_outpoint?
        @contract.properties.any? { |p| p.name == ContinuationBinding::TWIN_BINDING_FIELD }
      end

      # Track an add_output reference.
      def add_output_ref(ref)
        @add_output_refs << ref
      end

      # @return [Array<String>]
      def get_add_output_refs
        @add_output_refs
      end

      # Track an addDataOutput reference -- distinct from state outputs.
      # Data outputs are included in the continuation hash AFTER state
      # outputs and BEFORE the change output.
      def add_data_output_ref(ref)
        @add_data_output_refs << ref
      end

      # @return [Array<String>]
      def get_add_data_output_refs
        @add_data_output_refs
      end

      # Flatten addOutput args: if the second arg is an array literal,
      # expand its elements inline (e.g., [satoshis, [a, b, c]] -> [satoshis, a, b, c]).
      def _flatten_add_output_args(args)
        if args.length == 2 && args[1].is_a?(ArrayLiteralExpr)
          [args[0], *args[1].elements]
        else
          args
        end
      end

      # @return [Boolean]
      def property?(name)
        @contract.properties.any? { |p| p.name == name }
      end

      # N-016: the ANF binding name for a source-level local (or loop variable,
      # or private-helper parameter) called +name+. Binding names and property
      # names share one namespace downstream -- stack lowering resolves
      # load_prop / update_prop / the state continuation / an if's results by
      # name -- so a local bound as `x` next to a property `x` made `this.x`
      # read the local. A property-named local is bound under `<name>@local`
      # (`@` is in no surface's identifiers, so it cannot collide with a
      # property, another local or a temp); every other name is unchanged,
      # keeping non-shadowing ANF byte-identical.
      # @return [String]
      def local_name(name)
        renamed = @scope_renames[name]
        return renamed unless renamed.nil?
        property?(name) ? "#{name}#{Frontend::SHADOW_LOCAL_SUFFIX}" : name
      end

      # N-046: the renamed binding of +name+ in this scope, or nil.
      def scope_rename(name)
        @scope_renames[name]
      end

      # N-046 / N-047: the binding name of a block-scoped declaration of +name+.
      # A declaration that reuses a name already bound in an enclosing scope (an
      # outer local, a parameter, a loop variable, an inlined helper's
      # parameter) is bound under the fresh `<name>@<n>` and recorded in this
      # scope, so it can never be mistaken for a reassignment of the outer
      # binding (if-arm reconciliation matches arm bindings to outer locals BY
      # NAME). A declaration that collides with nothing keeps local_name(name),
      # which keeps non-shadowing ANF byte-identical.
      # @return [String]
      def declare_local(name)
        in_scope = @scope_renames.key?(name) ||
                   local?(local_name(name)) ||
                   param?(name) ||
                   !get_param_alias(name).nil? ||
                   @loop_vars.include?(name) ||
                   # F-0167: taken by an earlier inlined helper body in this method.
                   (!@method_scope.inlined_bodies.empty? &&
                    @method_scope.inlined_binding_names.key?(local_name(name)))
        if in_scope
          binding = @method_scope.next_shadow_name(name)
          @scope_renames[name] = binding
        else
          binding = local_name(name)
        end
        @method_scope.inlined_bodies.last[binding] = true unless @method_scope.inlined_bodies.empty?
        binding
      end

      # N-046: register a loop variable (source name) as in scope.
      def add_loop_var(name)
        @loop_vars.add(name)
      end

      # N-047: an inlined private helper's body is its own lexical scope: none
      # of the caller's renames apply inside it, and none of its locals outlive
      # it. Returns the state leave_inlined_scope restores.
      # F-0622: that state includes the location of the caller's statement.
      def enter_inlined_scope
        saved = [@scope_renames, @local_names.dup, @local_aliases.dup, @loop_vars.dup,
                 @array_plan, @scalar_arrays, @slotless_arrays, @current_source_loc]
        @scope_renames = {}
        @scalar_arrays = {}
        @slotless_arrays = Set.new
        @method_scope.inlined_bodies << {}
        saved
      end

      def leave_inlined_scope(saved)
        @method_scope.inlined_binding_names.merge!(@method_scope.inlined_bodies.pop)
        @scope_renames, @local_names, @local_aliases, @loop_vars,
          @array_plan, @scalar_arrays, @slotless_arrays, @current_source_loc = saved
      end

      # N-016: the binding a write to the bare identifier +name+ rebinds -- the
      # local's (possibly renamed) binding when a local of that name is in
      # scope, otherwise the name itself, exactly as before.
      # @return [String]
      def local_target(name)
        local = local_name(name)
        return local if local?(local)

        # N-360: a renamed parameter is read from its slot, so it is rebound there.
        param?(name) ? param_slot(name) : name
      end

      # F-0170: whether reading +name+ lowers to the bare binding name a
      # ++/-- of it rebinds.
      # @return [Boolean]
      def _bare_local_read?(name)
        renamed = @scope_renames[name]
        if !renamed.nil?
          local = renamed
        elsif !get_param_alias(name).nil? || param?(name)
          return false
        else
          local = local_name(name)
        end
        local?(local) && get_local_alias(local).empty? && local == local_target(name)
      end

      # F-0170: a bare read of a local is the local's own binding NAME, and it
      # is consumed only when its parent operation is emitted, after every
      # later sibling has been lowered. A later sibling that ++/--es the same
      # local rebinds that name first, so the earlier read would see the new
      # value (`x + x++`, `x += x++`, `x === x++`, `max(x, x++)`, `x + ++x`).
      # Such an expression is refused, the same in every tier. A read AFTER the
      # update in evaluation order (`x++ + x`) is correct and is not affected;
      # neither is a read through a fresh temp (a parameter, a property, an
      # if-merged alias).
      def _refuse_read_before_increment(operands)
        (0...(operands.length - 1)).each do |i|
          e = operands[i]
          next unless e.is_a?(Identifier) && _bare_local_read?(e.name)

          operands[(i + 1)..].each do |later|
            raise Frontend._read_before_increment_diagnostic(e.name) if Frontend._expression_reassigns(later, e.name)
          end
        end
      end

      # N-360: whether +name+ is the load_param slot of one of this method's
      # parameters.
      # @return [Boolean]
      def param_slot?(name)
        @param_names.any? { |p| param_slot(p) == name }
      end

      # N-016: record a private helper's parameter that shadows a property.
      def rename_private_param(name)
        @renamed_private_params[name] = local_name(name)
      end

      # N-016: the load_param name a source parameter resolves to.
      # @return [String]
      def param_slot(name)
        @renamed_private_params.fetch(name, name)
      end

      # N-016: register a loop variable that shadows a property in this scope.
      def add_shadowing_loop_var(name)
        @shadowing_loop_vars.add(name)
      end

      # Whether `name` is a private (non-public) method on the contract.
      # Used to route bare-identifier calls through the method_call inlining
      # path so Move's free-function helpers match TypeScript's `this.foo()`.
      # @return [Boolean]
      def _is_private_method(name)
        @contract.methods.any? do |m|
          m.name == name && m.name != "constructor" && m.visibility != "public"
        end
      end

      # Look up a parameter type by name. METHOD-SCOPED: only the current
      # method's (or constructor's) parameters are visible, so a local named
      # `x` in one method never matches a same-named param of a DIFFERENT
      # method. Populated via register_param_type before the body is lowered.
      # @return [String, nil]
      def get_param_type(name)
        @param_types[name]
      end

      # Create a sub-context for nested blocks (if/else, loops).
      #
      # The counter continues from the parent. Local names and param names
      # are shared (copied).
      # @return [LoweringContext]
      def sub_context
        sub = LoweringContext.new(@contract)
        sub.instance_variable_set(:@counter, @counter)
        sub.instance_variable_set(:@local_names, @local_names.dup)
        sub.instance_variable_set(:@param_names, @param_names.dup)
        sub.instance_variable_set(:@param_types, @param_types.dup)
        sub.instance_variable_set(:@local_aliases, @local_aliases.dup)
        sub.instance_variable_set(:@renamed_private_params, @renamed_private_params.dup)
        sub.instance_variable_set(:@shadowing_loop_vars, @shadowing_loop_vars.dup)
        # N-046: the block inherits the enclosing renames and loop variables by
        # value, so a rename made inside it ends with it.
        sub.instance_variable_set(:@scope_renames, @scope_renames.dup)
        sub.instance_variable_set(:@loop_vars, @loop_vars.dup)
        sub.array_plan = @array_plan
        sub.instance_variable_set(:@scalar_arrays, @scalar_arrays.dup)
        sub.instance_variable_set(:@slotless_arrays, @slotless_arrays.dup)
        # Deep-copy the inlined-param alias stack. +_inline_private_method_call+
        # pushes the caller's argument refs onto the CURRENT context before
        # lowering the private body; without this, an if arm / loop body /
        # ternary arm inside that body lowers with no aliases and falls through
        # to +load_param+ naming the PRIVATE's own parameter -- which resolves to
        # the CALLER's same-named parameter instead of the argument that was
        # passed in. spec/semantics.md 6.3 makes inlining substitution, so the
        # helper form and the hand-inlined form must compile to the same script.
        # Copied (not shared) because push/pop inside the nested block are
        # balanced there and must not disturb the parent's frames.
        sub.instance_variable_set(
          :@param_alias_stack,
          @param_alias_stack.each_with_object({}) { |(k, v), h| h[k] = v.dup }
        )
        # Share the per-method intent-intrinsic bookkeeping so witness-param
        # registrations propagate up from if/else branches. Mirrors Go
        # subContext.methodScope sharing.
        sub.instance_variable_set(:@method_scope, @method_scope)
        sub.instance_variable_set(:@props_written_by, @props_written_by)
        # R-072: the hashOutputs commitment flag is inherited by VALUE -- a
        # parent commitment dominates this block, but one emitted inside it must
        # not flow back out to a sibling arm.
        sub.did_emit_hash_outputs_check = @did_emit_hash_outputs_check
        # Propagate the method's declared @sighash flag (issue #123) so a manual
        # checkPreimage inside an if/else branch binds under the same mode.
        sub.sighash_flag = @sighash_flag
        sub.binding_variant = @binding_variant
        # N-202: if / ternary arms inherit the enclosing loop product.
        sub.enclosing_loop_count = @enclosing_loop_count
        # _lift_branch_update_props walks method.body and does NOT recurse, so
        # an +if+ its recogniser accepts is only actually REWRITTEN at method
        # top level. lower_if_statement needs the same distinction before it
        # defers to that pass.
        sub.nested = true
        sub
      end

      # Sync the temp counter from a sub-context back to the parent.
      def sync_counter(sub)
        sub_counter = sub.instance_variable_get(:@counter)
        @counter = sub_counter if sub_counter > @counter
      end

      # -----------------------------------------------------------------
      # Statement lowering
      # -----------------------------------------------------------------

      # @param stmts [Array<Statement>]
      # Lower a statement block, threading down the set of identifiers the
      # enclosing blocks still read after this block ends. Only the
      # block-forming statements (if / for) consume it; see
      # +Frontend._reads_after_statement+.
      def lower_statements(stmts, reads_after_block = Set.new)
        stmts.each_with_index do |stmt, i|
          # Early-return nesting: when an if-statement's then-block ends with a
          # return and there is no else-branch, the remaining statements after the
          # if logically belong in the else-branch.
          if stmt.is_a?(IfStmt) &&
             (stmt.else_.nil? || stmt.else_.empty?) &&
             i + 1 < stmts.length &&
             Frontend._branch_ends_with_return(stmt.then)
            remaining = stmts[(i + 1)..]
            modified_if = IfStmt.new(
              condition: stmt.condition,
              then: stmt.then,
              else_: remaining,
              source_location: stmt.source_location
            )
            lower_statement(modified_if, reads_after_block)
            return
          end
          # Only the block-forming statements need to know what the code after
          # them still reads; computing it for every statement would be
          # quadratic for no benefit.
          reads_after =
            if stmt.is_a?(IfStmt) || stmt.is_a?(ForStmt)
              Frontend._reads_after_statement(stmts, i, reads_after_block)
            else
              Set.new
            end
          lower_statement(stmt, reads_after)
        end
      end

      # @param stmt [Statement]
      def lower_statement(stmt, reads_after = Set.new)
        # Propagate source location to emitted ANF bindings
        stmt_loc = stmt.respond_to?(:source_location) ? stmt.source_location : nil
        if stmt_loc
          @current_source_loc = IR::SourceLocation.new(
            file: stmt_loc.file,
            line: stmt_loc.line,
            column: stmt_loc.column
          )
        end

        case stmt
        when VariableDeclStmt
          _lower_variable_decl(stmt)
        when AssignmentStmt
          _lower_assignment(stmt)
        when IfStmt
          _lower_if_statement(stmt, reads_after)
        when ForStmt
          _lower_for_statement(stmt, reads_after)
        when ExpressionStmt
          # F-0170: a statement `x++;` has no value, so it never needs the
          # old-value copy a postfix expression makes.
          case stmt.expr
          when IncrementExpr
            _lower_increment_expr(stmt.expr, true)
          when DecrementExpr
            _lower_decrement_expr(stmt.expr, true)
          else
            lower_expr_to_ref(stmt.expr)
          end
        when ReturnStmt
          if stmt.value
            ref = lower_expr_to_ref(stmt.value)
            # If the returned ref is not the name of the last emitted binding,
            # emit an explicit load so the return value is the last (top-of-stack)
            # binding.
            # F-0131: an empty context (an arm whose only statement is `return r`, r an outer local) needs the load too, or the arm carries no value.
            if @bindings.empty? || @bindings.last.name != ref
              emit(Frontend._make_load_const_string("@ref:#{ref}"))
            end
          end
        else
          # F-0529: a statement kind this pass does not know used to vanish.
          raise ArgumentError, "ANF lowering: cannot lower a statement of type #{stmt.class}"
        end

        @current_source_loc = nil
      end

      # -----------------------------------------------------------------
      # Expression lowering (the core ANF conversion)
      # -----------------------------------------------------------------

      # @param expr [Expression]
      # @return [String] the binding name
      def lower_expr_to_ref(expr)
        case expr
        when BigIntLiteral
          emit(Frontend._make_load_const_int(expr.value))
        when BoolLiteral
          emit(Frontend._make_load_const_bool(expr.value))
        when ByteStringLiteral
          emit(Frontend._make_load_const_string(expr.value))
        when Identifier
          _lower_identifier(expr)
        when PropertyAccessExpr
          # Explicit this.x: a real contract property always wins, even when a
          # method param shares the name (#130). Now that declared params are
          # registered, the param? branch below must not shadow a stored property.
          if property?(expr.property)
            return emit(IR::ANFValue.new(kind: "load_prop").tap { |v| v.name = expr.property })
          end
          # this.txPreimage in StatefulSmartContract -> load_param (it's an
          # implicit injected param, not a stored property).
          if param?(expr.property)
            return emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = expr.property })
          end
          # this.x -> load_prop
          emit(IR::ANFValue.new(kind: "load_prop").tap { |v| v.name = expr.property })
        when MemberExpr
          _lower_member_expr(expr)
        when BinaryExpr
          # NEW-014: <tt>&&</tt> and <tt>||</tt> SHORT-CIRCUIT. They desugar to
          # the ternary, which stack lowering already emits as real OP_IF /
          # OP_ELSE control flow:
          #
          #     a && b   ==>   a ? b : false
          #     a || b   ==>   a ? true : b
          #
          # They used to lower to +bin_op+, i.e. OP_BOOLAND / OP_BOOLOR --
          # binary stack ops, so BOTH operands were pushed and therefore both
          # evaluated. +spec/semantics.md+ §3.7 licensed that with "This is
          # safe in Rúnar because all expressions are pure (no side effects
          # beyond +assert+)". Purity is not TOTALITY: the same document's §10
          # and §11.3 list division by zero as a runtime failure, and OP_SPLIT
          # / OP_NUM2BIN abort out of range. Evaluating the operand the source
          # skipped therefore aborted the script, and the ordinary defensive
          # guard --
          #
          #     assert(d === 0n || (100n / d) > 1n);
          #
          # -- compiled to a locking script the chain rejects for exactly the
          # input the guard exists to protect, while the AST interpreter (which
          # short-circuits, like every surface syntax the frontends accept)
          # reported success. §3.9 already specifies the ternary's untaken arm
          # as unevaluated, so laziness was already in the language;
          # <tt>&&</tt> / <tt>||</tt> were the sole eager outlier.
          #
          # Only SOURCE-level <tt>&&</tt> / <tt>||</tt> desugar here. The
          # compiler still synthesises +bin_op+ <tt>&&</tt> / <tt>||</tt>
          # internally to fold if/else-chain guard conditions; those operands
          # are already-bound refs to plain comparison results, so they cannot
          # abort and stay on the cheap opcodes.
          if %w[&& ||].include?(expr.op)
            is_or = expr.op == "||"
            constant = BoolLiteral.new(value: is_or)
            return _lower_ternary_expr(TernaryExpr.new(
                                         condition: expr.left,
                                         consequent: is_or ? constant : expr.right,
                                         alternate: is_or ? expr.right : constant
                                       ))
          end

          _refuse_read_before_increment([expr.left, expr.right])
          left_ref = lower_expr_to_ref(expr.left)
          right_ref = lower_expr_to_ref(expr.right)

          # D12 FE-F1: `+` (OP_CAT / OP_ADD), `===` / `!==` (OP_EQUAL /
          # OP_NUMEQUAL) and `& | ^` (byte string vs number) are lowered from
          # the operand family the TYPE CHECKER resolved and recorded on the
          # node -- never from a guess.
          result_type = nil
          if TYPED_BINARY_OPS.include?(expr.op) &&
             Frontend._require_operand_type(expr.op, expr.operand_type) == "bytes"
            result_type = "bytes"
          end

          emit(IR::ANFValue.new(kind: "bin_op").tap do |v|
            v.op = expr.op
            v.left = left_ref
            v.right = right_ref
            v.result_type = result_type
          end)
        when UnaryExpr
          operand_ref = lower_expr_to_ref(expr.operand)
          unary_val = IR::ANFValue.new(kind: "unary_op").tap do |v|
            v.op = expr.op
            v.operand = operand_ref
          end
          # D12 FE-F1: see the binary case.
          if expr.op == "~" && Frontend._require_operand_type("~", expr.operand_type) == "bytes"
            unary_val.result_type = "bytes"
          end
          emit(unary_val)
        when CallExpr
          _lower_call_expr(expr)
        when TernaryExpr
          _lower_ternary_expr(expr)
        when IndexAccessExpr
          _refuse_read_before_increment([expr.object, expr.index])
          obj_ref = lower_expr_to_ref(expr.object)
          index_ref = lower_expr_to_ref(expr.index)
          emit(Frontend._make_call("__array_access", [obj_ref, index_ref]))
        when IncrementExpr
          _lower_increment_expr(expr)
        when DecrementExpr
          _lower_decrement_expr(expr)
        when ArrayLiteralExpr
          _refuse_read_before_increment(expr.elements)
          element_refs = expr.elements.map { |elem| lower_expr_to_ref(elem) }
          emit(IR::ANFValue.new(kind: "array_literal").tap { |v| v.elements = element_refs })
        else
          # F-0529: a missing expression, or a kind this pass does not know,
          # used to become the number 0.
          raise ArgumentError, "ANF lowering: cannot lower an expression of type #{expr.class}"
        end
      end

      private

      # The binding of element +i+ of a scalar array local. No identifier can
      # spell it.
      # @return [String]
      def _array_element_name(array, i)
        "#{array}@e#{i}"
      end

      # The current refs of a scalar array local's elements.
      # @return [Array<String>]
      def _array_element_refs(array)
        Array.new(@scalar_arrays[array]) do |i|
          name = _array_element_name(array, i)
          current = get_local_alias(name)
          current.empty? ? name : current
        end
      end

      # The binding a bare identifier names, or nil if it names a parameter (or
      # +expr+ is no identifier).
      # @return [String, nil]
      def _local_binding(expr)
        return nil unless expr.is_a?(Identifier)

        renamed = @scope_renames[expr.name]
        return renamed unless renamed.nil?
        return nil if !get_param_alias(expr.name).nil? || param?(expr.name)

        local_name(expr.name)
      end

      # The binding of +expr+ if it names a scalar array local.
      # @return [String, nil]
      def _scalar_array_of(expr)
        binding = _local_binding(expr)
        @scalar_arrays.key?(binding) ? binding : nil
      end

      # Whether +expr+ is an array value that gets no stack slot.
      # @return [Boolean]
      def _slotless_array?(expr)
        return true if expr.is_a?(ArrayLiteralExpr)

        binding = _local_binding(expr)
        @scalar_arrays.key?(binding) || @slotless_arrays.include?(binding)
      end

      # The element refs of an array value, or nil if they are not known here.
      # @return [Array<String>, nil]
      def _lower_array_elements(expr)
        if expr.is_a?(ArrayLiteralExpr)
          _refuse_read_before_increment(expr.elements)
          return expr.elements.map { |e| lower_expr_to_ref(e) }
        end
        array = _scalar_array_of(expr)
        array.nil? ? nil : _array_element_refs(array)
      end

      # Bind each element of a scalar array local.
      def _bind_array_elements(array, refs)
        refs.each_with_index do |ref, i|
          name = _array_element_name(array, i)
          add_local(name)
          emit_named(name, Frontend._make_load_const_string("@ref:#{ref}"))
        end
        @scalar_arrays[array] = refs.length
      end

      # Lower the value bound to the local +name+. An array that holds locals
      # reassigned before it is read gets copies of them.
      # @return [String]
      def _lower_array_value(name, value)
        copied = @array_plan.snapshots[name]
        refs = copied.nil? ? nil : _lower_array_elements(value)
        return lower_expr_to_ref(value) if refs.nil?

        refs = refs.each_with_index.map do |ref, i|
          source = value.is_a?(ArrayLiteralExpr) ? value.elements[i] : value
          next ref unless source.is_a?(Identifier) && copied.include?(source.name)

          emit(Frontend._make_load_const_string("@ref:#{ref}"))
        end
        emit(IR::ANFValue.new(kind: "array_literal").tap { |v| v.elements = refs })
      end

      # Lower +target = value+ for the scalar array local bound as +array+.
      def _assign_scalar_array(array, stmt)
        value = stmt.value
        if value.is_a?(TernaryExpr)
          # `k = c ? a : b` is `if (c) { k = a; } else { k = b; }`.
          assign = lambda do |v|
            [AssignmentStmt.new(target: stmt.target, value: v, source_location: stmt.source_location)]
          end
          _lower_if_statement(IfStmt.new(
                                condition: value.condition,
                                then: assign.call(value.consequent),
                                else_: assign.call(value.alternate),
                                source_location: stmt.source_location
                              ))
          return
        end
        refs = _lower_array_elements(value)
        if refs.nil?
          raise ArgumentError, "Array local '#{array[/\A[^@]*/]}' is assigned a value whose " \
                               "elements are not known at compile time: assign an array literal or another array local"
        end
        _bind_array_elements(array, refs)
      end

      # The element count of an array local is fixed at compile time, so a nested
      # block may not change it for the code after the block.
      def _require_same_array_lengths(block)
        inner_counts = block.instance_variable_get(:@scalar_arrays)
        @scalar_arrays.sort.each do |array, count|
          inner = inner_counts[array]
          next if inner.nil? || inner == count

          raise ArgumentError, "Array local '#{array[/\A[^@]*/]}' has #{count} element(s) before a " \
                               "conditional or loop that assigns it #{inner}: the number of elements must be the " \
                               "same on every path"
        end
      end

      # @param stmt [VariableDeclStmt]
      def _lower_variable_decl(stmt)
        if @array_plan.scalar.include?(stmt.name)
          refs = _lower_array_elements(stmt.init)
          unless refs.nil?
            array = declare_local(stmt.name)
            add_local(array)
            _bind_array_elements(array, refs)
            return
          end
        end
        value_ref = _lower_array_value(stmt.name, stmt.init)
        slotless = _slotless_array?(stmt.init)
        # N-046 / N-047: a declaration reusing an enclosing binding's name is
        # alpha-renamed (see declare_local).
        binding_name = declare_local(stmt.name)
        add_local(binding_name)
        @slotless_arrays << binding_name if slotless
        emit_named(binding_name, Frontend._make_load_const_string("@ref:#{value_ref}"))
      end

      # @param stmt [AssignmentStmt]
      def _lower_assignment(stmt)
        if stmt.target.is_a?(Identifier)
          target = local_target(stmt.target.name)
          return _assign_scalar_array(target, stmt) if @scalar_arrays.key?(target)

          value_ref = _lower_array_value(stmt.target.name, stmt.value)
        else
          value_ref = lower_expr_to_ref(stmt.value)
        end

        # this.x = expr -> update_prop
        if stmt.target.is_a?(PropertyAccessExpr)
          emit(Frontend._make_update_prop(stmt.target.property, value_ref))
          return
        end

        # local = expr -> re-bind
        if stmt.target.is_a?(Identifier)
          emit_named(local_target(stmt.target.name), Frontend._make_load_const_string("@ref:#{value_ref}"))
          return
        end

        # F-0529: any other target used to be lowered as a read, dropping the
        # write. The type checker refuses one from source (F-0034).
        raise ArgumentError, "ANF lowering: cannot assign to a target of type #{stmt.target.class}"
      end

      # @param stmt [IfStmt]
      def _lower_if_statement(stmt, reads_after = Set.new)
        cond_ref = lower_expr_to_ref(stmt.condition)

        # Lower then-block into sub-context
        then_ctx = sub_context
        then_ctx.lower_statements(stmt.then, reads_after)
        sync_counter(then_ctx)

        # Lower else-block into sub-context
        else_ctx = sub_context
        if stmt.else_ && stmt.else_.any?
          else_ctx.lower_statements(stmt.else_, reads_after)
        end
        sync_counter(else_ctx)
        _require_same_array_lengths(then_ctx)
        _require_same_array_lengths(else_ctx)

        # 2026-04-30 audit finding F2: when a branch contains output
        # intrinsics, append a cat-chain inside each branch so the
        # branch's terminal value is the concat of its output bytes
        # (state then data, in declaration order). Balances runtime
        # stack effects across branches and lets the parent's
        # continuation hash see one ref per if representing the
        # chosen branch's full output set.
        branch_has_state_output =
          then_ctx.get_add_output_refs.any? ||
          else_ctx.get_add_output_refs.any?
        branch_has_outputs =
          branch_has_state_output ||
          then_ctx.get_add_data_output_refs.any? ||
          else_ctx.get_add_data_output_refs.any?

        then_output_bytes = ""
        else_output_bytes = ""
        if branch_has_outputs
          then_output_bytes = Frontend._append_branch_output_concat(then_ctx)
          else_output_bytes = Frontend._append_branch_output_concat(else_ctx)
        end

        # Branch-merged locals (2 or more). An +if+ expression carries exactly
        # ONE value, so the alias below can only rewire post-branch references
        # for a SINGLE merged local. With two or more -- or with the arms
        # reassigning DIFFERENT locals -- every later reference kept naming the
        # pre-branch binding, i.e. the dead initial value, and stack lowering
        # then registered one stack-map slot for N physical results and resolved
        # every later operand one slot off. Reported privately 2026-08-03; see
        # packages/runar-testing/src/__tests__/branch-merged-locals-vm.test.ts.
        #
        # Fix: give both arms the SAME result set in the SAME order by appending
        # an explicit rebind of every merged local to each arm.
        #
        # A local an arm reassigns only inside a NESTED +if+ changes on that arm
        # just the same (X-0032), so it is appended when something reads it after this
        # +if+. An arm that emits outputs has no second result to give, so there the
        # nested names stay out and stack lowering refuses what it cannot represent.
        merged_locals = collect_branch_merged_locals(then_ctx, else_ctx)
        unless branch_has_outputs
          merged_locals += collect_nested_merged_locals(then_ctx, else_ctx, reads_after, merged_locals)
        end

        if branch_has_outputs
          reason = Frontend._branch_output_rejection_reason(
            then_ctx, else_ctx, then_output_bytes, else_output_bytes,
            merged_locals, reads_after
          )
          unless reason.nil?
            raise ArgumentError,
                  "Cannot compile conditional that both declares outputs and " \
                  "#{reason}. Move the addOutput/addRawOutput/addDataOutput " \
                  "call after the if-statement."
          end
        end

        # The +if+'s multi-result contract. Locals first, in the canonical
        # merge order both arms agree on, then the properties either arm
        # writes, in contract declaration order -- so all seven tiers derive
        # the same list from the same source. results[0] is the deepest slot.
        arm_props = []
        Frontend._collect_updated_props(then_ctx.bindings, self, arm_props)
        Frontend._collect_updated_props(else_ctx.bindings, self, arm_props)
        result_names = merged_locals.dup
        @contract.properties.each do |p|
          result_names << p.name if arm_props.include?(p.name)
        end

        # The result list is keyed by NAME everywhere downstream, so a local
        # that shares a contract property's name appears TWICE and both entries
        # take the PROPERTY path -- the local's value is silently replaced by
        # the property's, and the layout assertion cannot see it because both
        # slots are legitimately named the same. Refuse the exact collision
        # only; shadowing a property is otherwise fine.
        shadowed = merged_locals.find { |n| arm_props.include?(n) }
        if shadowed
          raise ArgumentError,
                "Local variable '#{shadowed}' shadows contract property " \
                "'this.#{shadowed}', and the conditional assigns both. The " \
                "branch's result slots are identified by name, so the two cannot " \
                "be told apart and the local's value would be silently replaced " \
                "by the property's. Rename the local."
        end

        # When to materialise the contract instead of leaving the arms to the
        # stack-lowerer's inference:
        #
        #   - two or more merged locals -- the pre-existing normalisation. Kept
        #     on exactly its old trigger so the four +__merge$+ goldens do not
        #     move.
        #   - any result at all when the ELSE arm carries code. This is the new
        #     case, and it is where every measured miscompile lives: one arm
        #     rebinds its local IN PLACE (net depth 0) while the other pushes a
        #     fresh slot (net +1), or an arm writes a property beside a rebound
        #     local, or the two arms write the same properties in a different
        #     order. The arms then leave different LAYOUTS, which no depth or
        #     liveness predicate can see.
        #
        # An +if+ WITHOUT an else keeps the preserve-the-old-value path in
        # lower_if (phase 3 copies each missing slot's same-named parent
        # value), which already produces exactly these results by construction
        # -- deliberately left intact. An arm that emits outputs is excluded:
        # its single value is the serialised output bytes, and
        # _branch_output_rejection_reason above already refuses every
        # combination that would need a second result.
        #
        # EXCLUDED: an +if+ that _lift_branch_update_props will rewrite. That
        # pass (deep-review finding C20) turns a conditional-property-assignment
        # chain into one flat single-valued +if+ per property plus a top-level
        # +update_prop+, so the surviving +if+s carry no property result and
        # need no declaration. Appending the normalisation block first would
        # ALSO silently disable that pass: its recogniser requires the arm's
        # last binding to be the +update_prop+ with everything before it
        # side-effect free, and the block adds a second +update_prop+ behind it.
        # TicTacToe's position dispatch is exactly that shape, and losing the
        # lift there produced an unspendable +move+ script.
        #
        # The exclusion must be exactly "the lift WILL rewrite this +if+", which
        # is narrower than "the lift's recogniser accepts it" in TWO ways -- both
        # were live defects producing an unspendable UTXO: the lift only rewrites
        # chains of TWO OR MORE branches (_collect_update_branches returns a
        # ONE-element list for the assert-false-else guard), and it only walks
        # method.body, passing loop bodies and surviving arms through untouched,
        # while declares_results is evaluated at EVERY nesting depth.
        #
        # A chain's DEEPEST +if+ is never at top level, so it now declares
        # results and carries a normalisation block -- which is why
        # _collect_update_branches strips a declared block before matching
        # (_strip_declared_results).
        lifted = Frontend.send(:_collect_update_branches,
                               cond_ref, then_ctx.bindings, else_ctx.bindings,
                               Frontend._lift_written_names(
                                 bindings, Frontend._lift_mutable_props(@contract),
                                 Frontend._lift_seed_written(@lift_untrusted_inputs,
                                                             Frontend._lift_mutable_props(@contract))
                               ))
        will_be_lifted = !nested && !lifted.nil? && lifted.length >= 2
        declares_results = !branch_has_outputs && !will_be_lifted &&
                           (merged_locals.length >= 2 ||
                            (!result_names.empty? && else_ctx.bindings.any?))

        if declares_results
          Frontend._append_branch_results(then_ctx, result_names, arm_props)
          sync_counter(then_ctx)
          Frontend._append_branch_results(else_ctx, result_names, arm_props)
          sync_counter(else_ctx)
        end

        if_name = emit(IR::ANFValue.new(kind: "if").tap do |v|
          v.cond = cond_ref
          v.then = then_ctx.bindings
          v.else_ = else_ctx.bindings
          v.results = result_names.dup if declares_results
        end)

        if branch_has_outputs
          # F-0251: the concats above were minted after the arms' counters were
          # synced. Sync again so no later temporary reuses one of their names.
          sync_counter(then_ctx)
          sync_counter(else_ctx)
          # Register the if's value once with the parent's continuation
          # tracker. CRITICAL: pick the right tracker. If either
          # branch produces a STATE output, the parent must take the
          # multi-output continuation path, so we register as a state
          # output ref. If neither branch produces a state output and
          # at least one branch produces a data output, we register
          # as a DATA output ref so the parent keeps its single-output
          # `computeStateOutput` continuation and the data-output
          # bytes splice in BETWEEN the state output and the change
          # output. Without this, a branch with only `addDataOutput`
          # was incorrectly forced onto the multi-output path,
          # dropping the canonical state continuation.
          if branch_has_state_output
            add_output_ref(if_name)
          else
            add_data_output_ref(if_name)
          end
        end

        # If both branches end by reassigning the same SINGLE local variable,
        # alias that variable to the if-expression result.
        #
        # Skipped when the arms were normalised above: there the +if+ DECLARES
        # its results, and each one keeps its OWN name through the reconcile in
        # the stack lowerer.
        if !declares_results && then_ctx.bindings.any? && else_ctx.bindings.any?
          then_last = then_ctx.bindings.last
          else_last = else_ctx.bindings.last
          if then_last.name == else_last.name && local?(then_last.name) &&
             !@slotless_arrays.include?(then_last.name)
            set_local_alias(then_last.name, if_name)
          end
        end
      end

      # The locals from the enclosing scope that either arm of an if-statement
      # reassigns, in a canonical order both arms can agree on: the then-arm's
      # reassignments in order of last rebind, then the else-only ones in the
      # same order.
      #
      # Only names the PARENT already knows as locals count -- +sub_context+
      # copies the local-name set by value, so a local declared inside a branch
      # never reaches the parent's set and is correctly excluded (it is not live
      # after the if).
      def collect_branch_merged_locals(then_ctx, else_ctx)
        last_rebind_order = lambda do |branch|
          last_index = {}
          branch.bindings.each_with_index do |b, i|
            # An array without a slot has nothing to merge, and nothing reads it
            # after the +if+ (array_locals.rb would have made it scalar).
            next if @slotless_arrays.include?(b.name)

            # N-360: a reassigned parameter merges like a local (by its slot name).
            last_index[b.name] = i if local?(b.name) || param_slot?(b.name)
          end
          last_index.sort_by { |_, i| i }.map(&:first)
        end
        merged = last_rebind_order.call(then_ctx)
        last_rebind_order.call(else_ctx).each do |name|
          merged << name unless merged.include?(name)
        end
        merged
      end

      # X-0032: the locals an arm reassigns only inside an +if+ nested in it, at any
      # depth, and that are read after this +if+. In the order their first nested
      # reassignment appears, then-arm first.
      #
      # Left out of the results, such a local's new value was one of the slots the
      # stack lowerer trims as dead, and later reads took an earlier copy.
      #
      # Only live names are listed: one nothing reads again needs no result, and
      # listing it would grow the script for nothing.
      #
      # What a loop body assigns directly is not listed, also in a nested arm: stack
      # lowering updates that slot in place (F-0130).
      def collect_nested_merged_locals(then_ctx, else_ctx, reads_after, direct_locals)
        nested = []
        visit = lambda do |bindings, in_nested_arm|
          (bindings || []).each do |b|
            if b.value.kind == "if"
              visit.call(b.value.then, true)
              visit.call(b.value.else_, true)
            elsif b.value.kind == "loop"
              visit.call(b.value.body, false)
            elsif in_nested_arm &&
                  (local?(b.name) || param_slot?(b.name)) &&
                  !@slotless_arrays.include?(b.name) &&
                  reads_after.include?(b.name.split("@", 2).first) &&
                  !direct_locals.include?(b.name) &&
                  !nested.include?(b.name)
              nested << b.name
            end
          end
        end
        visit.call(then_ctx.bindings, false)
        visit.call(else_ctx.bindings, false)
        nested
      end

      # @param stmt [ForStmt]
      def _lower_for_statement(stmt, reads_after = Set.new)
        # Resolve the loop's compile-time shape: start value, step direction,
        # and iteration count. Non-zero starts and countdown loops are
        # supported (#121) — on iteration i the iterator holds start + i*step.
        shape = Frontend._extract_loop_shape(stmt)

        # N-202: bound the PRODUCT along the nesting path, not just this loop.
        max_count = ::RunarCompiler::IR::MAX_LOOP_COUNT
        total_loop_count = @enclosing_loop_count * shape[:count]
        if total_loop_count > max_count
          raise "For loop unrolls to #{shape[:count]} iterations nested inside an " \
                "enclosing loop of total count #{@enclosing_loop_count}, producing " \
                "#{total_loop_count} total iterations, exceeding the maximum loop count of #{max_count}."
        end

        # F-0028 backstop. The trip count above comes from the header alone and
        # the iterator is rebound on every lap, so a body write to it would be
        # ignored and the source's skipped lap would still run. The validator
        # refuses this with a location; lowering is callable without it, so
        # refuse here too.
        unless LoopVarWrite.find(stmt.body, stmt.init.name).empty?
          raise LoopVarWrite.message(stmt.init.name)
        end

        # Lower body into sub-context. The body repeats, so every read anywhere
        # in it is a read that happens after any given statement inside it.
        body_reads = reads_after.dup
        stmt.body.each { |s| Frontend._collect_statement_reads(s, body_reads) }

        body_ctx = sub_context
        body_ctx.enclosing_loop_count = total_loop_count
        body_ctx.add_shadowing_loop_var(stmt.init.name) if stmt.init && property?(stmt.init.name)
        # N-046: a loop variable reusing an enclosing binding's name is
        # alpha-renamed in the body's scope (see declare_local).
        iter_var = ""
        if stmt.init
          iter_var = body_ctx.declare_local(stmt.init.name)
          body_ctx.add_loop_var(stmt.init.name)
        end
        body_ctx.lower_statements(stmt.body, body_reads)
        sync_counter(body_ctx)
        _require_same_array_lengths(body_ctx)

        # N-006 backstop for R-127 (mirrors Go's F-005 fix). An output
        # intrinsic in the body registered its ref on body_ctx, which is
        # dropped here, so the continuation hash would not commit to that
        # output. Merging the refs cannot work (one body name denotes N
        # unrolled slots), so refuse. `Frontend.lower_to_anf` is public, so
        # this cannot rely on the validator having run.
        if body_ctx.get_add_output_refs.any? || body_ctx.get_add_data_output_refs.any?
          intrinsic = Frontend._first_output_intrinsic(body_ctx.bindings) || "addOutput"
          raise ArgumentError, ValidationContext.loop_output_intrinsic_msg(intrinsic, nil)
        end

        emit(IR::ANFValue.new(kind: "loop").tap do |v|
          v.count = shape[:count]
          v.body = body_ctx.bindings
          v.iter_var = iter_var
          v.start = shape[:start]
          v.step = shape[:step]
        end)
      end

      # @param id_node [Identifier]
      # @return [String]
      def _lower_identifier(id_node)
        name = id_node.name

        # 'this' is not a value in ANF
        return emit(Frontend._make_load_const_string("@this")) if name == "this"

        # An array local bound element by element is rebuilt where it is read.
        array = _scalar_array_of(id_node)
        unless array.nil?
          return emit(IR::ANFValue.new(kind: "array_literal").tap { |v| v.elements = _array_element_refs(array) })
        end

        # N-046 / N-047: a declaration that shadowed an enclosing binding is
        # the innermost binding of its name, ahead of params and param aliases.
        # A renamed loop variable is not a local; it is read with load_param
        # like every loop variable.
        renamed = @scope_renames[name]
        unless renamed.nil?
          if local?(renamed)
            a = get_local_alias(renamed)
            return a.empty? ? renamed : a
          end
          return emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = renamed })
        end

        # Param alias takes precedence over normal param lookup. Set when a
        # private method's body is being inlined into this context — the
        # private's param names map to the caller's arg refs.
        param_alias = get_param_alias(name)
        return param_alias unless param_alias.nil?

        # Check if it's a registered parameter (e.g. txPreimage)
        return emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = param_slot(name) }) if param?(name)

        # Check if it's a local variable -- reference it directly
        # (or use its alias if reassigned by an if-statement)
        local = local_name(name)
        if local?(local)
          a = get_local_alias(local)
          return a unless a.empty?
          return local
        end

        # N-016: a loop variable named like a property is the loop variable,
        # not the property (it used to fall through to load_prop below).
        if @shadowing_loop_vars.include?(name)
          return emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = local })
        end

        # Check if it's a contract property
        return emit(IR::ANFValue.new(kind: "load_prop").tap { |v| v.name = name }) if property?(name)

        # Default: treat as parameter (this is how params get loaded lazily)
        emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = name })
      end

      # @param e [MemberExpr]
      # @return [String]
      def _lower_member_expr(e)
        # this.x -> load_prop
        if e.object.is_a?(Identifier) && e.object.name == "this"
          return emit(IR::ANFValue.new(kind: "load_prop").tap { |v| v.name = e.property })
        end

        # SigHash.ALL etc. -> load constant
        if e.object.is_a?(Identifier) && e.object.name == "SigHash"
          sig_hash_values = {
            "ALL"          => 0x01,
            "NONE"         => 0x02,
            "SINGLE"       => 0x03,
            "FORKID"       => 0x40,
            "ANYONECANPAY" => 0x80
          }.freeze
          val = sig_hash_values[e.property]
          return emit(Frontend._make_load_const_int(val)) unless val.nil?
        end

        # General member access
        obj_ref = lower_expr_to_ref(e.object)
        emit(IR::ANFValue.new(kind: "method_call").tap do |v|
          v.object = obj_ref
          v.method = e.property
        end)
      end

      # @param e [CallExpr]
      # @return [String]
      def _lower_call_expr(e)
        callee = e.callee
        _refuse_read_before_increment(e.args)
        _refuse_read_before_increment(_flatten_add_output_args(e.args))

        # `toByteString('<hex>')` IS the ByteStringLiteral production -- see
        # spec/grammar.md section 11:
        #
        #     ByteStringLiteral = 'toByteString' '(' StringLiteral ')' ;
        #
        # so it must reach the IR as a literal, indistinguishable from the bare
        # `'<hex>'` spelling the other surfaces use. Lowering it to a
        # `toByteString` call node instead made the `.runar.rs` surface -- where
        # a bare literal is not valid Rust and this wrapper is the ONLY spelling
        # that is both valid Rust and valid Rúnar -- unable to match the one
        # `expected-ir.json` every format is compared against.
        #
        # Literal argument only. `toByteString(x)` for a non-literal `x` is not
        # this production; it stays an identity-cast call node (the typechecker
        # types it ByteString -> ByteString and stack lowering already treats it
        # as a no-op), so its behaviour is unchanged.
        if callee.is_a?(Identifier) && callee.name == "toByteString" &&
           e.args.length == 1 && e.args[0].is_a?(ByteStringLiteral)
          return lower_expr_to_ref(e.args[0])
        end

        # super(...) call -- accepts both Identifier("super") and MemberExpr(super, "")
        is_super = (callee.is_a?(Identifier) && callee.name == "super") ||
                   (callee.is_a?(MemberExpr) && callee.object.is_a?(Identifier) && callee.object.name == "super")
        if is_super
          arg_refs = _lower_args(e.args)
          return emit(Frontend._make_call("super", arg_refs))
        end

        # assert(expr)
        if callee.is_a?(Identifier) && callee.name == "assert"
          if e.args.length >= 1
            value_ref = lower_expr_to_ref(e.args[0])
            return emit(Frontend._make_assert(value_ref))
          end
          false_ref = emit(Frontend._make_load_const_bool(false))
          return emit(Frontend._make_assert(false_ref))
        end

        # checkPreimage(preimage)
        if callee.is_a?(Identifier) && callee.name == "checkPreimage"
          if e.args.length >= 1
            preimage_ref = lower_expr_to_ref(e.args[0])
            return emit(IR::ANFValue.new(kind: "check_preimage").tap do |v|
              v.preimage = preimage_ref
              # Issue #123: honour the method's declared @sighash on manual calls.
              v.sighash_flag = @sighash_flag unless @sighash_flag.nil?
              v.binding_variant = @binding_variant
            end)
          end
        end

        # ---- Intent sub-covenant intrinsics (BSVM Phase 13) -------------
        # See docs/cross-covenant-pattern.md. All three are pure frontend
        # sugar that desugars to existing ANF primitives + auto-injected
        # method params; no new ANF kinds, no Stack-IR codegen changes.

        # extractPrevOutputScript(inputIndex_literal, expectedScriptHash) -> ByteString
        # extractPrevOutputScript(inputIndex_literal, expectedScriptPrefixHash, prefixLen_literal) -> ByteString
        #
        # Witness-bridge sugar. Auto-injects a hidden method parameter named
        # `_prevOutScript_<inputIndex>` (one per distinct index in the method
        # body), emits a hash assertion, and returns the witness ref for
        # caller substring extraction.
        #
        # 2-arg form: hash256(witness) === expectedScriptHash. Pins the full
        #   prev-output script byte-for-byte.
        # 3-arg form: hash256(substr(witness, 0, prefixLen)) ===
        #   expectedScriptPrefixHash. Pins the policy prefix only, leaving the
        #   pushdata tail free to vary. Required for the intent-template
        #   matching use case where each successor intent UTXO has a unique
        #   tail (BSVM Mode 3 permissionless step-in, Crit-2).
        if callee.is_a?(Identifier) && callee.name == "extractPrevOutputScript"
          # GK-GAP-013: typecheck refuses these shapes first; lowering is a
          # public entry point, so refuse here too rather than emit an empty
          # constant in place of the hash assertion.
          if e.args.length != 2 && e.args.length != 3
            raise "extractPrevOutputScript: expected 2 or 3 arguments, got #{e.args.length}"
          end
          idx_lit = e.args[0]
          unless idx_lit.is_a?(BigIntLiteral) && !idx_lit.value.nil?
            raise "extractPrevOutputScript: inputIndex must be a bigint literal"
          end
          idx = idx_lit.value.to_i
          param_name = "_prevOutScript_#{idx}"
          @method_scope.record_auto_injected_param(param_name, "ByteString")
          add_param(param_name)
          register_param_type(param_name, "ByteString")
          witness_ref = emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = param_name })
          expected_hash_ref = lower_expr_to_ref(e.args[1])

          # Determine which bytes to hash: full witness (2-arg) or prefix
          # (3-arg). The substr happens at script-execution time; the literal
          # prefixLen is baked into the emitted Stack-IR.
          if e.args.length == 3
            prefix_len_lit = e.args[2]
            unless prefix_len_lit.is_a?(BigIntLiteral) && !prefix_len_lit.value.nil?
              raise "extractPrevOutputScript: prefixLen must be a bigint literal"
            end
            zero_ref = emit(Frontend._make_load_const_int(0))
            prefix_len_ref = emit(Frontend._make_load_const_int(prefix_len_lit.value.to_i))
            bytes_to_hash_ref = emit(Frontend._make_call("substr", [witness_ref, zero_ref, prefix_len_ref]))
          else
            bytes_to_hash_ref = witness_ref
          end

          actual_hash_ref = emit(Frontend._make_call("hash256", [bytes_to_hash_ref]))
          eq_ref = emit(IR::ANFValue.new(kind: "bin_op").tap do |v|
            v.op = "==="
            v.left = actual_hash_ref
            v.right = expected_hash_ref
            v.result_type = "bytes"
          end)
          emit(Frontend._make_assert(eq_ref))
          return witness_ref
        end

        # requireOutputP2PKH(outputIndex_literal, pubkeyHash, amount) -> void.
        # Asserts that the tx's output at outputIndex is a standard P2PKH
        # paying `amount` satoshis to `pubkeyHash`. Auto-injects
        # `_serialisedOutputs` (once per method) and emits
        # hash256(serialisedOutputs) == extractOutputHash(txPreimage) the
        # first time the intrinsic is called on a given CONTROL-FLOW PATH. A
        # later call on the same path skips the commitment and emits only the
        # per-output substring assertion; a call on a path the commitment does
        # not dominate emits its own (R-072 -- the substring assertion alone
        # only constrains the spender-supplied witness, not the transaction).
        #
        # v1 assumes all outputs in the serialised set are exactly 34 bytes
        # (8-byte LE amount ‖ 0x19 length ‖ 25-byte P2PKH script). Byte
        # offset of output i is i*34.
        if callee.is_a?(Identifier) && callee.name == "requireOutputP2PKH"
          # GK-GAP-013: refuse, never emit an empty constant in place of the pin.
          raise "requireOutputP2PKH: expected 3 arguments, got #{e.args.length}" if e.args.length != 3
          idx_lit = e.args[0]
          unless idx_lit.is_a?(BigIntLiteral) && !idx_lit.value.nil?
            raise "requireOutputP2PKH: outputIndex must be a bigint literal"
          end
          idx = idx_lit.value.to_i
          # W2 backstop. The user-facing refusal lives in the typechecker, where a
          # diagnostic carries a source location -- but ANF lowering is reachable from
          # callers that run no typechecker, and R-012 is this repo's standing lesson about
          # a security check that lives in exactly one pass. Unreachable in the normal
          # pipeline: typecheck answers first.
          if idx != 0
            raise "requireOutputP2PKH: outputIndex must be 0; got #{idx}. The emitted assertion reads output i at byte offset i*34, which is an output boundary only if every earlier output is exactly 34 bytes -- an attacker sizes output 0 freely and can put the expected P2PKH bytes inside its OP_RETURN payload at that offset."
          end

          @method_scope.record_auto_injected_param("_serialisedOutputs", "ByteString")
          add_param("_serialisedOutputs")
          register_param_type("_serialisedOutputs", "ByteString")

          # Emit the hashOutputs(preimage) commitment once per control-flow path
          # (R-072 -- see the +did_emit_hash_outputs_check+ accessor).
          unless @did_emit_hash_outputs_check
            @did_emit_hash_outputs_check = true
            serialised_ref = emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = "_serialisedOutputs" })
            actual_out_hash_ref = emit(Frontend._make_call("hash256", [serialised_ref]))
            preimage_ref = emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = "txPreimage" })
            expected_out_hash_ref = emit(Frontend._make_call("extractOutputHash", [preimage_ref]))
            hash_eq_ref = emit(IR::ANFValue.new(kind: "bin_op").tap do |v|
              v.op = "==="
              v.left = actual_out_hash_ref
              v.right = expected_out_hash_ref
              v.result_type = "bytes"
            end)
            emit(Frontend._make_assert(hash_eq_ref))
          end

          # Lower the user-supplied args (pubkeyHash, amount).
          pubkey_hash_ref = lower_expr_to_ref(e.args[1])
          amount_ref = lower_expr_to_ref(e.args[2])

          # Construct expected P2PKH output bytes:
          #   <amount: 8-byte LE> ‖ 0x19 0x76 0xa9 0x14 ‖ <pubkeyHash: 20 bytes> ‖ 0x88 0xac
          eight_ref = emit(Frontend._make_load_const_int(8))
          amount_bytes_ref = emit(Frontend._make_call("num2bin", [amount_ref, eight_ref]))
          # 0x19 0x76 0xa9 0x14 — script length byte + OP_DUP OP_HASH160 OP_PUSH20
          prefix_ref = emit(Frontend._make_load_const_string("1976a914"))
          # 0x88 0xac — OP_EQUALVERIFY OP_CHECKSIG
          suffix_ref = emit(Frontend._make_load_const_string("88ac"))
          cat1_ref = emit(Frontend._make_call("cat", [amount_bytes_ref, prefix_ref]))
          cat2_ref = emit(Frontend._make_call("cat", [cat1_ref, pubkey_hash_ref]))
          expected_output_ref = emit(Frontend._make_call("cat", [cat2_ref, suffix_ref]))

          # Substring extract at idx*34 length 34, assert equal.
          serialised_ref2 = emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = "_serialisedOutputs" })
          offset_ref = emit(Frontend._make_load_const_int(idx * 34))
          length_ref = emit(Frontend._make_load_const_int(34))
          extracted_ref = emit(Frontend._make_call("substr", [serialised_ref2, offset_ref, length_ref]))
          out_eq_ref = emit(IR::ANFValue.new(kind: "bin_op").tap do |v|
            v.op = "==="
            v.left = extracted_ref
            v.right = expected_output_ref
            v.result_type = "bytes"
          end)
          return emit(Frontend._make_assert(out_eq_ref))
        end

        # continuationAmount() -> bigint. F-024 (R14): a read-only view of the
        # auto-injected +_newAmount+ witness. It exists only in a public
        # StatefulSmartContract method that continues through the default
        # single-output continuation; anywhere else (private helpers, terminal
        # methods, addOutput methods) it is refused. Mirrors 04-anf-lower.ts.
        if callee.is_a?(Identifier) && callee.name == "continuationAmount"
          raise Frontend::CONTINUATION_AMOUNT_UNAVAILABLE unless param?("_newAmount")

          return emit(IR::ANFValue.new(kind: "load_param").tap { |v| v.name = "_newAmount" })
        end

        # currentBlockHeight() -> bigint. Desugars to extractLocktime(this.txPreimage)
        # AND pins the locktime domain at the use site (an nLockTime >= 500000000
        # is a Unix timestamp). One pin per call; emission order matches
        # 04-anf-lower.ts byte for byte. The value is the extractLocktime binding.
        # Only valid in StatefulSmartContract methods (typecheck enforces).
        # The preimage resolves as this.txPreimage does here: load_param in a
        # public method, load_prop in a private helper (an inlined helper's
        # load_param is its own last use of the caller's preimage and consumed it).
        if callee.is_a?(Identifier) && callee.name == "currentBlockHeight"
          preimage_kind = param?("txPreimage") ? "load_param" : "load_prop"
          preimage_ref = emit(IR::ANFValue.new(kind: preimage_kind).tap { |v| v.name = "txPreimage" })
          height_ref = emit(Frontend._make_call("extractLocktime", [preimage_ref]))
          threshold_ref = emit(Frontend._make_load_const_int(500_000_000))
          in_domain_ref = emit(IR::ANFValue.new(kind: "bin_op").tap do |v|
            v.op = "<"
            v.left = height_ref
            v.right = threshold_ref
          end)
          emit(Frontend._make_assert(in_domain_ref))
          return height_ref
        end

        # this.addOutput(satoshis, val1, val2, ...) via PropertyAccessExpr
        if callee.is_a?(PropertyAccessExpr) && callee.property == "addOutput"
          flattened = _flatten_add_output_args(e.args)
          arg_refs = _lower_args(flattened)
          satoshis = arg_refs[0]
          state_values = arg_refs[1..]
          # D25: a bound contract's hidden last state field is the spent outpoint.
          state_values << Frontend._emit_outpoint_binding(self) if binds_outpoint?
          ref = emit(IR::ANFValue.new(kind: "add_output").tap do |v|
            v.satoshis = satoshis
            v.state_values = state_values
            v.preimage = ""
          end)
          add_output_ref(ref)
          return ref
        end

        # this.addRawOutput(satoshis, scriptBytes) via PropertyAccessExpr
        if callee.is_a?(PropertyAccessExpr) && callee.property == "addRawOutput"
          arg_refs = _lower_args(e.args)
          satoshis = arg_refs[0]
          script_bytes_ref = arg_refs[1]
          ref = emit(IR::ANFValue.new(kind: "add_raw_output").tap do |v|
            v.satoshis = satoshis
            v.script_bytes = script_bytes_ref
          end)
          add_output_ref(ref)
          return ref
        end

        # this.addDataOutput(satoshis, scriptBytes) via PropertyAccessExpr. Like
        # addRawOutput in wire shape, but included in the continuation hash
        # AFTER state outputs and BEFORE the change output.
        if callee.is_a?(PropertyAccessExpr) && callee.property == "addDataOutput"
          arg_refs = _lower_args(e.args)
          satoshis = arg_refs[0]
          script_bytes_ref = arg_refs[1]
          ref = emit(IR::ANFValue.new(kind: "add_data_output").tap do |v|
            v.satoshis = satoshis
            v.script_bytes = script_bytes_ref
          end)
          add_data_output_ref(ref)
          return ref
        end

        # this.addOutput(satoshis, val1, val2, ...) via MemberExpr
        if callee.is_a?(MemberExpr) &&
           callee.object.is_a?(Identifier) &&
           callee.object.name == "this" &&
           callee.property == "addOutput"
          flattened = _flatten_add_output_args(e.args)
          arg_refs = _lower_args(flattened)
          satoshis = arg_refs[0]
          state_values = arg_refs[1..]
          # D25: a bound contract's hidden last state field is the spent outpoint.
          state_values << Frontend._emit_outpoint_binding(self) if binds_outpoint?
          ref = emit(IR::ANFValue.new(kind: "add_output").tap do |v|
            v.satoshis = satoshis
            v.state_values = state_values
            v.preimage = ""
          end)
          add_output_ref(ref)
          return ref
        end

        # this.addRawOutput(satoshis, scriptBytes) via MemberExpr
        if callee.is_a?(MemberExpr) &&
           callee.object.is_a?(Identifier) &&
           callee.object.name == "this" &&
           callee.property == "addRawOutput"
          arg_refs = _lower_args(e.args)
          satoshis = arg_refs[0]
          script_bytes_ref = arg_refs[1]
          ref = emit(IR::ANFValue.new(kind: "add_raw_output").tap do |v|
            v.satoshis = satoshis
            v.script_bytes = script_bytes_ref
          end)
          add_output_ref(ref)
          return ref
        end

        # this.addDataOutput(satoshis, scriptBytes) via MemberExpr
        if callee.is_a?(MemberExpr) &&
           callee.object.is_a?(Identifier) &&
           callee.object.name == "this" &&
           callee.property == "addDataOutput"
          arg_refs = _lower_args(e.args)
          satoshis = arg_refs[0]
          script_bytes_ref = arg_refs[1]
          ref = emit(IR::ANFValue.new(kind: "add_data_output").tap do |v|
            v.satoshis = satoshis
            v.script_bytes = script_bytes_ref
          end)
          add_data_output_ref(ref)
          return ref
        end

        # this.getStateScript() via PropertyAccessExpr
        if callee.is_a?(PropertyAccessExpr) && callee.property == "getStateScript"
          return emit(IR::ANFValue.new(kind: "get_state_script"))
        end

        # this.getStateScript() via MemberExpr
        if callee.is_a?(MemberExpr) &&
           callee.object.is_a?(Identifier) &&
           callee.object.name == "this" &&
           callee.property == "getStateScript"
          return emit(IR::ANFValue.new(kind: "get_state_script"))
        end

        # this.method(...) via PropertyAccessExpr
        if callee.is_a?(PropertyAccessExpr)
          arg_refs = _lower_args(e.args)
          check_private_call_arity(callee.property, arg_refs)
          if should_inline_private?(callee.property)
            return inline_private_method_call(callee.property, arg_refs)
          end
          this_ref = emit(Frontend._make_load_const_string("@this"))
          return emit(IR::ANFValue.new(kind: "method_call").tap do |v|
            v.object = this_ref
            v.method = callee.property
            v.args = arg_refs
          end)
        end

        # this.method(...) via MemberExpr
        if callee.is_a?(MemberExpr) &&
           callee.object.is_a?(Identifier) &&
           callee.object.name == "this"
          arg_refs = _lower_args(e.args)
          check_private_call_arity(callee.property, arg_refs)
          if should_inline_private?(callee.property)
            return inline_private_method_call(callee.property, arg_refs)
          end
          this_ref = emit(Frontend._make_load_const_string("@this"))
          return emit(IR::ANFValue.new(kind: "method_call").tap do |v|
            v.object = this_ref
            v.method = callee.property
            v.args = arg_refs
          end)
        end

        # asm({...}) compiler intrinsic -- the parser has already normalised
        # the object-literal argument into three positional args
        # (body, in_arity, out_arity). Lower it to a single opaque raw_script
        # ANF binding; the hex body passes through unchanged. Diagnostics for
        # malformed args were already pushed by the validator -- here we
        # defensively coerce missing values to safe defaults.
        if callee.is_a?(Identifier) && callee.name == "asm"
          bytes = ""
          in_arity = 0
          out_arity = 1
          if e.args.length >= 1 && e.args[0].is_a?(ByteStringLiteral)
            bytes = e.args[0].value
          end
          if e.args.length >= 2 && e.args[1].is_a?(BigIntLiteral)
            in_arity = e.args[1].value.to_i
          end
          if e.args.length >= 3 && e.args[2].is_a?(BigIntLiteral)
            out_arity = e.args[2].value.to_i
          end
          return emit(IR::ANFValue.new(kind: "raw_script").tap do |v|
            v.bytes = bytes
            v.in_arity = in_arity
            v.out_arity = out_arity
          end)
        end

        # Direct function call: sha256(x), checkSig(sig, pk), etc.
        if callee.is_a?(Identifier)
          arg_refs = _lower_args(e.args)
          # Bare identifier calls that match a private method on the contract
          # (e.g. Move's `require_owner(contract, sig)` which the parser strips
          # to `requireOwner(sig)`) must be routed through the same inlining
          # path as `this.requireOwner(sig)` so downstream stack lowering can
          # inline the body. Keeps .runar.move in sync with .runar.ts.
          if _is_private_method(callee.name)
            check_private_call_arity(callee.name, arg_refs)
            if should_inline_private?(callee.name)
              return inline_private_method_call(callee.name, arg_refs)
            end
            this_ref = emit(Frontend._make_load_const_string("@this"))
            return emit(IR::ANFValue.new(kind: "method_call").tap do |v|
              v.object = this_ref
              v.method = callee.name
              v.args = arg_refs
            end)
          end
          return emit(Frontend._make_call(callee.name, arg_refs))
        end

        # General call
        callee_ref = lower_expr_to_ref(callee)
        arg_refs = _lower_args(e.args)
        emit(IR::ANFValue.new(kind: "method_call").tap do |v|
          v.object = callee_ref
          v.method = "call"
          v.args = arg_refs
        end)
      end

      # @param args [Array<Expression>]
      # @return [Array<String>]
      def _lower_args(args)
        args.map { |arg| lower_expr_to_ref(arg) }
      end

      # @param e [TernaryExpr]
      # @return [String]
      # Lower one arm of a ternary so the arm ENDS with its result binding.
      #
      # NEW-016: +lower_expr_to_ref+ returns an existing ref without emitting
      # anything when the arm is a bare identifier -- <tt>g ? f : c === 0n</tt>
      # produced <tt>then: []</tt>, an +if+ arm with no bindings at all. Stack
      # lowering reads an arm's result off its stack effect, so a +0 arm has no
      # result to adopt and the depth reconcile padded the shortfall with an
      # EMPTY push. The contract compiled clean, the AST interpreter accepted
      # it, and the real engine rejected the spend with "OP_VERIFY requires the
      # top stack value to be truthy" over a stack of <tt>[01, ]</tt> -- the
      # arm's +true+ replaced by an empty (false) value. An ordinary contract
      # deployed to a permanently unspendable UTXO.
      #
      # Aliasing through <tt>load_const "@ref:"</tt> -- the same idiom
      # <tt>let x = y</tt> and the increment/decrement lowerings already use --
      # makes the arm's stack effect +1 and copies the parent slot instead of
      # trying to move it. The alias is only emitted when the result was NOT
      # produced inside the arm, so every arm that already ended on its own
      # result keeps its exact bytes.
      #
      # @param e [Expression]
      # @return [void]
      def _lower_ternary_arm(e)
        ref = lower_expr_to_ref(e)
        return if !bindings.empty? && bindings.last.name == ref

        emit(Frontend._make_load_const_string("@ref:#{ref}"))
      end
      # Called on the ARM's sub-context from `_lower_ternary_expr`, so it has to
      # cross an object boundary the way `lower_expr_to_ref` does.
      public :_lower_ternary_arm

      def _lower_ternary_expr(e)
        cond_ref = lower_expr_to_ref(e.condition)

        then_ctx = sub_context
        then_ctx._lower_ternary_arm(e.consequent)
        sync_counter(then_ctx)

        else_ctx = sub_context
        else_ctx._lower_ternary_arm(e.alternate)
        sync_counter(else_ctx)

        # N-049 backstop: an output intrinsic in an arm registered its ref on
        # the arm's sub-context, which is dropped here, so the continuation
        # hash would not commit to that output. `Frontend.lower_to_anf` is
        # public, so this cannot rely on the validator having run.
        [then_ctx, else_ctx].each do |arm_ctx|
          next unless arm_ctx.get_add_output_refs.any? || arm_ctx.get_add_data_output_refs.any?

          intrinsic = Frontend._first_output_intrinsic(arm_ctx.bindings) || "addOutput"
          raise ArgumentError, ValidationContext.ternary_output_intrinsic_msg(intrinsic, nil)
        end

        emit(IR::ANFValue.new(kind: "if").tap do |v|
          v.cond = cond_ref
          v.then = then_ctx.bindings
          v.else_ = else_ctx.bindings
        end)
      end

      # @param e [IncrementExpr]
      # @return [String]
      def _lower_increment_expr(e, value_discarded = false)
        operand_ref = lower_expr_to_ref(e.operand)
        # F-0170: for a local, the operand's ref is the local's own name, which
        # the rebind below makes mean the NEW value. A postfix whose value is
        # used copies the old value to a fresh temp first and yields that temp.
        old_ref = operand_ref
        if !e.prefix && !value_discarded && e.operand.is_a?(Identifier) &&
           operand_ref == local_target(e.operand.name)
          old_ref = emit(Frontend._make_load_const_string("@ref:#{operand_ref}"))
        end
        one_ref = emit(Frontend._make_load_const_int(1))
        result = emit(IR::ANFValue.new(kind: "bin_op").tap do |v|
          v.op = "+"
          v.left = operand_ref
          v.right = one_ref
        end)

        # If the operand is a named variable, update it
        if e.operand.is_a?(Identifier)
          emit_named(local_target(e.operand.name), Frontend._make_load_const_string("@ref:#{result}"))
        end
        if e.operand.is_a?(PropertyAccessExpr)
          emit(Frontend._make_update_prop(e.operand.property, result))
        end

        e.prefix ? result : old_ref
      end

      # @param e [DecrementExpr]
      # @return [String]
      def _lower_decrement_expr(e, value_discarded = false)
        operand_ref = lower_expr_to_ref(e.operand)
        # F-0170: for a local, the operand's ref is the local's own name, which
        # the rebind below makes mean the NEW value. A postfix whose value is
        # used copies the old value to a fresh temp first and yields that temp.
        old_ref = operand_ref
        if !e.prefix && !value_discarded && e.operand.is_a?(Identifier) &&
           operand_ref == local_target(e.operand.name)
          old_ref = emit(Frontend._make_load_const_string("@ref:#{operand_ref}"))
        end
        one_ref = emit(Frontend._make_load_const_int(1))
        result = emit(IR::ANFValue.new(kind: "bin_op").tap do |v|
          v.op = "-"
          v.left = operand_ref
          v.right = one_ref
        end)

        # If the operand is a named variable, update it
        if e.operand.is_a?(Identifier)
          emit_named(local_target(e.operand.name), Frontend._make_load_const_string("@ref:#{result}"))
        end
        if e.operand.is_a?(PropertyAccessExpr)
          emit(Frontend._make_update_prop(e.operand.property, result))
        end

        e.prefix ? result : old_ref
      end
    end # class LoweringContext

    # -------------------------------------------------------------------
    # ANFValue constructors (module-level helpers)
    # -------------------------------------------------------------------

    # Number.MAX_SAFE_INTEGER (2**53 - 1) -- the largest magnitude a bare JSON
    # number survives. int64 is NOT the boundary: 9_007_199_254_740_993 fits
    # int64 but comes back as ...992 from any double-backed JSON reader.
    JS_MAX_SAFE_INTEGER_LOAD_CONST = 9_007_199_254_740_991

    # Canonical IR-JSON encoding of an integer: the bare integer when a JSON
    # number carries it losslessly, else the JS BigInt `"<n>n"` decimal
    # string. Mirrors compilers/go/ir/types.go::BigIntToRawJSON and
    # compilers/python/runar_compiler/ir/types.py::bigint_json_value.
    #
    # @param val [Integer]
    # @return [Integer, String]
    def self._bigint_json_value(val)
      return val if val.abs <= JS_MAX_SAFE_INTEGER_LOAD_CONST

      "#{val}n"
    end

    # @param val [Integer]
    # @return [IR::ANFValue]
    def self._make_load_const_int(val)
      # JSON numbers in JavaScript are IEEE-754 doubles (~53 bits of integer
      # precision), and Go's encoding/json silently degrades JSON numbers
      # above 2^53 into scientific notation. Emit values a bare JSON number
      # cannot carry as a quoted decimal string with the canonical JS BigInt
      # `n` suffix so 256-bit constants (e.g. the secp256k1 group order
      # used in schnorr-zkp's s-bound assert) survive the JSON round-trip
      # losslessly AND so consuming IR decoders can distinguish a decimal-
      # encoded big integer from a hex-encoded ByteString literal. Mirrors
      # compilers/python/runar_compiler/frontend/anf_lower.py::_make_load_const_int
      # and compilers/go/frontend/anf_lower.go::makeLoadConstInt.
      raw = JSON.generate(_bigint_json_value(val))
      IR::ANFValue.new(kind: "load_const").tap do |v|
        v.raw_value = raw
        v.const_big_int = val
        v.const_int = val
      end
    end

    # @param val [Boolean]
    # @return [IR::ANFValue]
    def self._make_load_const_bool(val)
      raw = JSON.generate(val)
      IR::ANFValue.new(kind: "load_const").tap do |v|
        v.raw_value = raw
        v.const_bool = val
      end
    end

    # @param val [String]
    # @return [IR::ANFValue]
    def self._make_load_const_string(val)
      raw = JSON.generate(val)
      IR::ANFValue.new(kind: "load_const").tap do |v|
        v.raw_value = raw
        v.const_string = val
      end
    end

    # @param func_name [String]
    # @param args [Array<String>]
    # @return [IR::ANFValue]
    OUTPUT_KIND_TO_INTRINSIC = {
      "add_output" => "addOutput",
      "add_raw_output" => "addRawOutput",
      "add_data_output" => "addDataOutput"
    }.freeze

    # Name the source intrinsic of the first output node in +bindings+,
    # searching nested if/loop bodies, for the N-006 refusal.
    def self._first_output_intrinsic(bindings)
      (bindings || []).each do |b|
        v = b.value
        return OUTPUT_KIND_TO_INTRINSIC[v.kind] if OUTPUT_KIND_TO_INTRINSIC.key?(v.kind)

        name =
          case v.kind
          when "if" then _first_output_intrinsic(v.then) || _first_output_intrinsic(v.else_)
          when "loop" then _first_output_intrinsic(v.body)
          end
        return name if name
      end
      nil
    end

    def self._make_call(func_name, args)
      IR::ANFValue.new(kind: "call").tap do |v|
        v.func = func_name
        v.args = args
      end
    end

    # Append the canonical result block to one arm of an if-statement: a copy
    # of every declared result, in the declared order, rebound under its own
    # name. This is what makes the +if+ node's +results+ contract true rather
    # than hoped-for.
    #
    # Two passes on purpose. Pass 1 always COPIES: +@ref:<local>+ resolves to
    # the arm's own new value if it rebound one, else to the enclosing scope's
    # value, and either way stack lowering picks (never rolls) it, because a
    # declared result is outer-protected. Pass 2 always CONSUMES, because the
    # temps are bound in this arm and this is their last use. The arm's stack
    # effect is therefore exactly +N regardless of which of the N results it
    # assigned. Semantically a no-op for the off-chain ANF interpreters.
    def self._append_branch_results(branch_ctx, result_names, props)
      result_names.each_with_index do |name, i|
        temp = "#{IR::MERGED_LOCAL_TEMP_PREFIX}#{i}"
        if props.include?(name)
          branch_ctx.emit_named(temp, IR::ANFValue.new(kind: "load_prop").tap { |v| v.name = name })
        else
          branch_ctx.emit_named(temp, _make_load_const_string("@ref:#{name}"))
        end
      end
      result_names.each_with_index do |name, i|
        temp = "#{IR::MERGED_LOCAL_TEMP_PREFIX}#{i}"
        if props.include?(name)
          branch_ctx.emit(_make_update_prop(name, temp))
        else
          branch_ctx.emit_named(name, _make_load_const_string("@ref:#{temp}"))
        end
      end
    end

    # Concatenate a branch's output refs (state then data, in
    # declaration order) into a single bytes-ref appended to the
    # branch's bindings. If the branch has no outputs, emits an empty
    # +load_const+ so the branch still leaves one item on the stack —
    # required to balance the if's branch shapes when the OTHER
    # branch has outputs. 2026-04-30 audit finding F2 fix.
    def self._append_branch_output_concat(branch_ctx)
      all_refs = branch_ctx.get_add_output_refs.dup
      all_refs.concat(branch_ctx.get_add_data_output_refs)
      if all_refs.empty?
        return branch_ctx.emit(_make_load_const_string(""))
      end
      return all_refs[0] if all_refs.length == 1
      accumulated = all_refs[0]
      all_refs[1..].each do |ref|
        accumulated = branch_ctx.emit(_make_call("cat", [accumulated, ref]))
      end
      accumulated
    end

    # The identifiers still readable once statement +index+ of this block has
    # run: everything the following statements in this block read, plus whatever
    # the enclosing blocks read after this block.
    #
    # Used by +_lower_if_statement+ to tell a branch-merged local that is dead
    # after the +if+ (safe) from one that is still live (not representable
    # alongside a branch output -- see +_branch_output_rejection_reason+).
    def self._reads_after_statement(stmts, index, reads_after_block)
      reads = reads_after_block.dup
      stmts[(index + 1)..].each { |stmt| _collect_statement_reads(stmt, reads) }
      reads
    end

    # Collect every identifier a statement READS. The +x+ in +x = expr+ is a
    # write, not a read, so a plain identifier assignment target is skipped;
    # every other target form can still read locals.
    def self._collect_statement_reads(stmt, out)
      case stmt
      when VariableDeclStmt
        _collect_expression_reads(stmt.init, out)
      when AssignmentStmt
        _collect_expression_reads(stmt.target, out) unless stmt.target.is_a?(Identifier)
        _collect_expression_reads(stmt.value, out)
      when IfStmt
        _collect_expression_reads(stmt.condition, out)
        (stmt.then || []).each { |inner| _collect_statement_reads(inner, out) }
        (stmt.else_ || []).each { |inner| _collect_statement_reads(inner, out) }
      when ForStmt
        _collect_statement_reads(stmt.init, out) if stmt.init
        _collect_expression_reads(stmt.condition, out)
        _collect_statement_reads(stmt.update, out) if stmt.update
        (stmt.body || []).each { |inner| _collect_statement_reads(inner, out) }
      when ReturnStmt
        _collect_expression_reads(stmt.value, out)
      when ExpressionStmt
        _collect_expression_reads(stmt.expr, out)
      end
    end

    # N-360: whether any statement writes the bare identifier +name+ -- an
    # assignment to it, or a ++ / -- of it -- anywhere, nested blocks included.
    def self._statements_reassign(stmts, name)
      (stmts || []).any? { |s| _statement_reassigns(s, name) }
    end

    def self._statement_reassigns(stmt, name)
      case stmt
      when VariableDeclStmt
        _expression_reassigns(stmt.init, name)
      when AssignmentStmt
        (stmt.target.is_a?(Identifier) && stmt.target.name == name) ||
          _expression_reassigns(stmt.target, name) ||
          _expression_reassigns(stmt.value, name)
      when IfStmt
        _expression_reassigns(stmt.condition, name) ||
          _statements_reassign(stmt.then, name) ||
          _statements_reassign(stmt.else_, name)
      when ForStmt
        (stmt.init ? _statement_reassigns(stmt.init, name) : false) ||
          _expression_reassigns(stmt.condition, name) ||
          (stmt.update ? _statement_reassigns(stmt.update, name) : false) ||
          _statements_reassign(stmt.body, name)
      when ReturnStmt
        _expression_reassigns(stmt.value, name)
      when ExpressionStmt
        _expression_reassigns(stmt.expr, name)
      else
        false
      end
    end

    # F-0170: the one diagnostic every tier emits for a local read before a
    # later ++/-- of it in the same expression.
    def self._read_before_increment_diagnostic(name)
      "Local variable '#{name}' is read and then changed by ++/-- later in the same expression; " \
        "the read would see the changed value, which is not source order. " \
        "Copy it into a separate local in an earlier statement first"
    end

    def self._expression_reassigns(expr, name)
      case expr
      when BinaryExpr
        _expression_reassigns(expr.left, name) || _expression_reassigns(expr.right, name)
      when UnaryExpr
        _expression_reassigns(expr.operand, name)
      when CallExpr
        _expression_reassigns(expr.callee, name) ||
          (expr.args || []).any? { |a| _expression_reassigns(a, name) }
      when MethodCallExpr
        _expression_reassigns(expr.object, name) ||
          (expr.args || []).any? { |a| _expression_reassigns(a, name) }
      when MemberExpr
        _expression_reassigns(expr.object, name)
      when TernaryExpr
        _expression_reassigns(expr.condition, name) ||
          _expression_reassigns(expr.consequent, name) ||
          _expression_reassigns(expr.alternate, name)
      when IndexAccessExpr
        _expression_reassigns(expr.object, name) || _expression_reassigns(expr.index, name)
      when IncrementExpr, DecrementExpr
        (expr.operand.is_a?(Identifier) && expr.operand.name == name) ||
          _expression_reassigns(expr.operand, name)
      when ArrayLiteralExpr
        (expr.elements || []).any? { |e| _expression_reassigns(e, name) }
      else
        false
      end
    end

    # Collect every identifier an expression reads.
    def self._collect_expression_reads(expr, out)
      return if expr.nil?

      case expr
      when Identifier
        out.add(expr.name)
      when BinaryExpr
        _collect_expression_reads(expr.left, out)
        _collect_expression_reads(expr.right, out)
      when UnaryExpr
        _collect_expression_reads(expr.operand, out)
      when CallExpr
        (expr.args || []).each { |a| _collect_expression_reads(a, out) }
      when MethodCallExpr
        (expr.args || []).each { |a| _collect_expression_reads(a, out) }
      when MemberExpr
        _collect_expression_reads(expr.object, out)
      when TernaryExpr
        _collect_expression_reads(expr.condition, out)
        _collect_expression_reads(expr.consequent, out)
        _collect_expression_reads(expr.alternate, out)
      when IndexAccessExpr
        _collect_expression_reads(expr.object, out)
        _collect_expression_reads(expr.index, out)
      when IncrementExpr, DecrementExpr
        _collect_expression_reads(expr.operand, out)
      when ArrayLiteralExpr
        (expr.elements || []).each { |e| _collect_expression_reads(e, out) }
      end
      # Literals and `this.x` property access read no locals.
    end

    # Why an +if+ whose arms declare outputs cannot be represented -- or +nil+
    # when it can. The result is the reason clause the diagnostic embeds.
    #
    # An +if+ expression carries exactly ONE value, and when an arm emits an
    # output that value is already spoken for: it is the output bytes the
    # continuation hash consumes (+_append_branch_output_concat+). Anything ELSE
    # the arm leaves behind breaks one of two invariants nothing downstream
    # enforces:
    #
    # INV-A:: the parent registers the if-expression's value as the branch's
    #         contribution to the continuation hash, so "the branch's output
    #         bytes" really means "whatever the arm's LAST binding is". A binding
    #         that lands after the output -- a rebound local, a property write --
    #         silently replaces the serialized output with an unrelated value,
    #         and the residue drain then physically drops the real output.
    # INV-B:: an arm that emits an output AND leaves any other slot the parent
    #         can still name -- a property write anywhere in the arm, or a
    #         rebound local that is still read after the +if+ -- leaves 2+
    #         results against the ONE stack-map name the stack lowerer
    #         registers, desyncing the parent stack by a slot from there on.
    #
    # Neither is visible off-chain, so both shipped as permanently unspendable
    # locking scripts. Refuse at compile time rather than emit one. See
    # packages/runar-testing/src/__tests__/branch-output-terminal-value-vm.test.ts
    # for the real-Script-VM proof of each shape.
    #
    # The clauses are checked in a fixed order so all seven tiers report the same
    # reason for a source that trips more than one.
    def self._branch_output_rejection_reason(
      then_ctx, else_ctx, then_output_bytes, else_output_bytes, merged_locals, reads_after
    )
      # 1. Two or more merged locals: normalising them would need a
      #    multi-result +if+ node, and the arms' single value is already the
      #    output concat.
      if merged_locals.length >= 2
        return "merges #{merged_locals.length} local variables " \
               "(#{merged_locals.join(', ')})"
      end

      arms = [["then", then_ctx, then_output_bytes], ["else", else_ctx, else_output_bytes]]

      # 2. INV-A: the arm's terminal binding must BE its output bytes.
      arms.each do |label, branch_ctx, output_bytes|
        if branch_ctx.bindings.empty? || branch_ctx.bindings.last.name != output_bytes
          return "continues past its output in the #{label}-branch"
        end
      end

      # 3. INV-B: a property write leaves a slot the parent can still name,
      #    wherever in the arm it sits.
      written_props = []
      arms.each { |_, branch_ctx, _| _collect_updated_props(branch_ctx.bindings, branch_ctx, written_props) }
      unless written_props.empty?
        return "assigns contract properties (#{written_props.join(', ')}) inside the branch"
      end

      # 4. INV-B: a rebound local that survives the +if+ is protected from being
      #    rolled away, so the arm ends one slot deeper than lowerIf accounts
      #    for.
      # N-016 / N-046: the source spelling is everything before the first `@`.
      live_merged = merged_locals.select { |name| reads_after.include?(name.split("@", 2).first) }
      unless live_merged.empty?
        return "reassigns local variables read after it (#{live_merged.join(', ')})"
      end

      nil
    end

    # Append every property name an ANF binding list assigns, including the ones
    # nested inside an +if+ arm or a +loop+ body -- a nested write is just as
    # much a named slot the enclosing arm leaves behind -- and the ones a private
    # method called from it makes, itself or through the methods it calls. Stack
    # lowering inlines that method into the arm, so its writes are slots of the
    # arm too: left out of the declared results, the trim to them dropped the new
    # value and the continuation committed to the old one.
    def self._collect_updated_props(bindings, ctx, out)
      bindings.each do |binding|
        value = binding.value
        case value.kind
        when "update_prop"
          out << value.name unless out.include?(value.name)
        when "if"
          _collect_updated_props(value.then || [], ctx, out)
          _collect_updated_props(value.else_ || [], ctx, out)
        when "loop"
          _collect_updated_props(value.body || [], ctx, out)
        when "method_call"
          out.concat(ctx.props_written_by(value.method) - out)
        end
      end
    end

    # @param value_ref [String]
    # @return [IR::ANFValue]
    # F-024 (R14): the one diagnostic every tier emits for a misplaced continuationAmount().
    CONTINUATION_AMOUNT_UNAVAILABLE =
      "continuationAmount() is only available in a public StatefulSmartContract method whose state " \
      "continues through the default single-output continuation (it mutates state or emits a data " \
      "output, and does not call addOutput/addRawOutput)"

    def self._make_assert(value_ref)
      raw = JSON.generate(value_ref)
      IR::ANFValue.new(kind: "assert").tap do |v|
        v.raw_value = raw
        v.value_ref = value_ref
      end
    end

    # Build the auto-injected stateful-continuation hash-equality assert.
    # Carries +is_auto_injected_state_check = true+ so off-chain SDK
    # interpreters can skip the equality check via a direct marker lookup
    # instead of structural / taint heuristics that misfire on developer
    # code with identical IR shape (covenant rules).
    # @param value_ref [String]
    # @return [IR::ANFValue]
    def self._make_auto_injected_state_check_assert(value_ref)
      raw = JSON.generate(value_ref)
      IR::ANFValue.new(kind: "assert").tap do |v|
        v.raw_value = raw
        v.value_ref = value_ref
        v.is_auto_injected_state_check = true
      end
    end

    # @param name [String]
    # @param value_ref [String]
    # @return [IR::ANFValue]
    def self._make_update_prop(name, value_ref)
      raw = JSON.generate(value_ref)
      IR::ANFValue.new(kind: "update_prop").tap do |v|
        v.name = name
        v.raw_value = raw
        v.value_ref = value_ref
      end
    end

    # -------------------------------------------------------------------
    # Continuation-shape AST descent (shared by all three effect walkers)
    # -------------------------------------------------------------------
    #
    # Ports the descent of the reference +side_effect_summary+ module
    # (packages/runar-compiler/src/passes/side-effect-summary.ts and the Go /
    # Rust / Python peers). CL-BUG-155: the three walkers below used to visit
    # only ExpressionStmt / IfStmt-bodies / ForStmt-body / ReturnStmt, so a
    # side effect reachable through a variable-declaration initialiser, an
    # if-condition, a loop header, an assignment's value or a call argument
    # never reached the continuation-shape decision. Both failure modes are
    # unsafe: an output intrinsic behind an initialiser makes the body load
    # +_changePKH+ that the header never declared (stack lowering refuses),
    # and a state mutation behind one silently marks the method TERMINAL, so
    # the deployed script carries no continuation covenant at all.

    # Child STATEMENTS of a statement, in reference-walk order.
    # @return [Array<Statement>]
    def self._child_statements(stmt)
      if stmt.is_a?(IfStmt)
        return (stmt.then || []) + (stmt.else_ || [])
      end
      if stmt.is_a?(ForStmt)
        # The loop header is walked too: an effect can hide in init or update.
        return [stmt.init, stmt.update].compact + (stmt.body || [])
      end
      []
    end
    private_class_method :_child_statements

    # Child EXPRESSIONS carried directly by a statement.
    # @return [Array<Expression>]
    def self._statement_expressions(stmt)
      return [stmt.target, stmt.value].compact if stmt.is_a?(AssignmentStmt)
      return [stmt.expr].compact if stmt.is_a?(ExpressionStmt)
      return [stmt.condition].compact if stmt.is_a?(IfStmt)
      return [stmt.condition].compact if stmt.is_a?(ForStmt)
      # parser_ruby promotes a private method's trailing ExpressionStmt to a
      # ReturnStmt for implicit-return semantics, so effects land here too.
      return [stmt.value].compact if stmt.is_a?(ReturnStmt)
      return [stmt.init].compact if stmt.is_a?(VariableDeclStmt)
      []
    end
    private_class_method :_statement_expressions

    # Child EXPRESSIONS of an expression. Mirrors the reference +collectExpr+
    # descent exactly, including an increment/decrement operand (F-0177: a
    # call can hide in it, as in `this.arr[this.h()]++`).
    # @return [Array<Expression>]
    def self._child_expressions(expr)
      if expr.is_a?(CallExpr)
        kids = (expr.args || []).dup
        # The callee subexpression can hold nested calls / member chains.
        # An Identifier callee has no children, so skip it.
        kids << expr.callee if expr.callee && !expr.callee.is_a?(Identifier)
        return kids
      end
      return [expr.left, expr.right].compact if expr.is_a?(BinaryExpr)
      return [expr.operand].compact if expr.is_a?(UnaryExpr) || expr.is_a?(IncrementExpr) || expr.is_a?(DecrementExpr)
      if expr.is_a?(TernaryExpr)
        return [expr.condition, expr.consequent, expr.alternate].compact
      end
      return [expr.object, expr.index].compact if expr.is_a?(IndexAccessExpr)
      return [expr.object].compact if expr.is_a?(MemberExpr)
      return (expr.elements || []).compact if expr.is_a?(ArrayLiteralExpr)
      []
    end
    private_class_method :_child_expressions

    # -------------------------------------------------------------------
    # State mutation analysis
    # -------------------------------------------------------------------

    # N-264: the private-method bodies a cross-call predicate below still has
    # to scan, each at most once.
    class CalleeQueue
      attr_reader :pending

      def initialize(seen)
        @visited = seen.dup
        @pending = []
      end

      def enqueue(target)
        return if target.nil? || @visited.include?(target.name)

        @visited.add(target.name)
        @pending << (target.body || [])
      end
    end

    # Determine whether a method mutates any mutable (non-readonly) property.
    # Conservative: if ANY code path can mutate state, returns true. Walks
    # the private-method call graph so a public method that delegates the
    # mutation to a private helper is correctly classified — fix for the
    # 2026-04-30 audit's F1 finding.
    def self._method_mutates_state(method, contract)
      mutable_props = Set.new
      contract.properties.each do |p|
        mutable_props.add(p.name) unless p.readonly
      end
      return false if mutable_props.empty?
      _body_mutates_state(method.body, mutable_props, contract, [].to_set)
    end
    private_class_method :_method_mutates_state

    # The properties +method+ writes, itself or through the private methods it
    # calls, in contract declaration order.
    def self._props_written_by(method, contract)
      return [] if method.nil?

      contract.properties.reject(&:readonly).map(&:name).select do |name|
        _body_mutates_state(method.body, [name].to_set, contract, [].to_set)
      end
    end

    # @param stmts [Array<Statement>]
    # @param mutable_props [Set<String>]
    # @param contract [ContractNode]
    # @param seen [Set<String>] private methods currently on the recursion stack
    # @return [Boolean]
    def self._body_mutates_state(stmts, mutable_props, contract, seen)
      # N-264: a called private method's body is QUEUED, not recursed into
      # from the middle of the caller's statement walk. A chain of D helpers
      # that each call the next under K nested ifs held D*K frames at once and
      # overflowed. Plain reachability, exactly what the recursive walk (which
      # pruned a method only when already on the current call path) answered.
      q = CalleeQueue.new(seen)
      nxt = stmts
      until nxt.nil?
        return true if nxt.any? { |stmt| _stmt_mutates_state(stmt, mutable_props, contract, q) }

        nxt = q.pending.shift
      end
      false
    end
    private_class_method :_body_mutates_state

    # @return [Boolean]
    def self._stmt_mutates_state(stmt, mutable_props, contract, q)
      if stmt.is_a?(AssignmentStmt) && stmt.target.is_a?(PropertyAccessExpr) &&
         mutable_props.include?(stmt.target.property)
        return true
      end

      return true if _statement_expressions(stmt).any? { |e|
        _expr_mutates_state(e, mutable_props, contract, q)
      }
      _child_statements(stmt).any? { |s| _stmt_mutates_state(s, mutable_props, contract, q) }
    end
    private_class_method :_stmt_mutates_state

    # @return [Boolean]
    def self._expr_mutates_state(expr, mutable_props, contract, q)
      return false if expr.nil?
      if expr.is_a?(IncrementExpr) || expr.is_a?(DecrementExpr)
        return true if expr.operand.is_a?(PropertyAccessExpr) &&
                       mutable_props.include?(expr.operand.property)
        # F-0177: otherwise fall through and descend into the operand, which
        # can hold a call to a state-writing helper.
      end
      if expr.is_a?(CallExpr)
        target = _resolve_private_method(expr.callee, contract)
        q.enqueue(target)
      end
      _child_expressions(expr).any? { |e| _expr_mutates_state(e, mutable_props, contract, q) }
    end
    private_class_method :_expr_mutates_state

    # Resolve a CallExpr callee to a private method on the contract, or
    # nil if the callee is a builtin / external / unresolved.
    def self._resolve_private_method(callee, contract)
      return nil if callee.nil?
      name =
        if callee.is_a?(PropertyAccessExpr)
          callee.property
        elsif callee.is_a?(MemberExpr)
          callee.property
        elsif callee.is_a?(Identifier)
          callee.name
        end
      return nil if name.nil?
      contract.methods.find { |m| m.name == name && m.visibility != "public" }
    end
    private_class_method :_resolve_private_method

    # -------------------------------------------------------------------
    # addOutput detection for determining change output necessity
    # -------------------------------------------------------------------

    # Check if a method body contains any this.addOutput() calls,
    # including those reachable via private-helper calls.
    def self._method_has_add_output(method, contract)
      _body_has_add_output(method.body, contract, [].to_set)
    end
    private_class_method :_method_has_add_output

    # @return [Boolean]
    def self._body_has_add_output(stmts, contract, seen)
      # N-264: a called private method's body is QUEUED, not recursed into
      # from the middle of the caller's statement walk. A chain of D helpers
      # that each call the next under K nested ifs held D*K frames at once and
      # overflowed. Plain reachability, exactly what the recursive walk (which
      # pruned a method only when already on the current call path) answered.
      q = CalleeQueue.new(seen)
      nxt = stmts
      until nxt.nil?
        return true if nxt.any? { |stmt| _stmt_has_add_output(stmt, contract, q) }

        nxt = q.pending.shift
      end
      false
    end
    private_class_method :_body_has_add_output

    # @return [Boolean]
    def self._stmt_has_add_output(stmt, contract, q)
      return true if _statement_expressions(stmt).any? { |e|
        _expr_has_add_output(e, contract, q)
      }
      _child_statements(stmt).any? { |s| _stmt_has_add_output(s, contract, q) }
    end
    private_class_method :_stmt_has_add_output

    # @return [Boolean]
    def self._expr_has_add_output(expr, contract, q)
      return false if expr.nil?
      if expr.is_a?(CallExpr)
        callee = expr.callee
        if callee.is_a?(PropertyAccessExpr) && %w[addOutput addRawOutput].include?(callee.property)
          return true
        end
        if callee.is_a?(MemberExpr) &&
           callee.object.is_a?(Identifier) &&
           callee.object.name == "this" &&
           %w[addOutput addRawOutput].include?(callee.property)
          return true
        end
        target = _resolve_private_method(callee, contract)
        q.enqueue(target)
      end
      _child_expressions(expr).any? { |e| _expr_has_add_output(e, contract, q) }
    end
    private_class_method :_expr_has_add_output

    # -------------------------------------------------------------------
    # addDataOutput detection (distinct from state outputs)
    # -------------------------------------------------------------------

    # Check if a method body contains any this.addDataOutput() calls,
    # including those reachable via private-helper calls.
    def self._method_has_add_data_output(method, contract)
      _body_has_add_data_output(method.body, contract, [].to_set)
    end
    private_class_method :_method_has_add_data_output

    # @return [Boolean]
    def self._body_has_add_data_output(stmts, contract, seen)
      # N-264: a called private method's body is QUEUED, not recursed into
      # from the middle of the caller's statement walk. A chain of D helpers
      # that each call the next under K nested ifs held D*K frames at once and
      # overflowed. Plain reachability, exactly what the recursive walk (which
      # pruned a method only when already on the current call path) answered.
      q = CalleeQueue.new(seen)
      nxt = stmts
      until nxt.nil?
        return true if nxt.any? { |stmt| _stmt_has_add_data_output(stmt, contract, q) }

        nxt = q.pending.shift
      end
      false
    end
    private_class_method :_body_has_add_data_output

    # @return [Boolean]
    def self._stmt_has_add_data_output(stmt, contract, q)
      return true if _statement_expressions(stmt).any? { |e|
        _expr_has_add_data_output(e, contract, q)
      }
      _child_statements(stmt).any? { |s| _stmt_has_add_data_output(s, contract, q) }
    end
    private_class_method :_stmt_has_add_data_output

    # @return [Boolean]
    def self._expr_has_add_data_output(expr, contract, q)
      return false if expr.nil?
      if expr.is_a?(CallExpr)
        callee = expr.callee
        if callee.is_a?(PropertyAccessExpr) && callee.property == "addDataOutput"
          return true
        end
        if callee.is_a?(MemberExpr) &&
           callee.object.is_a?(Identifier) &&
           callee.object.name == "this" &&
           callee.property == "addDataOutput"
          return true
        end
        target = _resolve_private_method(callee, contract)
        q.enqueue(target)
      end
      _child_expressions(expr).any? { |e| _expr_has_add_data_output(e, contract, q) }
    end
    private_class_method :_expr_has_add_data_output

    # -------------------------------------------------------------------
    # requireOutputP2PKH detection (recursive across private calls)
    # -------------------------------------------------------------------
    # F-075: consumed by typecheck.rb's requireOutputP2PKH output-layout
    # guards (together with the three predicates above) so the guards see the
    # same transitive effects the continuation is injected from.

    # True if +method+ (or a private helper it reaches) calls
    # requireOutputP2PKH(...); with +zero_only+, only a call whose output index
    # is the literal 0 counts.
    def self._method_calls_require_output_p2pkh(method, contract, zero_only)
      _body_calls_require_output_p2pkh(method.body, contract, zero_only, [].to_set)
    end
    private_class_method :_method_calls_require_output_p2pkh

    # @return [Boolean]
    def self._body_calls_require_output_p2pkh(stmts, contract, zero_only, seen)
      # N-264: a called private method's body is QUEUED, not recursed into
      # from the middle of the caller's statement walk. A chain of D helpers
      # that each call the next under K nested ifs held D*K frames at once and
      # overflowed. Plain reachability, exactly what the recursive walk (which
      # pruned a method only when already on the current call path) answered.
      q = CalleeQueue.new(seen)
      nxt = stmts
      until nxt.nil?
        return true if nxt.any? { |stmt| _stmt_calls_require_output_p2pkh(stmt, contract, zero_only, q) }

        nxt = q.pending.shift
      end
      false
    end
    private_class_method :_body_calls_require_output_p2pkh

    # @return [Boolean]
    def self._stmt_calls_require_output_p2pkh(stmt, contract, zero_only, q)
      return true if _statement_expressions(stmt).any? { |e|
        _expr_calls_require_output_p2pkh(e, contract, zero_only, q)
      }
      _child_statements(stmt).any? { |s| _stmt_calls_require_output_p2pkh(s, contract, zero_only, q) }
    end
    private_class_method :_stmt_calls_require_output_p2pkh

    # @return [Boolean]
    def self._expr_calls_require_output_p2pkh(expr, contract, zero_only, q)
      return false if expr.nil?
      if expr.is_a?(CallExpr)
        callee = expr.callee
        if callee.is_a?(Identifier) && callee.name == "requireOutputP2PKH"
          return true unless zero_only
          idx = expr.args[0]
          return true if idx.is_a?(BigIntLiteral) && idx.value == 0
        end
        target = _resolve_private_method(callee, contract)
        q.enqueue(target)
      end
      _child_expressions(expr).any? { |e| _expr_calls_require_output_p2pkh(e, contract, zero_only, q) }
    end
    private_class_method :_expr_calls_require_output_p2pkh

    # N-315: true if +method+ (or a private helper it reaches) calls
    # extractPrevOutputScript(...). Consumed by should_inline_private? so the
    # auto-injected _prevOutScript_<i> witness lands on the public method.
    def self._method_calls_extract_prev_output_script(method, contract)
      q = CalleeQueue.new([].to_set)
      nxt = method.body
      until nxt.nil?
        return true if nxt.any? { |stmt| _stmt_calls_extract_prev_output_script(stmt, contract, q) }

        nxt = q.pending.shift
      end
      false
    end
    private_class_method :_method_calls_extract_prev_output_script

    # @return [Boolean]
    def self._stmt_calls_extract_prev_output_script(stmt, contract, q)
      return true if _statement_expressions(stmt).any? { |e|
        _expr_calls_extract_prev_output_script(e, contract, q)
      }
      _child_statements(stmt).any? { |s| _stmt_calls_extract_prev_output_script(s, contract, q) }
    end
    private_class_method :_stmt_calls_extract_prev_output_script

    # @return [Boolean]
    def self._expr_calls_extract_prev_output_script(expr, contract, q)
      return false if expr.nil?
      if expr.is_a?(CallExpr)
        callee = expr.callee
        return true if callee.is_a?(Identifier) && callee.name == "extractPrevOutputScript"
        target = _resolve_private_method(callee, contract)
        q.enqueue(target)
      end
      _child_expressions(expr).any? { |e| _expr_calls_extract_prev_output_script(e, contract, q) }
    end
    private_class_method :_expr_calls_extract_prev_output_script

    # -------------------------------------------------------------------
    # Loop shape extraction (#121)
    # -------------------------------------------------------------------

    # Resolve a for-statement's compile-time loop shape: start value, step
    # direction, and iteration count. Supports counting-up and counting-down
    # loops:
    #   for (let i = 0n; i < 10n; i++)  -> start 0, step +1, count 10
    #   for (let i = 1n; i <= 3n; i++)  -> start 1, step +1, count 3
    #   for (let i = 3n; i > 0n; i--)   -> start 3, step -1, count 3
    #   for (let i = 3n; i >= 1n; i--)  -> start 3, step -1, count 3
    #
    # The loop is unrolled +count+ times; on iteration +i+ the iterator holds
    # +start + i*step+. Start and bound must be compile-time integer literals.
    #
    # @param stmt [ForStmt]
    # @return [Hash] { start: Integer, step: Integer, count: Integer }
    def self._extract_loop_shape(stmt)
      start = _extract_bigint_value(stmt.init&.init)
      if start.nil?
        raise "Cannot determine loop start at compile time. " \
              "For-loop iterators must start at an integer literal."
      end

      unless stmt.condition.is_a?(BinaryExpr)
        raise "Cannot determine loop bound at compile time. For-loop bounds must be integer literals."
      end
      # W4 backstop. The user-facing refusal lives in the validator, which is
      # where a located diagnostic belongs -- but ANF lowering is reachable
      # without it, and then the count comes from `bound - start` while the
      # condition tests something else entirely: `i + 1n < 2n` runs once in the
      # source language and twice here.
      iter_name = stmt.init&.name.to_s
      left = stmt.condition.left
      unless left.is_a?(Identifier) && left.name == iter_name
        raise "For loop condition must compare the loop variable '#{iter_name}' to a " \
              "compile-time constant; the left-hand side is not the iterator, so the " \
              "unrolled trip count would not be the one the source asks for."
      end

      op = stmt.condition.op
      bound = _extract_bigint_value(stmt.condition.right)
      if bound.nil?
        raise "Cannot determine loop bound at compile time. For-loop bounds must be integer literals."
      end

      step = _extract_loop_step(stmt)

      # Count = number of iterations before the condition first turns false.
      if step == 1
        case op
        when "<"  then count = bound - start
        when "<=" then count = bound - start + 1
        else
          raise "For loop counting up (i++) must use '<' or '<=' (got '#{op}')."
        end
      else
        case op
        when ">"  then count = start - bound
        when ">=" then count = start - bound + 1
        else
          raise "For loop counting down (i--) must use '>' or '>=' (got '#{op}')."
        end
      end

      # Bound the arbitrary-precision count BEFORE handing it to the unroller.
      # Ruby Integers do not truncate, so `[0, count].max` faithfully preserves
      # a bound of 10**20 and the unroller then tries to honour it — a hang, not
      # a diagnostic. MAX_LOOP_COUNT already bounded loop counts arriving on the
      # `--ir` path; a loop written in source deserves the same ceiling.
      # CL-BUG-088.
      max_count = ::RunarCompiler::IR::MAX_LOOP_COUNT
      if count > max_count
        raise "For loop unrolls to #{count} iterations, " \
              "exceeding the maximum loop count of #{max_count}."
      end

      { start: start, step: step, count: [0, count].max }
    end

    # Determine the iterator step direction (+1 / -1) from the for-statement's
    # update clause, falling back to the condition direction. Only unit steps
    # are supported.
    #
    # @param stmt [ForStmt]
    # @return [Integer] +1 or -1
    def self._extract_loop_step(stmt)
      update = stmt.update
      if update.is_a?(ExpressionStmt)
        e = update.expr
        return 1 if e.is_a?(IncrementExpr)
        return -1 if e.is_a?(DecrementExpr)
      end
      # `i += 1` / `i -= 1` reach the AST as `i = i + 1` / `i = i - 1` (zig,
      # java and go surfaces). Read the direction off the operator rather than
      # guessing it from the comparison: `while (i < 3) : (i -= 1)` never
      # terminates in the source, and taking the sign from `<` compiled it as
      # an upward three-lap loop. With the operator's sign the count
      # computation refuses the mismatch, as it does for `i--` under `<` and as
      # the Rust (R-029) and Zig tiers already did (F-0053).
      if update.is_a?(AssignmentStmt) && update.value.is_a?(BinaryExpr)
        return 1 if update.value.op == "+"
        return -1 if update.value.op == "-"
      end
      # Fall back to the comparison direction for the effect-free no-op
      # sentinel a while-shaped frontend synthesizes when the source carries no
      # continue expression: `<`/`<=` counts up, `>`/`>=` counts down.
      if stmt.condition.is_a?(BinaryExpr)
        op = stmt.condition.op
        return -1 if op == ">" || op == ">="
      end
      1
    end

    # @param expr [Expression, nil]
    # @return [Integer, nil]
    def self._extract_bigint_value(expr)
      return nil if expr.nil?
      return expr.value if expr.is_a?(BigIntLiteral)
      if expr.is_a?(UnaryExpr) && expr.op == "-"
        inner = _extract_bigint_value(expr.operand)
        return -inner unless inner.nil?
      end
      nil
    end
    private_class_method :_extract_bigint_value

    # -------------------------------------------------------------------
    # Helpers
    # -------------------------------------------------------------------

    # Check whether a statement list always terminates with a return statement.
    # @param stmts [Array<Statement>]
    # @return [Boolean]
    def self._branch_ends_with_return(stmts)
      return false if stmts.nil? || stmts.empty?
      last = stmts.last
      return true if last.is_a?(ReturnStmt)
      # Also handle if-else where both branches return
      if last.is_a?(IfStmt) && last.else_ && last.else_.any?
        return _branch_ends_with_return(last.then) && _branch_ends_with_return(last.else_)
      end
      false
    end

    # Convert a type node to its string representation.
    # @param node [TypeNode, nil]
    # @return [String]
    def self._type_node_to_string(node)
      return "<unknown>" if node.nil?
      return node.name if node.is_a?(PrimitiveType)
      return "#{_type_node_to_string(node.element)}[]" if node.is_a?(FixedArrayType)
      return node.name if node.is_a?(CustomType)
      "<unknown>"
    end

    # -------------------------------------------------------------------
    # Post-ANF pass: lift update_prop from if-else branches
    # -------------------------------------------------------------------
    #
    # Mirrors the TypeScript reference compiler's liftBranchUpdateProps.
    # Transforms if-else chains where each branch ends with update_prop
    # into flat conditional assignments. This is critical for stateful
    # contracts because Bitcoin Script requires ALL state fields to be
    # explicitly on the stack after method execution.
    #
    # Before:
    #   if (pos === 0) { this.c0 = turn; }
    #   else if (pos === 1) { this.c1 = turn; }
    #   else { assert(false); }
    #
    # After:
    #   this.c0 = (pos === 0)            ? turn : this.c0;
    #   this.c1 = (!cond0 && pos === 1)  ? turn : this.c1;

    # Find the max temp index (e.g. t47 -> 47) in a binding tree.
    def self._max_temp_index(bindings)
      max = -1
      bindings.each do |b|
        if b.name.match?(/\At\d+\z/)
          n = b.name[1..].to_i
          max = n if n > max
        end
        v = b.value
        if v.kind == "if"
          t = _max_temp_index(v.then || [])
          max = t if t > max
          e = _max_temp_index(v.else_ || [])
          max = e if e > max
        elsif v.kind == "loop"
          t = _max_temp_index(v.body || [])
          max = t if t > max
        end
      end
      max
    end
    private_class_method :_max_temp_index

    # Whether an arm prefix (or an else-if's condition setup) can be hoisted out
    # of its arm by `_lift_branch_update_props`: every binding is a pure
    # computation AND is bound to a compiler temp (`t<digits>`, the family
    # reserved-names refuses as a source identifier).
    #
    # The temp-name half is F-0027. The lift copies these bindings under FRESH
    # temp names, so a binding named after a local or a parameter slot -- a
    # reassignment such as `k = p + 5n` inside the arm -- stopped rebinding that
    # name, and the excluded `if` declared no results either: code after the
    # chain read the pre-branch value on every path (a guard bypass, or an
    # unspendable method). Such a chain is not lifted; its `if` declares
    # results like any other.
    def self._all_side_effect_free?(bindings)
      bindings.all? do |b|
        b.name.match?(/\At[0-9]+\z/) &&
          %w[load_prop load_param load_const bin_op unary_op].include?(b.value.kind)
      end
    end
    private_class_method :_all_side_effect_free?

    # Binary operators that cannot fail when both operands are minimally
    # encoded numbers (or, for `===` / `!==` with result_type "bytes", any byte
    # strings: OP_EQUAL never fails), and whose result is again minimal:
    # OP_ADD / OP_SUB / OP_MUL (the number size limit is out of reach of any
    # practical spend), the comparisons, OP_BOOLAND / OP_BOOLOR. `+` on bytes
    # is OP_CAT and is not admitted.
    LIFT_SAFE_BIN_OPS = %w[+ - * === !== < > <= >= && ||].freeze

    # OP_NOT and OP_NEGATE: cannot fail on a minimal number, and return one.
    LIFT_SAFE_UNARY_OPS = %w[! -].freeze

    # A name no identifier can take: in `written`, it marks EVERY parameter as
    # rebound, so _cond_setup_cannot_abort? trusts no load_param.
    LIFT_ALL_PARAMS = "*params"

    # The `written` set a method's prefix starts from. A public method's
    # parameters are the spender's own pushes and its properties come from the
    # deserialized state, so nothing is seeded. A method that is not public (a
    # private helper that stays a method_call, or the constructor) receives
    # its parameters and the mutable property values from its caller, which
    # may pass a non-minimal number (`this.pick(sel, ~d)`, or `this.b = ~d`
    # before the call): every parameter and every mutable property counts as
    # rebound. Readonly properties and literals stay trusted.
    def self._lift_seed_written(untrusted, mutable)
      untrusted ? Set.new([LIFT_ALL_PARAMS, *mutable]) : Set.new
    end

    # The contract's mutable (non-readonly) property names, for
    # _lift_written_names.
    def self._lift_mutable_props(contract)
      contract.properties.reject(&:readonly).map(&:name)
    end

    # Adds to `into` the names a method prefix may have rebound: every binding
    # that is not a compiler temp (locals, reassigned parameters, merge temps)
    # and every property an update_prop writes, at any depth. A load_param or
    # load_prop of such a name reads whatever was stored there, which need not
    # be a minimal number (`d = ~d`, `this.b = ~d`). A method_call (a private
    # helper that stays a call) can write any mutable property, so it counts
    # as writing all of `mutable`.
    def self._lift_written_names(bindings, mutable, into)
      bindings.each do |b|
        into << b.name unless b.name.match?(/\At[0-9]+\z/)
        v = b.value
        case v.kind
        when "update_prop" then into << v.name
        when "method_call" then into.merge(mutable)
        when "if"
          _lift_written_names(v.then || [], mutable, into)
          _lift_written_names(v.else_ || [], mutable, into)
        when "loop" then _lift_written_names(v.body || [], mutable, into)
        end
      end
      into
    end

    # F-0169: whether an else-if's condition setup provably cannot abort the
    # script. The lift hoists that setup in front of the whole chain, so it
    # runs on paths where an earlier condition held and the source never
    # evaluates it: `if (d == 0) {...} else if (100 / d > 5) {...}` divided by
    # zero for d = 0, and `const x = ~d; ... else if (x > 5)` fed a non-minimal
    # number to OP_GREATERTHAN. Fail-closed: every binding must be a literal, a
    # read of a parameter or property that `written` shows was not rebound
    # before the chain, or a LIFT_SAFE operator over operands bound earlier in
    # this same setup. Anything else (`/`, `%`, shifts, bitwise ops, `~`, a
    # `@ref` alias, a local, an outer temp, a call) keeps the chain un-lifted:
    # it lowers as a nested `if` with declared results, which keeps the
    # condition inside its arm.
    def self._cond_setup_cannot_abort?(bindings, written)
      own = {}
      bindings.each do |b|
        v = b.value
        ok =
          case v.kind
          when "load_const"
            raw = v.const_string.nil? ? v.raw_value : v.const_string
            !(raw.is_a?(String) && raw.start_with?("@ref:"))
          when "load_param"
            !written.include?(v.name) && !written.include?(LIFT_ALL_PARAMS)
          when "load_prop"
            !written.include?(v.name)
          when "bin_op"
            LIFT_SAFE_BIN_OPS.include?(v.op) &&
              !(v.op == "+" && v.result_type == "bytes") &&
              own.key?(v.left) && own.key?(v.right)
          when "unary_op"
            LIFT_SAFE_UNARY_OPS.include?(v.op) && own.key?(v.operand)
          else
            false
          end
        return false unless ok

        own[b.name] = true
      end
      true
    end
    private_class_method :_cond_setup_cannot_abort?

    # Extract the update_prop target from a branch's last binding.
    # Returns { prop_name:, value_bindings:, value_ref:, update_loc: } or nil.
    # update_loc (N-350) is the original update_prop statement's source_loc.
    def self._extract_branch_update(bindings)
      return nil if bindings.empty?

      last = bindings.last
      return nil unless last.value.kind == "update_prop"

      value_bindings = bindings[0...-1]
      return nil unless _all_side_effect_free?(value_bindings)

      {
        prop_name: last.value.name,
        value_bindings: value_bindings,
        value_ref: last.value.value_ref || last.value.raw_value,
        update_loc: last.source_loc
      }
    end
    private_class_method :_extract_branch_update

    # Check if an else branch is just assert(false) — unreachable dead code.
    def self._assert_false_else?(bindings)
      return false if bindings.empty?

      last = bindings.last
      return false unless last.value.kind == "assert"

      assert_ref = last.value.value_ref || last.value.raw_value
      ref_binding = bindings.find { |b| b.name == assert_ref }
      if ref_binding && ref_binding.value.kind == "load_const"
        # Check raw_value (JSON false literal) or const_bool (decoded boolean)
        return true if ref_binding.value.raw_value == false
        return true if ref_binding.value.const_bool == false
      end

      false
    end
    private_class_method :_assert_false_else?

    # An arm with its declared-results block removed.
    #
    # +_append_branch_results+ adds exactly <tt>2 * results.length</tt> trailing
    # bindings to each arm of an +if+ that declares results. They are a
    # materialisation mechanism, not program logic, and they hide the arm's real
    # shape from this pass. A dispatch chain's deepest +if+ is nested by
    # definition, so it declares results; without this the enclosing chain stops
    # being recognised and TicTacToe's position dispatch loses the C20 lift (an
    # unspendable +move+ script).
    def self._strip_declared_results(bindings, results)
      n = results.nil? ? 0 : results.length
      return bindings if n.zero?

      cut = bindings.length - (2 * n)
      cut = 0 if cut.negative?
      bindings[0...cut]
    end
    private_class_method :_strip_declared_results

    # Recursively collect update branches from a nested if-else chain.
    def self._collect_update_branches(if_cond, then_bindings, else_bindings, written)
      then_update = _extract_branch_update(then_bindings)
      return nil unless then_update

      branches = [{
        cond_setup_bindings: [],
        cond_ref: if_cond,
        **then_update
      }]

      return nil if else_bindings.nil? || else_bindings.empty?

      # Check if else is another if (else-if chain)
      last_else = else_bindings.last
      if last_else.value.kind == "if"
        inner_if = last_else.value
        cond_setup = else_bindings[0...-1]
        return nil unless _all_side_effect_free?(cond_setup)
        return nil unless _cond_setup_cannot_abort?(cond_setup, written)

        inner_branches = _collect_update_branches(
          inner_if.cond,
          _strip_declared_results(inner_if.then || [], inner_if.results),
          _strip_declared_results(inner_if.else_ || [], inner_if.results),
          written
        )
        return nil unless inner_branches

        # Prepend condition setup to first inner branch
        inner_branches[0][:cond_setup_bindings] =
          cond_setup + inner_branches[0][:cond_setup_bindings]
        branches.concat(inner_branches)
        return branches
      end

      # Otherwise, else branch should end with update_prop (final else)
      else_update = _extract_branch_update(else_bindings)
      if else_update
        branches << { cond_setup_bindings: [], cond_ref: nil, **else_update }
        return branches
      end

      # Handle unreachable else: assert(false) as dead code
      return branches if _assert_false_else?(else_bindings)

      nil
    end
    private_class_method :_collect_update_branches

    # Remap temp references in an ANF value according to a name mapping.
    def self._remap_value_refs(value, map)
      r = ->(ref) { map[ref] || ref }

      case value.kind
      when "load_param", "load_prop", "get_state_script"
        value
      when "load_const"
        # N-024: the alias target lives in +const_string+ (the decoded value),
        # not +raw_value+ -- +_make_load_const_string+ JSON-encodes raw_value
        # (so a "@ref:t15" alias is stored there as the 11-char string
        # `"@ref:t15"`, quote marks included, which never matches a bare
        # `start_with?("@ref:")`). const_string holds the undecorated value in
        # BOTH construction paths (freshly made here, and loaded from --ir via
        # IR::_decode_const_value), matching the check stack.rb's
        # _lower_load_const uses to resolve the same alias at codegen time.
        # Checking raw_value left every "@ref:"-aliased load_const inside a
        # lifted branch (e.g. a reassigned local referenced by the branch's
        # final property update) silently unremapped, pointing at a pre-lift
        # temp name stack lowering could never find.
        if value.const_string.is_a?(String) && value.const_string.start_with?("@ref:")
          target = value.const_string[5..]
          remapped = map[target]
          if remapped
            new_v = _clone_anf_value(value)
            new_ref = "@ref:#{remapped}"
            new_v.const_string = new_ref
            new_v.raw_value = JSON.generate(new_ref)
            return new_v
          end
        end
        value
      when "bin_op"
        new_v = _clone_anf_value(value)
        new_v.left = r.call(value.left)
        new_v.right = r.call(value.right)
        new_v
      when "unary_op"
        new_v = _clone_anf_value(value)
        new_v.operand = r.call(value.operand)
        new_v
      when "call"
        new_v = _clone_anf_value(value)
        new_v.args = (value.args || []).map { |a| r.call(a) }
        new_v
      when "method_call"
        new_v = _clone_anf_value(value)
        new_v.object = r.call(value.object)
        new_v.args = (value.args || []).map { |a| r.call(a) }
        new_v
      when "assert"
        new_v = _clone_anf_value(value)
        ref = value.value_ref || value.raw_value
        new_v.value_ref = r.call(ref) if ref
        new_v.raw_value = r.call(ref) if ref
        new_v
      when "update_prop"
        new_v = _clone_anf_value(value)
        ref = value.value_ref || value.raw_value
        new_v.value_ref = r.call(ref) if ref
        new_v.raw_value = r.call(ref) if ref
        new_v
      when "if"
        new_v = _clone_anf_value(value)
        new_v.cond = r.call(value.cond)
        new_v
      when "check_preimage", "deserialize_state"
        new_v = _clone_anf_value(value)
        new_v.preimage = r.call(value.preimage)
        new_v
      when "add_output"
        new_v = _clone_anf_value(value)
        new_v.satoshis = r.call(value.satoshis)
        new_v.state_values = (value.state_values || []).map { |s| r.call(s) }
        new_v.preimage = r.call(value.preimage)
        new_v
      when "add_raw_output"
        new_v = _clone_anf_value(value)
        new_v.satoshis = r.call(value.satoshis)
        new_v.script_bytes = r.call(value.script_bytes)
        new_v
      when "add_data_output"
        new_v = _clone_anf_value(value)
        new_v.satoshis = r.call(value.satoshis)
        new_v.script_bytes = r.call(value.script_bytes)
        new_v
      when "loop"
        # No top-level refs to remap (body is walked by the caller).
        value
      when "array_literal"
        new_v = _clone_anf_value(value)
        new_v.elements = (value.elements || []).map { |e| r.call(e) }
        new_v
      when "raw_script"
        # Opaque byte span -- no SSA operand refs to remap.
        value
      else
        # Exhaustiveness guard. If a new ANFValue variant is added without
        # wiring it through this dispatch, fail loudly so the regression is
        # caught at the first call site instead of corrupting downstream IR.
        raise ::RunarCompiler::IR::UnknownANFKindError.new(value.kind, "anf-lower.remapValueRefs")
      end
    end
    private_class_method :_remap_value_refs

    # Shallow clone an ANFValue.
    def self._clone_anf_value(v)
      new_v = IR::ANFValue.new(kind: v.kind)
      new_v.name = v.name
      new_v.raw_value = v.raw_value
      new_v.const_string = v.const_string
      new_v.const_big_int = v.const_big_int
      new_v.const_bool = v.const_bool
      new_v.const_int = v.const_int
      new_v.op = v.op
      new_v.left = v.left
      new_v.right = v.right
      new_v.result_type = v.result_type
      new_v.operand = v.operand
      new_v.func = v.func
      new_v.args = v.args
      new_v.object = v.object
      new_v.method = v.method
      new_v.cond = v.cond
      new_v.then = v.then
      new_v.else_ = v.else_
      new_v.count = v.count
      new_v.iter_var = v.iter_var
      new_v.body = v.body
      new_v.start = v.start
      new_v.step = v.step
      new_v.value_ref = v.value_ref
      new_v.preimage = v.preimage
      new_v.satoshis = v.satoshis
      new_v.state_values = v.state_values
      new_v.script_bytes = v.script_bytes
      new_v.elements = v.elements
      new_v.bytes = v.bytes
      new_v.in_arity = v.in_arity
      new_v.out_arity = v.out_arity
      new_v
    end
    private_class_method :_clone_anf_value

    # N-261: mirrors the TS reference's +dropTerminalIfResults+. A TERMINAL
    # +if+ (the last binding of a public method body, or recursively of an arm
    # of a terminal +if+ -- the rule stack lowering uses for terminal_assert)
    # carries no results. Its arms' final asserts are the script's verdict, so
    # nothing reads a merged local afterwards, but the _append_branch_results
    # block sat AFTER the assert and every tier refused the legal
    # +let k = 0n; if (c) { k = 1n; assert(a); } else { k = 2n; assert(b); }+.
    # Strips exactly that block (N +__merge$i+ copies then N rebinds of LOCAL
    # results) and the results list; any other shape is left alone. In place.
    def self._drop_terminal_if_results(bindings)
      return if bindings.nil? || bindings.empty?
      node = bindings[-1].value
      return unless node.kind == "if"
      then_arm = node.then || []
      else_arm = node.else_ || []
      results = node.results || []
      n = results.length
      if n > 0
        const_ref = ->(v, want) { v.kind == "load_const" && v.const_string == want }
        is_block = lambda do |arm|
          return false if arm.length < 2 * n
          block = arm[(arm.length - 2 * n)..]
          results.each_with_index.all? do |name, i|
            temp = "#{IR::MERGED_LOCAL_TEMP_PREFIX}#{i}"
            block[i].name == temp && const_ref.call(block[i].value, "@ref:#{name}") &&
              block[n + i].name == name && const_ref.call(block[n + i].value, "@ref:#{temp}")
          end
        end
        if is_block.call(then_arm) && is_block.call(else_arm)
          then_arm.pop(2 * n)
          else_arm.pop(2 * n)
          node.results = nil
        end
      end
      _drop_terminal_if_results(then_arm)
      _drop_terminal_if_results(else_arm)
    end
    private_class_method :_drop_terminal_if_results

    # Transform if-bindings whose branches all end with update_prop into
    # flat conditional assignments.
    def self._lift_branch_update_props(bindings, mutable, untrusted)
      next_idx = _max_temp_index(bindings) + 1
      fresh = -> { name = "t#{next_idx}"; next_idx += 1; name }

      result = []
      # F-0169: names rebound by the bindings before the current one.
      written = _lift_seed_written(untrusted, mutable)

      bindings.each do |binding|
        unless binding.value.kind == "if"
          _lift_written_names([binding], mutable, written)
          result << binding
          next
        end

        if_val = binding.value
        # N-350: the rewrite replaces this located `if`; keep its location on
        # the shared condition temporaries, and each branch's own update
        # statement location on that branch's synthesized bindings (Java F-188).
        if_loc = binding.source_loc
        branches = _collect_update_branches(
          if_val.cond,
          _strip_declared_results(if_val.then || [], if_val.results),
          _strip_declared_results(if_val.else_ || [], if_val.results),
          written
        )
        # Only now: the chain's own names are not part of its prefix.
        _lift_written_names([binding], mutable, written)

        unless branches && branches.length >= 2
          result << binding
          next
        end

        # --- Transform: flatten into conditional assignments ---

        # 1. Hoist condition setup bindings with fresh names
        name_map = {}
        cond_refs = []

        branches.each do |branch|
          branch[:cond_setup_bindings].each do |csb|
            new_name = fresh.call
            name_map[csb.name] = new_name
            result << IR::ANFBinding.new(
              name: new_name,
              value: _remap_value_refs(csb.value, name_map),
              source_loc: csb.source_loc || if_loc
            )
          end
          cond_refs << (branch[:cond_ref] ? (name_map[branch[:cond_ref]] || branch[:cond_ref]) : nil)
        end

        # 2. Compute effective condition for each branch
        effective_conds = []
        negated_conds = []

        branches.each_with_index do |_branch, i|
          if i == 0
            effective_conds << cond_refs[0]
            next
          end

          # Negate any prior conditions not yet negated
          (negated_conds.length...i).each do |j|
            next if cond_refs[j].nil?

            neg_name = fresh.call
            result << IR::ANFBinding.new(
              name: neg_name,
              value: IR::ANFValue.new(kind: "unary_op").tap do |v|
                v.op = "!"
                v.operand = cond_refs[j]
              end,
              source_loc: if_loc
            )
            negated_conds << neg_name
          end

          # AND all negated conditions together
          and_ref = negated_conds[0]
          (1...[i, negated_conds.length].min).each do |j|
            and_name = fresh.call
            result << IR::ANFBinding.new(
              name: and_name,
              value: IR::ANFValue.new(kind: "bin_op").tap do |v|
                v.op = "&&"
                v.left = and_ref
                v.right = negated_conds[j]
              end,
              source_loc: if_loc
            )
            and_ref = and_name
          end

          if cond_refs[i]
            # Middle branch: AND with own condition
            final_name = fresh.call
            result << IR::ANFBinding.new(
              name: final_name,
              value: IR::ANFValue.new(kind: "bin_op").tap do |v|
                v.op = "&&"
                v.left = and_ref
                v.right = cond_refs[i]
              end,
              source_loc: if_loc
            )
            effective_conds << final_name
          else
            # Final else: just the AND of negations
            effective_conds << and_ref
          end
        end

        # 2b. C20 -- preserve a dropped terminal `assert(false)` else.
        #
        # `_collect_update_branches` flattens a dispatch chain whose branches
        # each end in a single `update_prop` into this conditional-assignment
        # form. When the chain's terminal else is `assert(false)` it returns the
        # branches WITHOUT a catch-all final branch (every branch keeps a
        # non-nil cond_ref), dropping the abort. That assert(false) is the only
        # thing rejecting a selector value matching no branch: without it, an
        # unmatched selector leaves every property at its old value -- a
        # spendable NO-OP state continuation instead of a failed script (a
        # funds-safety bug). A real final else (`else { prop = ... }`) instead
        # yields a catch-all branch with a nil cond_ref and needs no guard. So
        # re-introduce the abort as `assert(cond0 || cond1 || ... || cond_{N-1})`
        # iff there is no catch-all (the last branch keeps a non-nil cond_ref).
        has_catch_all_else = branches.last[:cond_ref].nil?
        unless has_catch_all_else
          or_ref = cond_refs[0]
          (1...cond_refs.length).each do |i|
            or_name = fresh.call
            result << IR::ANFBinding.new(
              name: or_name,
              value: IR::ANFValue.new(kind: "bin_op").tap do |v|
                v.op = "||"
                v.left = or_ref
                v.right = cond_refs[i]
              end,
              source_loc: if_loc
            )
            or_ref = or_name
          end
          result << IR::ANFBinding.new(
            name: fresh.call,
            value: _make_assert(or_ref),
            source_loc: if_loc
          )
        end

        # 3. For each branch, emit: load_old, conditional if-expression, update_prop
        branches.each_with_index do |branch, i|
          branch_loc = branch[:update_loc] || if_loc

          # Load old property value
          old_prop_ref = fresh.call
          result << IR::ANFBinding.new(
            name: old_prop_ref,
            value: IR::ANFValue.new(kind: "load_prop").tap { |v| v.name = branch[:prop_name] },
            source_loc: branch_loc
          )

          # Remap value bindings for the then-branch
          branch_map = name_map.dup
          then_bindings = []
          branch[:value_bindings].each do |vb|
            new_name = fresh.call
            branch_map[vb.name] = new_name
            then_bindings << IR::ANFBinding.new(
              name: new_name,
              value: _remap_value_refs(vb.value, branch_map),
              source_loc: vb.source_loc || branch_loc
            )
          end

          # An arm's VALUE is its LAST binding. value_bindings is everything
          # before the original update_prop, which ends on the assigned value
          # only when that value was computed INSIDE the arm. When the arm
          # assigns something bound outside it — a local, or anything hoisted
          # before the chain — value_bindings does not contain it and is
          # usually empty, so the arm was emitted EMPTY and stack lowering
          # padded it with a zero push: `if (p == 0n) { this.c0 = someLocal }`
          # compiled to `this.c0 = 0`, silently corrupting state on the MATCHED
          # branch. (TicTacToe's `this.cN = this.turn` escapes only because its
          # load_prop lands inside the arm.)
          #
          # Materialise the value explicitly whenever the arm does not already
          # end on it. When it does — every shape that compiled correctly
          # before — this is a no-op and no bytes move.
          then_value_ref = branch_map[branch[:value_ref]] || branch[:value_ref]
          if then_bindings.empty? || then_bindings.last.name != then_value_ref
            then_bindings << IR::ANFBinding.new(
              name: fresh.call,
              value: _make_load_const_string("@ref:#{then_value_ref}"),
              source_loc: branch_loc
            )
          end

          # Else branch: keep old property value
          keep_name = fresh.call
          else_bindings = [
            IR::ANFBinding.new(
              name: keep_name,
              value: _make_load_const_string("@ref:#{old_prop_ref}"),
              source_loc: branch_loc
            )
          ]

          # Emit conditional if-expression
          cond_if_ref = fresh.call
          result << IR::ANFBinding.new(
            name: cond_if_ref,
            value: IR::ANFValue.new(kind: "if").tap do |v|
              v.cond = effective_conds[i]
              v.then = then_bindings
              v.else_ = else_bindings
            end,
            source_loc: branch_loc
          )

          # Emit update_prop
          result << IR::ANFBinding.new(
            name: fresh.call,
            value: IR::ANFValue.new(kind: "update_prop").tap do |v|
              v.name = branch[:prop_name]
              v.value_ref = cond_if_ref
              v.raw_value = cond_if_ref
            end,
            source_loc: branch_loc
          )
        end
      end

      result
    end
    private_class_method :_lift_branch_update_props
  end
end
