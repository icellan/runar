# frozen_string_literal: true

require 'digest'
require 'set'
require_relative '../ecdsa'
require_relative '../builtins'
require_relative 'types'
require_relative 'state'

# Lightweight ANF interpreter for auto-computing state transitions.
#
# Given a compiled artifact's ANF IR, the current contract state, and
# method arguments, this interpreter walks the ANF bindings and computes
# the new state. It handles +update_prop+ nodes to track state mutations,
# while skipping on-chain-only operations like +check_preimage+,
# +deserialize_state+, and +get_state_script+. +add_data_output+ entries
# are surfaced through the +data_outputs+ array, and +add_raw_output+
# entries through the +raw_outputs+ array — the simulator does not
# introspect raw scripts (they're caller-supplied) but forwards them so
# off-chain transaction builders can splice them in at the correct index.
#
# This enables the SDK to auto-compute +new_state+ for stateful contract
# calls, so callers don't need to duplicate contract logic.
#
# Usage:
#
#   new_state = Runar::SDK::ANFInterpreter.compute_new_state(
#     artifact.anf, 'increment', { 'count' => 0 }, {}
#   )

module Runar
  module SDK
    # Raised by {ANFInterpreter.execute_strict} when an +assert(predicate)+
    # in the ANF body evaluates to a falsy value during strict-mode
    # interpretation. Carries the contract method name plus the ANF binding
    # name (e.g. +t17+, +t8+) so a developer can pinpoint the exact failing
    # guard. The +to_s+ / +message+ rendering matches the TS / Go / Java /
    # Zig SDKs byte-for-byte so cross-tier diffing on the wire is stable.
    class AssertionFailureError < StandardError
      attr_reader :method_name, :binding_name

      def initialize(method_name, binding_name)
        @method_name = method_name
        @binding_name = binding_name
        super("assert failed in #{method_name}: binding '#{binding_name}' evaluated to false")
      end
    end

    # Raised by {ANFInterpreter.execute_on_chain_authoritative} when a check of
    # the compiled script cannot be reproduced off chain, or the reproduction
    # disagrees with the preimage. A refusal, like every
    # {AssertionFailureError}.
    class OnChainUnverifiableError < AssertionFailureError
      def initialize(method_name, binding_name, reason)
        super(method_name, binding_name)
        @reason = reason
      end

      def message
        "on-chain check refused in #{method_name} at binding '#{binding_name}': #{@reason}"
      end
      alias to_s message
    end

    # Required cryptographic context for
    # {ANFInterpreter.execute_on_chain_authoritative}.
    #
    # +sighash+ is the 32-byte BIP-143 sighash digest the on-chain VM would
    # verify signatures against (and that the caller would have signed with
    # +LocalSigner#sign+ before broadcasting). The interpreter:
    #
    # - verifies +checkSig(sig, pk)+ by parsing +pk+ as a SEC1 secp256k1 point
    #   (compressed or uncompressed), parsing +sig+ as DER (with optional
    #   trailing sighash type byte stripped), and ECDSA-verifying against the
    #   sighash. Any mismatch returns +false+, which then trips the enclosing
    #   +assert(...)+ and raises {AssertionFailureError}.
    # - verifies +checkMultiSig(sigs, pks)+ as +OP_CHECKMULTISIG+ does: last
    #   signature against last key first, the same encoding gates on every
    #   examined pair, NULLFAIL on a failing check with a non-empty signature
    #   (N-259, see +verify_multi_sig_real+).
    # - verifies +checkPreimage(preimage)+ by computing
    #   +SHA256(SHA256(preimage))+ and comparing it to +sighash+ byte-for-byte
    #   — the on-chain +OP_PUSH_TX+ semantic.
    class OnChainCryptoContext
      # @return [String] 32-byte binary sighash
      attr_reader :sighash

      # @return [RunarArtifact, nil] the artifact the ANF belongs to
      attr_reader :artifact

      # @param sighash [String] hex string (64 chars) or 32-byte binary string
      # @param artifact [RunarArtifact, nil] the artifact the ANF belongs to.
      #   Needed when the method calls +checkPreimage+, as every stateful method
      #   does: with the constructor args it gives the script the preimage must
      #   carry. Without it such a call is refused.
      def initialize(sighash, artifact: nil)
        bytes = if sighash.is_a?(String) && sighash.length == 64 && sighash.match?(/\A[0-9a-fA-F]+\z/)
                  [sighash].pack('H*')
                elsif sighash.is_a?(String) && sighash.bytesize == 32
                  sighash.dup.force_encoding(Encoding::ASCII_8BIT)
                else
                  raise ArgumentError,
                        "OnChainCryptoContext: sighash must be 32 bytes (binary) or 64 hex chars"
                end
        if bytes.bytesize != 32
          raise ArgumentError,
                "OnChainCryptoContext: sighash must be exactly 32 bytes, got #{bytes.bytesize}"
        end
        @sighash = bytes
        @artifact = artifact
      end

      # 32-byte sighash as a hex string.
      # @return [String]
      def sighash_hex
        @sighash.unpack1('H*')
      end
    end

    module ANFInterpreter
      module_function

      # Implicit params injected by the compiler — never required from the caller.
      IMPLICIT_PARAMS = %w[_changePKH _changeAmount _newAmount txPreimage].freeze

      # F-024 (R14): a caller that knows the continuation's satoshis binds
      # +_newAmount+ (what +continuationAmount()+ reads), and one that knows the
      # spent UTXO's satoshis passes them as an INTEGER +txPreimage+ (a real
      # preimage is hex), which +extractAmount+ then returns. On-chain mode also
      # takes the real preimage, as hex (F-0227).
      def self.caller_bound_continuation_arg?(pname, args, on_chain)
        v = args.key?(pname) ? args[pname] : args[pname.to_sym]
        case pname
        when '_newAmount' then args.key?(pname) || args.key?(pname.to_sym)
        when 'txPreimage' then v.is_a?(Integer) || (on_chain && v.is_a?(String))
        else false
        end
      end

      # The on-disk ANF spelling of a bigint literal: decimal digits with a
      # trailing +n+. Unambiguous against a hex ByteString literal, which never
      # contains +n+.
      BIGINT_LITERAL_RE = /\A-?\d+n\z/

      # Maximum number of iterations allowed for a single loop node.
      #
      # Bitcoin Script loops (unrolled at compile time) are bounded by script size
      # limits. A count above this threshold in the ANF IR almost certainly
      # indicates a malformed or adversarially crafted artifact rather than a
      # legitimate contract. Capping here prevents the interpreter from hanging or
      # consuming unbounded memory when simulating state transitions.
      MAX_LOOP_ITERATIONS = 65_536

      # Compute the new state after executing a contract method.
      #
      # @param anf          [Hash]   the ANF IR from the compiled artifact (plain Hash from JSON)
      # @param method_name  [String] the method to execute (must be a public method)
      # @param current_state [Hash]  current contract state (property name → value)
      # @param args         [Hash]   method arguments (param name → value)
      # @param constructor_args [Array] constructor arg values (declaration order) for readonly fields
      # @param max_loop_iterations [Integer] optional override for the loop iteration limit
      # @return [Hash] the updated state (merged with current_state)
      # @raise [ArgumentError] when method_name is not found as a public method in the ANF IR
      def compute_new_state(anf, method_name, current_state, args, constructor_args: [], max_loop_iterations: MAX_LOOP_ITERATIONS)
        state, _data_outputs, _raw_outputs = compute_new_state_and_data_outputs(
          anf, method_name, current_state, args,
          constructor_args: constructor_args,
          max_loop_iterations: max_loop_iterations,
        )
        state
      end

      # Like #compute_new_state but also returns data outputs resolved
      # from +this.addDataOutput(...)+ and raw outputs resolved from
      # +this.addRawOutput(...)+ in declaration order. Each data-output
      # entry is +{satoshis: Integer, script: String}+ where +script+ is
      # the +OP_RETURN+ payload bytes; each raw-output entry shares the
      # same shape but +script+ is the caller-supplied raw locking
      # script. The SDK uses these to populate the tx between state
      # outputs and the change output so the on-chain continuation-hash
      # check matches.
      #
      # @return [Array(Hash, Array<Hash>, Array<Hash>)]
      #   +[new_state, data_outputs, raw_outputs]+
      def compute_new_state_and_data_outputs(anf, method_name, current_state, args, constructor_args: [], max_loop_iterations: MAX_LOOP_ITERATIONS)
        run_method(anf, method_name, current_state, args, constructor_args, nil, max_loop_iterations)
      end

      # Strict-mode counterpart of #compute_new_state_and_data_outputs.
      #
      # Walks the same ANF body but raises {Runar::SDK::AssertionFailureError}
      # on the first +assert(predicate)+ binding (or +call(func: 'assert')+
      # lowering) whose predicate is falsy. Crypto built-ins (+checkSig+,
      # +checkMultiSig+, +checkPreimage+) still mock-return +true+; only
      # explicit +assert(...)+ predicates are enforced.
      #
      # @return [Array(Hash, Array<Hash>, Array<Hash>)]
      #   +[new_state, data_outputs, raw_outputs]+
      # @raise  [Runar::SDK::AssertionFailureError] on the first falsy assert
      def execute_strict(anf, method_name, current_state, args, constructor_args = [], max_loop_iterations: MAX_LOOP_ITERATIONS)
        run_method(anf, method_name, current_state, args, constructor_args, method_name, max_loop_iterations, nil)
      end

      # Strict-mode execution with intent-intrinsic witness routing.
      #
      # Mirrors the TS reference interpreter's
      # {RunarInterpreter#setPrevOutScript} / {RunarInterpreter#setSerialisedOutputs}
      # channel for the ANF-tier. The desugared intrinsics
      # (+extractPrevOutputScript+, +requireOutputP2PKH+,
      # +currentBlockHeight+) lower to +load_param+ of synthetic ABI slots
      # (+_prevOutScript_<i>+ / +_serialisedOutputs+) plus a +hash256+ /
      # +substr+ / +cat+ / +num2bin+ chain that the existing evaluator already
      # supports. This entry point:
      #
      # - injects +witness_bytes+ into the +load_param+ lookup so the
      #   desugared chain sees real bytes instead of +nil+;
      # - overrides +extractLocktime+ / +extractOutputHash+ /
      #   +extractAmount+ etc. to return the supplied +mock_preimage+ /
      #   +mock_preimage_bytes+ values rather than the default zero
      #   placeholder;
      # - raises {AssertionFailureError} with a contextual message that
      #   mirrors the TS source-level error string (matched by the
      #   conformance tests' +.error+ regexes) when the assertion source
      #   pattern is recognised; falls back to the generic
      #   "assert failed in <method>" message otherwise.
      #
      # Witness / preimage values may be supplied as hex strings or raw
      # 8-bit binary strings; the latter are converted via +unpack1('H*')+.
      #
      # @param anf                  [Hash]
      # @param method_name          [String]
      # @param current_state        [Hash]
      # @param args                 [Hash]
      # @param constructor_args     [Array]
      # @param witness_bytes        [Hash{String => String}] synthetic
      #   param name (+_prevOutScript_<i>+ / +_serialisedOutputs+) → bytes
      # @param mock_preimage        [Hash{String,Symbol => Integer}]
      #   locktime / amount / version / sequence overrides
      # @param mock_preimage_bytes  [Hash{String,Symbol => String}]
      #   outputHash / hashPrevouts / hashSequence / outpoint overrides
      # @param max_loop_iterations  [Integer]
      # @return [Array(Hash, Array<Hash>, Array<Hash>)]
      # @raise  [AssertionFailureError, RuntimeError]
      def execute_strict_with_witness(
        anf, method_name, current_state, args,
        constructor_args: [], witness_bytes: {}, mock_preimage: {},
        mock_preimage_bytes: {}, max_loop_iterations: MAX_LOOP_ITERATIONS
      )
        Thread.current[:runar_witness_bytes] = normalize_byte_map(witness_bytes)
        Thread.current[:runar_mock_preimage] = stringify_keys(mock_preimage)
        Thread.current[:runar_mock_preimage_bytes] = normalize_byte_map(mock_preimage_bytes)
        Thread.current[:runar_method_body_index] = nil
        Thread.current[:runar_anf_for_context] = anf
        state_outputs = []
        Thread.current[:runar_state_outputs] = state_outputs
        new_state, data_outputs, raw_outputs = run_method(
          anf, method_name, current_state, args, constructor_args,
          method_name, max_loop_iterations, nil,
        )
        [new_state, data_outputs, raw_outputs, state_outputs]
      ensure
        Thread.current[:runar_witness_bytes] = nil
        Thread.current[:runar_mock_preimage] = nil
        Thread.current[:runar_mock_preimage_bytes] = nil
        Thread.current[:runar_method_body_index] = nil
        Thread.current[:runar_anf_for_context] = nil
        Thread.current[:runar_state_outputs] = nil
      end

      # Normalise a {name => bytes} map so values are hex strings.
      # Accepts hex strings (pass through) or 8-bit binary strings
      # (encoded). Other types are rejected.
      def normalize_byte_map(map)
        out = {}
        return out if map.nil?

        map.each do |k, v|
          key = k.to_s
          out[key] = case v
                     when nil then nil
                     when String
                       if v.length.even? && v.match?(/\A[0-9a-fA-F]*\z/)
                         v.downcase
                       else
                         v.dup.force_encoding(Encoding::ASCII_8BIT).unpack1('H*')
                       end
                     when Array
                       v.pack('C*').unpack1('H*')
                     else
                       raise ArgumentError,
                             "witness/preimage bytes must be hex string or binary string, got #{v.class}"
                     end
        end
        out
      end

      # Stringify hash keys (allow symbol or string keys at the call site).
      def stringify_keys(h)
        return {} if h.nil?

        h.each_with_object({}) { |(k, v), acc| acc[k.to_s] = v }
      end

      # On-chain authoritative counterpart of #execute_strict.
      #
      # Walks the same ANF body but additionally performs *real* cryptographic
      # verification of +checkSig+, +checkMultiSig+, and +checkPreimage+
      # against the supplied 32-byte sighash. Any failed predicate trips the
      # enclosing +assert(...)+ and raises {AssertionFailureError}. Lenient
      # and strict modes still mock-return +true+ for these built-ins; only
      # this entry point performs real verification.
      #
      # F-0227: pass the BIP-143 preimage as the hex +txPreimage+ argument.
      # Every +extract*+ builtin reads it. The state in its scriptCode must be
      # +current_state+, and the code in it must be that of +ctx.artifact+ with
      # +constructor_args+, from after the OP_CODESEPARATOR the method checks the
      # preimage at; anything else raises {OnChainUnverifiableError}. So
      # does a method that creates a continuation: its output scripts cannot be
      # rebuilt here, so the preimage's hashOutputs cannot be checked.
      #
      # @param anf              [Hash]   the ANF IR (plain Hash from JSON)
      # @param method_name      [String] the public method to execute
      # @param current_state    [Hash]   current contract state
      # @param args             [Hash]   method arguments
      # @param constructor_args [Array]  positional constructor args
      # @param ctx              [OnChainCryptoContext] mandatory sighash ctx
      # @param max_loop_iterations [Integer] optional override for loop cap
      # @return [Array(Hash, Array<Hash>, Array<Hash>)]
      # @raise  [AssertionFailureError] on the first falsy assert (incl. the
      #         implicit one wrapping a failed crypto built-in)
      def execute_on_chain_authoritative(
        anf, method_name, current_state, args, constructor_args, ctx,
        max_loop_iterations: MAX_LOOP_ITERATIONS
      )
        unless ctx.is_a?(OnChainCryptoContext)
          raise ArgumentError,
                "execute_on_chain_authoritative: ctx must be an OnChainCryptoContext"
        end
        run_method(
          anf, method_name, current_state, args, constructor_args,
          method_name, max_loop_iterations, ctx,
        )
      end

      # Shared entry-point for lenient, strict, and on-chain modes.
      #
      # +strict_method_name+ == nil → lenient (asserts skipped).
      # +strict_method_name+ != nil → strict (asserts enforced; first falsy
      # predicate raises {Runar::SDK::AssertionFailureError}).
      # +real_crypto_ctx+ != nil    → on-chain mode (real ECDSA + hash256
      # checks for +checkSig+/+checkMultiSig+/+checkPreimage+; implies
      # strict-mode assertions).
      def run_method(anf, method_name, current_state, args, constructor_args, strict_method_name, max_loop_iterations, real_crypto_ctx = nil)
        method = find_public_method(anf, method_name)

        unless method
          raise ArgumentError,
                "computeNewState: method '#{method_name}' not found in ANF IR"
        end

        # Store the configurable loop limit for use in eval_value.
        Thread.current[:runar_max_loop_iterations] = max_loop_iterations
        # Thread strict-mode state through the evaluator without changing
        # the existing eval_bindings / eval_value signatures (mirrors the
        # loop-limit pattern above). nil = lenient.
        Thread.current[:runar_strict_method] = strict_method_name
        # Thread real-crypto context through the evaluator. nil in lenient
        # and strict modes; an OnChainCryptoContext in on-chain mode.
        Thread.current[:runar_real_crypto] = real_crypto_ctx
        # Per-binding raw stack bytes for byte-array-op results (& | ^ << >> ~),
        # keyed by binding name. Lets a chained op read the real (possibly
        # non-minimal) length of a prior op's result instead of re-minimising its
        # numeric value. One fresh map per top-level method invocation; env stays
        # pure (decoded values) so state serialization is unaffected. Mirrors the
        # TS anf-interpreter's threaded +scriptBytes+ side-map.
        Thread.current[:runar_script_bytes] = {}

        # Build constructor param index: position among non-initialized properties.
        # Properties with initialValue are excluded from the constructor, so
        # constructor_args[i] corresponds to the i-th property without initialValue.
        ctor_idx = {}
        ci = 0
        Array(anf['properties']).each do |prop|
          if prop['initialValue'].nil?
            ctor_idx[prop['name']] = ci
            ci += 1
          end
        end

        # Initialize environment with property values.
        env = {}
        Array(anf['properties']).each do |prop|
          name = prop['name']
          # A readonly property is part of the script, so on chain the state cannot
          # set it: its initial value or constructor arg wins.
          fixed = real_crypto_ctx && prop['readonly'] &&
                  (!prop['initialValue'].nil? || ctor_idx[name] < constructor_args.length)
          if current_state.key?(name) && !fixed
            env[name] = current_state[name]
          elsif !prop['initialValue'].nil?
            # F-0290: an integer is written as "<n>n", as in load_const below.
            # Kept as a string it took the ByteString arm of a binary operator.
            init = prop['initialValue']
            env[name] = init.is_a?(String) && init.match?(BIGINT_LITERAL_RE) ? init.chomp('n').to_i : init
          elsif ctor_idx.key?(name) && ctor_idx[name] < constructor_args.length
            env[name] = constructor_args[ctor_idx[name]]
          end
        end

        # Load method params, skipping implicit compiler-injected ones.
        Array(method['params']).each do |param|
          pname = param['name']
          next if IMPLICIT_PARAMS.include?(pname) && !caller_bound_continuation_arg?(pname, args, !real_crypto_ctx.nil?)

          # N-360: a property-named public param the method reassigns is bound
          # in the ANF under its `<name>@local` slot; the caller's args (and
          # the ABI) use the source name.
          key = pname
          key = pname.delete_suffix('@local') if !(args.key?(pname) || args.key?(pname.to_sym)) && pname.end_with?('@local')
          next unless args.key?(key) || args.key?(key.to_sym)

          env[param_slot(anf, pname)] = args.key?(key) ? args[key] : args[key.to_sym]
        end

        state_delta = {}
        data_outputs = []
        # +raw_outputs+ collects entries from +add_raw_output+ ANF kinds.
        # The simulator does NOT introspect their script bytes (the script
        # is caller-supplied); it surfaces them so an off-chain transaction
        # builder can emit the output at the correct index.
        raw_outputs = []
        # +ordered_outputs+ records the state-class outputs (+add_output+
        # continuation + +add_raw_output+) in SOURCE order (finding G1). The
        # compiler folds both into the covenant continuation +hashOutputs+ in
        # exactly this order (see 04-anf-lower's shared +addOutputRefs+ list),
        # so an off-chain transaction builder MUST emit them in this order or
        # the on-chain state-check OP_VERIFY rejects. Each entry is
        # +{kind: :state | :raw, satoshis: Integer, script: String?}+ (+script+
        # for +:raw+ only; +:state+ entries take the freshly computed
        # continuation script from the caller). +add_data_output+ is NOT
        # recorded here — data outputs are always emitted after every
        # state-class output, in their own +data_outputs+ list.
        ordered_outputs = []
        # F-164 (round 2): compute the mocked-prologue-assert identity set
        # once per method, for plain strict mode only (on-chain mode keeps
        # enforcing both prologue asserts for real, unchanged).
        Thread.current[:runar_mocked_prologue_asserts] =
          if strict_method_name && !real_crypto_ctx
            detect_auto_injected_prologue_asserts(Array(method['body']))
          else
            Set.new
          end
        if real_crypto_ctx
          Thread.current[:runar_bound_preimage] =
            bind_preimage(method, anf, env, constructor_args, real_crypto_ctx)
        end
        eval_bindings(Array(method['body']), env, state_delta, data_outputs, raw_outputs, ordered_outputs, anf)

        [current_state.merge(state_delta), data_outputs, raw_outputs, ordered_outputs]
      ensure
        Thread.current[:runar_max_loop_iterations] = nil
        Thread.current[:runar_strict_method] = nil
        Thread.current[:runar_real_crypto] = nil
        Thread.current[:runar_bound_preimage] = nil
        Thread.current[:runar_preimage_checked] = nil
        Thread.current[:runar_signature_checked] = nil
        Thread.current[:runar_script_bytes] = nil
        Thread.current[:runar_mocked_prologue_asserts] = nil
      end

      # Walk a list of ANF bindings, updating env with each result.
      #
      # @param bindings    [Array<Hash>] list of { name:, value: } binding nodes
      # @param env         [Hash]        current name → value environment (mutated in place)
      # @param state_delta [Hash]        accumulated state mutations (mutated in place)
      # @param data_outputs [Array<Hash>] accumulated +add_data_output+ entries
      # @param raw_outputs  [Array<Hash>] accumulated +add_raw_output+ entries
      # @param ordered_outputs [Array<Hash>] state-class outputs (state + raw)
      #   in source order (finding G1)
      # @param anf         [Hash, nil]   full ANF IR (for method lookup)
      def eval_bindings(bindings, env, state_delta, data_outputs, raw_outputs, ordered_outputs, anf = nil)
        # Maintain a name → value-hash index so the assert error-message
        # synthesis can walk the desugar chain (only populated under
        # {execute_strict_with_witness}; lenient + plain strict modes leave
        # the slot nil).
        if Thread.current[:runar_witness_bytes]
          index = Thread.current[:runar_method_body_index] ||= {}
          bindings.each { |b| index[b['name']] = b['value'] }
        end
        bindings.each do |binding|
          val = eval_value(binding['value'], env, state_delta, data_outputs, raw_outputs, ordered_outputs, anf, binding['name'])
          env[binding['name']] = val
          # A ByteString that an operation makes is not the argument whose name it takes.
          if val.is_a?(String) && %w[call bin_op unary_op].include?(binding['value']['kind'])
            Thread.current[:runar_script_bytes]&.delete(binding['name'])
          end
        end
      end

      # Evaluate a single ANF value node, dispatching on its kind.
      #
      # @param value        [Hash]
      # @param env          [Hash]
      # @param state_delta  [Hash]
      # @param data_outputs [Array<Hash>]
      # @param raw_outputs  [Array<Hash>]
      # @param ordered_outputs [Array<Hash>] state-class outputs (state + raw)
      #   in source order (finding G1)
      # @param anf          [Hash, nil]
      # @return [Object]
      # rubocop:disable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/MethodLength, Metrics/PerceivedComplexity
      def eval_value(value, env, state_delta, data_outputs, raw_outputs, ordered_outputs, anf = nil, binding_name = nil)
        kind = value['kind'].to_s

        case kind
        when 'load_param'
          name = value['name']
          # F-0202: a private helper's parameter slot holds the caller's stack
          # item, so its raw bytes (seeded under the param name by
          # eval_method_call) follow the load. A public method's params have no
          # entry: this clears.
          slot = param_slot(anf, name)
          alias_script_bytes(slot, binding_name) if binding_name
          if env.key?(slot)
            env[slot]
          else
            witness = Thread.current[:runar_witness_bytes]
            if witness && (name == '_serialisedOutputs' || name.start_with?('_prevOutScript_'))
              if witness[name].nil?
                if name.start_with?('_prevOutScript_')
                  idx = name.sub('_prevOutScript_', '')
                  raise "extractPrevOutputScript(#{idx}) requires witness bytes. " \
                        "Call set_prev_out_script(#{idx}, bytes) before invoking the method."
                else
                  raise 'requireOutputP2PKH requires serialised-outputs witness bytes. ' \
                        'Call set_serialised_outputs(bytes) before invoking the method.'
                end
              end
              witness[name]
            else
              env[name]
            end
          end

        when 'load_prop'
          # F-0488: the property slot keeps the exact bytes update_prop left there.
          alias_script_bytes(value['name'], binding_name) if binding_name
          env[value['name']]

        when 'load_const'
          v = value['value']
          # Handle @ref: aliases — resolve to the named env variable. The alias
          # also carries (or clears) the target's raw stack bytes so a chained
          # length-sensitive op sees this slot's real width (NEW-006); every
          # local rebind lowers to exactly this shape.
          if v.is_a?(String) && v.start_with?('@ref:')
            target = v[5..]
            alias_script_bytes(target, binding_name) if binding_name
            env[target]
          elsif v.is_a?(String) && v.match?(BIGINT_LITERAL_RE)
            # On-disk ANF spells every bigint as a +"<decimal>n"+ STRING (see
            # +jsonWithBigInt+ in runar-cli's compile command) -- that is the
            # artifact every SDK loads with a bare +JSON.parse+. Decode it here
            # so a const operand is an Integer, not a String: the byte-op paths
            # below gate on +!_.is_a?(String)+, so leaving it a string silently
            # routes +<< >> & | ^ ~+ down the ByteString branch and the SDK
            # builds a continuation the deployed script disagrees with
            # (NEW-008). Go / Rust / Zig already decode this shape; this makes
            # all seven agree with the script.
            #
            # Unambiguous: ANF ByteString literals are hex and +n+ is not a hex
            # digit, so +\A-?\d+n\z+ cannot be a bytestring.
            v.chomp('n').to_i
          else
            v
          end

        when 'bin_op'
          op        = value['op']
          left_val  = env[value['left']]
          right_val = env[value['right']]
          # Numeric byte-array ops (& | ^ << >>) thread the operands' real stack
          # bytes through the per-binding side-map so chained expressions match
          # the deployed script: a shift/bitwise result can be non-minimal, and
          # the next length-sensitive op must see that real length. ByteString
          # ops (result_type 'bytes' / string operands) fall through to
          # #eval_bin_op, which keeps the minimal-operand path for everything else.
          if numeric_byte_op?(op, value['result_type'], left_val, right_val)
            sbytes = (Thread.current[:runar_script_bytes] ||= {})
            # Operand bytes = the raw bytes registered by a prior byte-op (keyed
            # by ref name) if present, else the value's minimal encoding.
            ab = sbytes[value['left']] || encode_scriptnum_bytes(to_int(left_val))
            rb = if op == '<<' || op == '>>'
                   # Shift count is read as a NUMBER on-chain — it decodes with
                   # fRequireMinimal and aborts on a non-minimal operand. Only
                   # ab's length matters otherwise.
                   assert_minimal_numeric_operand(op == '<<' ? 'OP_LSHIFT' : 'OP_RSHIFT', value['right'], sbytes)
                   scriptnum_shift_bytes(op, ab, to_int(right_val))
                 else
                   bb = sbytes[value['right']] || encode_scriptnum_bytes(to_int(right_val))
                   scriptnum_bitwise_bytes(op, ab, bb)
                 end
            sbytes[binding_name] = rb if binding_name
            decode_scriptnum_bytes(rb)
          else
            # Every NUMERIC consumer decodes its operands with fRequireMinimal
            # on-chain and aborts on a non-minimal encoding. A shift result is
            # length-preserving and can be non-minimal (+1 >> 1+ leaves
            # [0x00]), so the threaded bytes — not the re-minimised value —
            # decide whether the deployed script spends here.
            opcode = NUMERIC_CONSUMER_OPCODES[op]
            # Read the side-map without creating it: outside a
            # #compute_new_state call there are no threaded bytes to check.
            sbytes = Thread.current[:runar_script_bytes]
            if opcode && sbytes
              assert_minimal_numeric_operand(opcode, value['left'], sbytes)
              assert_minimal_numeric_operand(opcode, value['right'], sbytes)
            end
            eval_bin_op(op, left_val, right_val, value['result_type'])
          end

        when 'unary_op'
          op          = value['op']
          operand_val = env[value['operand']]
          # OP_INVERT threads the operand's real stack bytes too, so chained
          # ~(shift/bitwise result) preserves the deployed byte length.
          if op == '~' && value['result_type'] != 'bytes' && !operand_val.is_a?(String)
            sbytes = (Thread.current[:runar_script_bytes] ||= {})
            ab = sbytes[value['operand']] || encode_scriptnum_bytes(to_int(operand_val))
            rb = scriptnum_invert_bytes(ab)
            sbytes[binding_name] = rb if binding_name
            decode_scriptnum_bytes(rb)
          else
            # Every other unary op reads its operand as a script NUMBER
            # (+-+ -> OP_NEGATE) or coerces it to a boolean (+!+ -> OP_NOT),
            # both fRequireMinimal decodes. +~+ never reaches here on the
            # numeric path — it is a byte op and must keep accepting
            # non-minimal bytes.
            sbytes = Thread.current[:runar_script_bytes]
            if sbytes
              assert_minimal_numeric_operand(
                op == '!' ? 'boolean coercion' : 'numeric operand', value['operand'], sbytes
              )
            end
            eval_unary_op(op, operand_val, value['result_type'])
          end

        when 'call'
          # X-0044: verifyRabinSig reads each operand's STACK BYTES (the
          # script appends 0x00 and applies OP_BIN2NUM, F-144), so it takes
          # the threaded bytes and skips the minimal-operand gate below:
          # OP_CAT does not require a minimal encoding.
          if value['func'] == 'verifyRabinSig'
            return verify_rabin_sig(Array(value['args']), env, Thread.current[:runar_script_bytes] || {})
          end

          # F-0712: verifyWOTS as the compiled script computes it. Its
          # operands are ByteStrings, so the minimal-operand gate below does
          # not apply.
          return verify_wots(Array(value['args']).map { |a| env[a] }) if value['func'] == 'verifyWOTS'

          # The single funnel every numeric builtin (+abs+, +min+, +max+,
          # +within+, +safediv+, +clamp+, +sign+, +bool+, ...) reads its
          # operands through. Only a NUMERIC byte-op result ever carries
          # threaded bytes, and a bigint argument is exactly what those
          # builtins decode with fRequireMinimal on-chain — the only ByteString
          # with an entry here is the bound preimage, which the gate skips, so
          # gating every argument costs nothing and cannot miss a builtin.
          sbytes = Thread.current[:runar_script_bytes]
          # +pack+ is exempt (#320): it opens with OP_BIN2NUM, which normalises.
          if sbytes && value['func'] != 'pack'
            Array(value['args']).each do |a|
              assert_minimal_numeric_operand('numeric operand', a, sbytes)
            end
          end
          call_args = Array(value['args']).map { |a| env[a] }
          # Strict mode: a +call(func: 'assert', args: [pred])+ lowering path
          # enforces the predicate the same way the dedicated +assert+ ANF
          # node does.
          strict_method = Thread.current[:runar_strict_method]
          if strict_method && value['func'] == 'assert'
            unless is_truthy(call_args.first)
              raise AssertionFailureError.new(strict_method, binding_name)
            end

            nil
          elsif Thread.current[:runar_real_crypto] && value['func'] == 'checkPreimage'
            check_bound_preimage(Array(value['args']).first, env, Thread.current[:runar_real_crypto], binding_name)
          else
            if Thread.current[:runar_real_crypto] && %w[checkSig checkMultiSig].include?(value['func'])
              check_signature_digest(call_args[0], binding_name)
            end
            eval_call(value['func'], call_args)
          end

        when 'method_call'
          call_args = Array(value['args']).map { |a| env[a] }
          eval_method_call(env[value['object']], value['method'], call_args, env, state_delta, data_outputs, raw_outputs, ordered_outputs, anf,
                           Array(value['args']), binding_name)

        when 'if'
          cond   = env[value['cond']]
          branch = is_truthy(cond) ? value['then'] : value['else']
          child_env = env.dup
          eval_bindings(Array(branch), child_env, state_delta, data_outputs, raw_outputs, ordered_outputs, anf)
          env.merge!(child_env)
          # The node's value IS the taken arm's last binding — an alias, so the
          # raw stack bytes follow it out of the branch (NEW-006).
          if branch && !branch.empty?
            last_name = branch.last['name']
            alias_script_bytes(last_name, binding_name) if binding_name
            child_env[last_name]
          end

        when 'loop'
          count    = (value['count'] || 0).to_i
          limit = Thread.current[:runar_max_loop_iterations] || MAX_LOOP_ITERATIONS
          if count > limit
            raise "ANF interpreter: loop count #{count} exceeds maximum of #{limit}"
          end

          body     = Array(value['body'])
          iter_var = value['iterVar'].to_s
          # Iteration i binds iterVar = start + i*step (#121). Older ANF
          # payloads without start/step describe zero-start counting-up loops.
          start = to_int(value['start'] || 0)
          step  = value.key?('step') ? to_int(value['step']) : 1
          last_val = nil
          count.times do |i|
            env[iter_var] = start + i * step
            loop_env = env.dup
            eval_bindings(body, loop_env, state_delta, data_outputs, raw_outputs, ordered_outputs, anf)
            env.merge!(loop_env)
            # Same alias rule as the +if+ node: the loop's value IS its body's
            # last binding, so the raw stack bytes follow it out (NEW-006).
            last_val = nil
            unless body.empty?
              last_name = body.last['name']
              alias_script_bytes(last_name, binding_name) if binding_name
              last_val = loop_env[last_name]
            end
          end
          last_val

        when 'assert'
          # Lenient mode: skip; the on-chain script enforces.
          # Strict mode: enforce — falsy predicate raises AssertionFailureError.
          # If the witness-routing channel is active, also walk the assert's
          # source structure to emit a contextual error string that mirrors
          # the TS source-level interpreter (so the conformance tests' .error
          # regexes match).
          strict_method = Thread.current[:runar_strict_method]
          if strict_method
            # Marker-based skip: the compiler auto-emits the final
            # continuation-hash check on every stateful-contract method
            # (hash256(stateOutput ‖ changeOutput) ==
            # extractOutputHash(preimage)). The lowering pass in
            # +compilers/ruby/lib/runar_compiler/frontend/anf_lower.rb+
            # tags ONLY that assert with +isAutoInjectedStateCheck:
            # true+. Under +execute_strict_with_witness+,
            # +computeStateOutput+ / +get_state_script+ /
            # +buildChangeOutput+ are not modelled off-chain so the assert
            # is unenforceable — skip it. Developer-written covenant
            # asserts with the identical IR shape carry no marker and ARE
            # enforced (the previous structural recognizer misfired on
            # them; see BUG-002).
            if value['isAutoInjectedStateCheck'] == true
              # F-0227: on-chain mode must not skip a check it cannot make.
              if Thread.current[:runar_real_crypto]
                raise Runar::SDK::OnChainUnverifiableError.new(
                  strict_method, binding_name,
                  'the continuation outputs cannot be rebuilt off-chain, so their hash cannot be ' \
                  'checked against the preimage hashOutputs'
                )
              end
              return nil
            end
            if Thread.current[:runar_witness_bytes] &&
               check_preimage_assert?(value['value'])
              return nil
            end
            # F-164 (round 2): the auto-injected prologue's checkPreimage
            # assert and sighash-type assert (detected structurally -- see
            # detect_auto_injected_prologue_asserts) are mocked in plain
            # strict mode, matching PROTOCOL.md's documented "crypto
            # built-ins still mock-return true" contract. Never populated
            # for execute_on_chain_authoritative (run_method only sets it
            # when real_crypto_ctx is nil), so on-chain mode keeps
            # enforcing both for real.
            mocked = Thread.current[:runar_mocked_prologue_asserts]
            return nil if mocked && mocked.include?(value.object_id)

            pred = env[value['value']]
            unless is_truthy(pred)
              ctx_msg = intent_assert_context(value['value'])
              if ctx_msg
                raise ctx_msg
              end

              raise AssertionFailureError.new(strict_method, binding_name)
            end
          end
          nil

        when 'update_prop'
          new_val = env[value['value']]
          env[value['name']]         = new_val
          state_delta[value['name']] = new_val
          # F-0488: the script renames the value's slot to the property; no
          # re-encoding happens until the state is serialized at the end.
          alias_script_bytes(value['value'], value['name'])
          nil

        when 'add_output'
          # Map stateValues to mutable properties in declaration order.
          state_values = Array(value['stateValues'])
          if state_values.any? && anf
            mutable_props = Array(anf['properties'])
              .reject { |p| p['readonly'] }
              .map { |p| p['name'] }
            state_values.each_with_index do |sv, i|
              next if i >= mutable_props.length

              resolved  = env[sv]
              prop_name = mutable_props[i]
              # env is NOT written: only update_prop changes a property
              # (#197); a later load_prop must not see this output's value.
              state_delta[prop_name] = resolved
            end
          end
          # Surface state-output emissions to the caller under the
          # witness-routing channel so the test harness can assert
          # outputs.length / outputs[i].satoshis. Lenient + plain strict
          # paths don't care (they only consume state).
          state_outs = Thread.current[:runar_state_outputs]
          if state_outs
            sat_ref = value['satoshis']
            sats = env[sat_ref]
            sats = sats.to_i if sats
            state_outs << { satoshis: sats || 0 }
          end
          # Record the state continuation output in SOURCE order (finding G1): a
          # method may interleave raw outputs around it, and the on-chain
          # covenant folds them into hashOutputs in exactly this order.
          state_sats = env[value['satoshis']]
          ordered_outputs << { kind: :state, satoshis: (state_sats ? state_sats.to_i : 0) }
          nil

        when 'add_data_output'
          # Resolve the two arg refs and record the data output.
          sat_ref = value['satoshis']
          script_ref = value['scriptBytes']
          sats = env[sat_ref]
          sats = sats.to_i if sats
          script_val = env[script_ref]
          script_hex = script_val.is_a?(String) ? script_val : ''
          data_outputs << { satoshis: sats || 0, script: script_hex }
          nil

        when 'add_raw_output'
          # +addRawOutput(satoshis, scriptBytes)+. The simulator does not
          # introspect the script bytes (they are caller-supplied raw
          # locking script); it forwards them in the result envelope so an
          # off-chain transaction builder can emit the output at the
          # correct index. Crypto built-ins remain mocked even in strict
          # mode. Mirrors the +add_data_output+ arm above.
          sat_ref = value['satoshis']
          script_ref = value['scriptBytes']
          sats = env[sat_ref]
          sats = sats.to_i if sats
          script_val = env[script_ref]
          script_hex = script_val.is_a?(String) ? script_val : ''
          raw_outputs << { satoshis: sats || 0, script: script_hex }
          # Also record in the ordered state-class output list so a transaction
          # builder can emit it at the correct SOURCE-order index (finding G1).
          ordered_outputs << { kind: :raw, satoshis: sats || 0, script: script_hex }
          nil

        when 'check_preimage'
          # F-164: mirrors the 'checkPreimage' call-path case above (mock
          # true unless a real-crypto context is active) — same mock/real
          # split, regardless of whether a witness context is also present.
          real_crypto = Thread.current[:runar_real_crypto]
          real_crypto ? check_bound_preimage(value['preimage'], env, real_crypto, binding_name, value) : true

        when 'deserialize_state', 'get_state_script'
          # On-chain-only operations — skip in simulation. bind_preimage has
          # compared the state in the preimage with current_state.
          nil

        when 'array_literal'
          # N-259: the element values, in order. Its only consumer is
          # +checkMultiSig+, which lenient mode mocks to +true+ and on-chain
          # mode verifies over these lists; returning +nil+ made on-chain
          # +checkMultiSig+ answer +false+ for every input, a valid multisig
          # included.
          (value['elements'] || []).map { |ref| env[ref] }

        # F-0161 (TS F-145): an opaque asm span. With out_arity 0 it produces
        # no value (a check, like a lenient-mode assert); with out_arity >= 1
        # its result cannot be computed off-chain, so it is refused.
        when 'raw_script'
          if Thread.current[:runar_real_crypto]
            raise Runar::SDK::OnChainUnverifiableError.new(
              Thread.current[:runar_strict_method], binding_name, 'an asm() span of the method cannot be checked off-chain'
            )
          end
          return nil if value['out_arity'] == 0

          raise "ANF interpreter does not model the ANF binding kind 'raw_script' (binding '#{binding_name}', " \
                "out_arity #{value['out_arity']}). Its result cannot be computed off-chain."

        # F-0161 (TS F-145): FAIL CLOSED. This returned nil, which let an ANF
        # kind this interpreter does not model flow silently into state.
        else
          raise "ANF interpreter does not model the ANF binding kind '#{kind}' " \
                "(binding '#{binding_name}'). Its result cannot be computed off-chain."
        end
      end
      # rubocop:enable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/MethodLength, Metrics/PerceivedComplexity

      # ---------------------------------------------------------------------------
      # Binary operations
      # ---------------------------------------------------------------------------

      # Evaluate a binary operation on two values.
      #
      # When result_type is 'bytes', or both operands are strings, byte semantics
      # are used. Otherwise numeric (bigint) semantics apply.
      #
      # @param op          [String]
      # @param left        [Object]
      # @param right       [Object]
      # @param result_type [String, nil]
      # @return [Object]
      # rubocop:disable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/MethodLength
      def eval_bin_op(op, left, right, result_type = nil)
        if result_type == 'bytes' || (left.is_a?(String) && right.is_a?(String))
          return eval_bytes_bin_op(op, (left || '').to_s, (right || '').to_s)
        end

        l = to_int(left)
        r = to_int(right)

        case op
        when '+'  then l + r
        when '-'  then l - r
        when '*'  then l * r
        # N-102: OP_DIV / OP_MOD abort the script on a zero divisor, so there is
        # no post-state to compute (same refusal as safediv / safemod / divmod).
        when '/'  then abort_div(l, r, 'OP_DIV')
        when '%'
          raise 'OP_MOD: modulo by zero' if r == 0

          truncate_mod(l, r)
        when '==', '===' then l == r
        when '!=', '!==' then l != r
        when '<'  then l < r
        when '<=' then l <= r
        when '>'  then l > r
        when '>=' then l >= r
        when '&&', 'and' then is_truthy(left) && is_truthy(right)
        when '||', 'or'  then is_truthy(left) || is_truthy(right)
        # OP_AND/OP_OR/OP_XOR/OP_LSHIFT/OP_RSHIFT operate on the operands'
        # minimal script-number BYTES, not their numeric value. Native integer
        # ops disagree with the deployed script (e.g. 255 << 1 is 254 on-chain,
        # not 510; 255 & 1 aborts). Delegate to the byte-array helpers so the
        # simulator matches the on-chain semantics byte-for-byte.
        when '&', '|', '^' then scriptnum_bitwise(op, l, r)
        when '<<', '>>'    then scriptnum_shift(op, l, r)
        # F-0161 (TS F-145): fail closed instead of inventing 0.
        else
          raise "ANF interpreter does not model the binary operator '#{op}' on numeric operands"
        end
      end
      # rubocop:enable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/MethodLength

      # Integer division truncating toward zero (matching JS/Bitcoin semantics).
      #
      # Ruby's built-in `/` floors toward negative infinity; this matches
      # truncation toward zero used by Bitcoin Script and JavaScript.
      #
      # @param a [Integer]
      # @param b [Integer]
      # @return [Integer]
      def truncate_div(a, b)
        # Exact integer arithmetic: a Float quotient loses the low digits
        # once the operands pass 2^53 (F-134).
        q = a.abs / b.abs
        (a < 0) != (b < 0) ? -q : q
      end

      # OP_DIV as a builtin uses it: truncating, and a zero divisor aborts the
      # script, so it raises here instead of inventing a value (F-134).
      def abort_div(a, b, name)
        raise "#{name}: division by zero" if b == 0

        truncate_div(a, b)
      end

      # Modulo matching truncation toward zero.
      #
      # @param a [Integer]
      # @param b [Integer]
      # @return [Integer]
      def truncate_mod(a, b)
        a - truncate_div(a, b) * b
      end

      # Binary op for byte strings (hex-encoded).
      #
      # @param op    [String]
      # @param left  [String]
      # @param right [String]
      # @return [Object]
      def eval_bytes_bin_op(op, left, right)
        case op
        when '+'          then left + right   # concatenation
        # F-0626: OP_EQUAL compares bytes, so hex case must not matter.
        when '==', '===' then left.downcase == right.downcase
        when '!=', '!==' then left.downcase != right.downcase
        # D12 BM-F4: OP_AND / OP_OR / OP_XOR on ByteStrings -- bytewise, and
        # the script aborts when the operands differ in length. This used to
        # return '' (an invented value the covenant refuses).
        when '&', '|', '^'
          a = [left.to_s].pack('H*').bytes
          b = [right.to_s].pack('H*').bytes
          if a.length != b.length
            name = { '&' => 'OP_AND', '|' => 'OP_OR', '^' => 'OP_XOR' }[op]
            raise "#{name}: operands of #{a.length} and #{b.length} bytes -- the script aborts on a length mismatch"
          end
          a.zip(b).map do |x, y|
            case op
            when '&' then x & y
            when '|' then x | y
            else x ^ y
            end
          end.pack('C*').unpack1('H*')
        else
          raise "ANF interpreter does not model the binary operator '#{op}' on ByteString operands"
        end
      end

      # ---------------------------------------------------------------------------
      # Unary operations
      # ---------------------------------------------------------------------------

      # Evaluate a unary operation on a value.
      #
      # @param op          [String]
      # @param operand     [Object]
      # @param result_type [String, nil]
      # @return [Object]
      def eval_unary_op(op, operand, result_type = nil)
        if result_type == 'bytes'
          return eval_bytes_unary_op(op, operand)
        end

        val = to_int(operand)
        case op
        when '-'      then -val
        when '!', 'not' then !is_truthy(operand)
        # OP_INVERT flips every bit of the operand's minimal script-number
        # bytes, not native Ruby ~val (e.g. ~5 is -122 on-chain, not -6; ~0 is
        # 0 because 0 encodes to the empty byte string).
        when '~'      then scriptnum_invert(val)
        # F-0161 (TS F-145): fail closed instead of passing the operand through.
        else
          raise "ANF interpreter does not model the unary operator '#{op}' on numeric operands"
        end
      end

      # Unary op for byte strings.
      #
      # @param op      [String]
      # @param operand [Object]
      # @return [Object]
      def eval_bytes_unary_op(op, operand)
        # F-0161 (TS F-145): fail closed instead of passing the operand through.
        unless op == '~'
          raise "ANF interpreter does not model the unary operator '#{op}' on ByteString operands"
        end

        hex_str = (operand || '').to_s
        [hex_str].pack('H*').bytes.map { |b| (~b) & 0xff }.pack('C*').unpack1('H*')
      end

      # ---------------------------------------------------------------------------
      # Built-in function calls
      # ---------------------------------------------------------------------------

      # Evaluate a call to a built-in function.
      #
      # @param func [String]
      # @param args [Array]
      # @return [Object]
      # rubocop:disable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/MethodLength, Metrics/PerceivedComplexity
      def eval_call(func, args)
        real_crypto = Thread.current[:runar_real_crypto]
        # F-0227: on-chain mode reads every field from the preimage, never a mock.
        return extract_from_preimage(func, args[0]) if real_crypto && PREIMAGE_FIELDS.key?(func)

        case func
        # Crypto built-ins:
        #   - lenient + strict modes: mock-return true
        #   - on-chain mode: real ECDSA / hash256 verification against the
        #     32-byte sighash supplied via OnChainCryptoContext. Failed
        #     verification returns false, which trips the enclosing
        #     assert(...) and raises AssertionFailureError.
        when 'checkSig'
          if real_crypto
            # N-197: OP_CHECKSIG ABORTS on a malformed signature or public-key
            # encoding; it does not push false. Answering false let
            # `checkSig(a, A) || checkSig(b, B)` take the other arm and accept
            # a spend the chain aborts on.
            reason = check_sig_encoding_error(args[0], args[1])
            if reason
              raise "checkSig: #{reason} — OP_CHECKSIG aborts the script on a malformed " \
                    'signature or public key encoding, it does not push false'
            end
            ok = verify_ecdsa_real(args[0], args[1], real_crypto.sighash)
            # N-198: NULLFAIL (BIP146). On a node, a NON-EMPTY signature that
            # does not verify aborts the script; only an empty one pushes
            # false. So the arm of `checkSig(a, A) || checkSig(b, B)` that must
            # fail takes an empty signature (EMPTY_SIG, issue #106). Spend has
            # no NULLFAIL.
            if !ok && !to_hex_arg(args[0]).to_s.empty?
              raise 'checkSig: the signature is non-empty and does not verify (NULLFAIL) — ' \
                    'OP_CHECKSIG aborts the script under NULLFAIL (BIP146) rather than push ' \
                    'false; the arm that must fail takes an empty signature (EMPTY_SIG)'
            end
            ok
          else
            true
          end

        when 'checkMultiSig'
          real_crypto ? verify_multi_sig_real(args[0], args[1], real_crypto.sighash) : true

        when 'checkPreimage'
          true # on-chain mode answers it in eval_value

        # Real hash functions.
        when 'sha256'   then hash_fn('sha256',   args[0])
        when 'hash256'  then hash_fn('hash256',  args[0])
        when 'hash160'  then hash_fn('hash160',  args[0])
        when 'ripemd160' then hash_fn('ripemd160', args[0])
        # D11: the compiled script's partial-SHA-256 finalize. It used to fall
        # through to the nil default, so a state field derived from it was
        # silently wrong off-chain.
        when 'sha256Finalize' then sha256_finalize_fn(args[0], args[1], args[2])
        # D16: one SHA-256 block compression. It used to fall through to the
        # nil default, so a state field derived from it was silently wrong.
        when 'sha256Compress' then sha256_compress_fn(args[0], args[1])

        # Assert — no-op in simulation.
        when 'assert'
          nil

        # Byte operations.
        # D12 BM-F4: int2str compiles to OP_NUM2BIN, exactly like num2bin.
        when 'num2bin', 'int2str'
          n      = to_int(args[0])
          length = to_int(args[1]).to_i
          num2bin_hex(n, length)

        # #320: OP_BIN2NUM OP_SIZE OP_NUM2BIN, the minimal encoding of the value.
        when 'pack'
          encode_scriptnum_bytes(to_int(args[0])).map { |b| format('%02x', b) }.join

        when 'bin2num', 'unpack'
          bin2num_int((args[0] || '').to_s)

        when 'cat'
          (args[0] || '').to_s + (args[1] || '').to_s

        # R67: `substr` compiles to `<data> <start> OP_SPLIT OP_NIP <length>
        # OP_SPLIT OP_DROP` -- TWO chained OP_SPLITs, the second against the
        # REMAINDER `size(data) - start`. It ABORTS whenever `start` is
        # outside [0, size(data)] or `length` is outside
        # [0, size(data) - start], which collapses to: start<0, length<0,
        # or start+length>size(data). This used to clamp via Ruby's
        # `String#[]`; `extractScriptCode` now supplies a realistic
        # scriptCode (R67) so the one caller that fed this an empty
        # placeholder (FungibleToken#merge) no longer hits the abort path
        # either.
        when 'substr'
          hex_str = (args[0] || '').to_s
          start   = to_int(args[1]).to_i
          length  = to_int(args[2]).to_i
          raise "substr: start #{start}, length #{length} is outside a #{hex_str.length / 2}-byte value" if start.negative? || length.negative? || (start + length) * 2 > hex_str.length

          hex_str[start * 2, length * 2]

        # F-1420: `data[i]` on a ByteString, the unsigned value of one byte. The
        # script fails when there is no byte at `i`; it does not wrap or clamp.
        when '__array_access'
          hex_str = (args[0] || '').to_s
          index = to_int(args[1])
          size = hex_str.length / 2
          raise "index #{index} is outside a ByteString of #{size} bytes" if index.negative? || index >= size

          hex_str[index * 2, 2].to_i(16)

        when 'reverseBytes'
          hex_str = (args[0] || '').to_s
          # D12: the compiled script reverses only the first 520 bytes, so a
          # longer input has no off-chain answer that matches it.
          if hex_str.length / 2 > 520
            raise "reverseBytes: input of #{hex_str.length / 2} bytes exceeds the 520-byte limit " \
                  'the compiled script reverses'
          end
          hex_str.scan(/../).reverse.join

        when 'len'
          hex_str = (args[0] || '').to_s
          hex_str.length / 2

        # F-274: `left`/`right` compile to an OP_SPLIT-based script that
        # ABORTS whenever the computed split position is outside
        # [0, size(data)] -- `left` splits at `length` directly, `right`
        # splits at `size(data) - length`. A negative or past-the-end
        # `length` must raise, never return a clamped or whole-string value.
        when 'left'
          hex_str = (args[0] || '').to_s
          length  = to_int(args[1]).to_i
          raise "left: length #{length} is outside a #{hex_str.length / 2}-byte value" if length.negative? || length * 2 > hex_str.length

          hex_str[0, length * 2]

        when 'right'
          hex_str = (args[0] || '').to_s
          length  = to_int(args[1]).to_i
          raise "right: length #{length} is outside a #{hex_str.length / 2}-byte value" if length.negative? || length * 2 > hex_str.length

          n = length * 2
          n.zero? ? '' : hex_str[-n..]

        # N-171 (sibling of F-274): `split` is a bare OP_SPLIT and binds the
        # RIGHT half. It ABORTS whenever `index` is outside [0, size(data)].
        # Unmodelled before this (fell through to `nil`), the same bug shape
        # F-274 fixed for `left`/`right`.
        when 'split'
          hex_str = (args[0] || '').to_s
          index   = to_int(args[1]).to_i
          raise "split: index #{index} is outside a #{hex_str.length / 2}-byte value" if index.negative? || index * 2 > hex_str.length

          hex_str[(index * 2)..]

        # Math built-ins.
        when 'abs'
          to_int(args[0]).abs

        when 'min'
          [to_int(args[0]), to_int(args[1])].min

        when 'max'
          [to_int(args[0]), to_int(args[1])].max

        when 'within'
          x = to_int(args[0])
          x >= to_int(args[1]) && x < to_int(args[2])

        # The division-shaped builtins and pow/sqrt ABORT where the compiled
        # script aborts (zero divisor, the pow exponent guard, the sqrt domain
        # guards), like the other opcode-abort paths in this module (F-134).
        when 'safediv'
          abort_div(to_int(args[0]), to_int(args[1]), 'safediv')

        when 'safemod'
          d = to_int(args[1])
          raise 'safemod: modulo by zero' if d == 0

          truncate_mod(to_int(args[0]), d)

        when 'clamp'
          v  = to_int(args[0])
          lo = to_int(args[1])
          hi = to_int(args[2])
          # The script is OP_MAX then OP_MIN: min(max(v, lo), hi) (N-030).
          [[v, lo].max, hi].min

        when 'sign'
          v = to_int(args[0])
          v > 0 ? 1 : v < 0 ? -1 : 0

        when 'pow'
          base = to_int(args[0])
          exp  = to_int(args[1])
          raise 'pow: negative exponent' if exp < 0
          raise 'pow: exponent outside the supported domain (exp > 32)' if exp > 32

          base**exp

        when 'sqrt'
          v = to_int(args[0])
          raise 'sqrt: negative input' if v < 0
          raise 'sqrt: input outside the supported domain (n >= 2^495)' if v >= 1 << 495

          integer_sqrt(v)

        when 'gcd'
          a = to_int(args[0]).abs
          b = to_int(args[1]).abs
          # The script unrolls exactly 256 Euclid steps and aborts when they
          # do not reach a zero remainder (N-030, F-0049).
          256.times do
            break if b.zero?

            a, b = b, a % b
          end
          raise 'gcd: operands need more than 256 Euclid rounds' unless b.zero?

          a

        when 'divmod'
          abort_div(to_int(args[0]), to_int(args[1]), 'divmod')

        when 'log2'
          v = to_int(args[0])
          integer_log2(v)

        when 'bool'
          # GK-BUG-010: `bool(x): boolean` in runar-lang, so true / false --
          # a boolean state field assigned from it must serialize as one.
          is_truthy(args[0]) ? true : false

        when 'mulDiv'
          abort_div(to_int(args[0]) * to_int(args[1]), to_int(args[2]), 'mulDiv')

        when 'percentOf'
          truncate_div(to_int(args[0]) * to_int(args[1]), 10_000)

        # Preimage intrinsics — default to dummy values, but allow
        # explicit overrides via the mock-preimage channel threaded
        # through {execute_strict_with_witness}.
        when 'extractOutputHash', 'extractOutputs'
          mock_bytes = Thread.current[:runar_mock_preimage_bytes]
          (mock_bytes && mock_bytes['outputHash']) || ('00' * 32)

        when 'extractHashPrevouts'
          mock_bytes = Thread.current[:runar_mock_preimage_bytes]
          (mock_bytes && mock_bytes['hashPrevouts']) || ('00' * 32)

        when 'extractHashSequence'
          mock_bytes = Thread.current[:runar_mock_preimage_bytes]
          (mock_bytes && mock_bytes['hashSequence']) || ('00' * 32)

        when 'extractOutpoint'
          mock_bytes = Thread.current[:runar_mock_preimage_bytes]
          (mock_bytes && mock_bytes['outpoint']) || ('00' * 36)

        when 'extractLocktime'
          mock_pre = Thread.current[:runar_mock_preimage]
          to_int((mock_pre && (mock_pre['locktime'] || mock_pre[:locktime])) || 0)

        when 'extractAmount'
          mock_pre = Thread.current[:runar_mock_preimage]
          # F-024 (R14): an Integer txPreimage is the caller-supplied input amount.
          if args[0].is_a?(Integer)
            args[0]
          elsif mock_pre && (mock_pre.key?('amount') || mock_pre.key?(:amount))
            to_int(mock_pre['amount'] || mock_pre[:amount])
          else
            '00' * 32
          end

        when 'extractVersion'
          mock_pre = Thread.current[:runar_mock_preimage]
          to_int((mock_pre && (mock_pre['version'] || mock_pre[:version])) || 1)

        when 'extractSequence'
          mock_pre = Thread.current[:runar_mock_preimage]
          to_int((mock_pre && (mock_pre['sequence'] || mock_pre[:sequence])) || 0xfffffffe)

        when 'extractSigHashType'
          # GAP-302: the auto-injected stateful covenant pins the sighash type
          # to SIGHASH_ALL | FORKID (0x41). The interpreter mocks a valid
          # preimage (checkPreimage passes), so report the canonical pinned
          # type here too -- otherwise the pin assert spuriously fails.
          mock_pre = Thread.current[:runar_mock_preimage]
          to_int((mock_pre && (mock_pre['sigHashType'] || mock_pre[:sigHashType])) || 0x41)

        # R67: the contract's own real codePart when the caller supplied it
        # via the mock-preimage channel -- contract.rb's `call`/`prepare_call`
        # always supplies it now. Falls back to the historical empty dummy
        # for a bare `compute_new_state` call with no scriptCode set (e.g. a
        # hand-built ANF probe in a test).
        when 'extractScriptCode'
          mock_bytes = Thread.current[:runar_mock_preimage_bytes]
          (mock_bytes && mock_bytes['scriptCode']) || ''

        # Compiler-synthesized scaffolding (not runar-lang builtins): the SDK
        # rebuilds these outputs itself, so nil is the correct off-chain
        # answer (same carve-out as the TS interpreter's A-3 list).
        when 'computeStateOutput', 'buildChangeOutput', 'buildDataOutput', 'buildRawOutput', 'super'
          nil

        # Baby Bear (p = 2^31 - 2^27 + 1), as the TS reference models it:
        # StateCovenant.advanceState needs it to derive its continuation state.
        # JS bigint `%` truncates toward zero, hence truncate_mod.
        when 'bbFieldMul'
          truncate_mod(to_int(args[0]) * to_int(args[1]), 2_013_265_921)

        # Port of the TS reference's merkleRootSha256(leaf, proof, index, depth):
        # fold `depth` 32-byte siblings from +proof+, bit i of +index+ choosing
        # which side the sibling goes on.
        when 'merkleRootSha256'
          current = (args[0] || '').to_s
          proof   = (args[1] || '').to_s
          index   = to_int(args[2])
          to_int(args[3]).times do |i|
            sibling = proof[i * 64, 64] || ''
            current = hash_fn('sha256', ((index >> i) & 1) == 1 ? sibling + current : current + sibling)
          end
          current

        # F-0161 (TS A-3 / F-145): FAIL CLOSED. This returned nil, so a state
        # field or data output derived from an unmodelled builtin (EC, NIST
        # P-256/P-384, SLH-DSA, WOTS, Rabin, BLAKE3, ...) was silently wrong.
        else
          raise "ANF interpreter does not model the builtin '#{func}'. Its result cannot be " \
                'computed off-chain, so any state field or data output derived from it would ' \
                'be silently wrong.'
        end
      end
      # rubocop:enable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/MethodLength, Metrics/PerceivedComplexity

      # ---------------------------------------------------------------------------
      # Private method calls
      # ---------------------------------------------------------------------------

      # The +env+ / side-map key of parameter +name+. A property and a parameter of
      # one name are two values on chain, so the parameter gets a key of its own:
      # +load_param+ and +load_prop+ must not read each other's value.
      def param_slot(anf, name)
        Array(anf && anf['properties']).any? { |p| p['name'] == name } ? "#{name}@param" : name
      end

      # Evaluate a call to a private method defined in the ANF IR.
      #
      # Creates a new child environment with property values from the caller,
      # maps positional args to the method's params, evaluates the body,
      # propagates any state mutations back to the caller, and returns the
      # value of the last binding.
      #
      # @param _obj         [Object]      receiver (unused — all calls are this-calls)
      # @param method_name  [String, nil]
      # @param args         [Array]
      # @param caller_env   [Hash, nil]
      # @param state_delta  [Hash, nil]
      # @param data_outputs [Array<Hash>]
      # @param raw_outputs  [Array<Hash>]
      # @param ordered_outputs [Array<Hash>] state-class outputs (state + raw)
      #   in source order (finding G1)
      # @param anf          [Hash, nil]
      # @return [Object]
      def eval_method_call(_obj, method_name, args, caller_env = nil, state_delta = nil, data_outputs = [], raw_outputs = [], ordered_outputs = [], anf = nil,
                           arg_names = [], binding_name = nil)
        private_method = anf && method_name && Array(anf['methods']).find do |m|
          m['name'] == method_name && !m['isPublic']
        end

        # F-0161 (TS F-145): fail closed. No private method of that name exists
        # in the ANF, so its return value and any state it would mutate are unknown.
        unless private_method
          raise "ANF interpreter cannot resolve method_call '#{method_name}': " \
                'no private method of that name in the ANF IR'
        end

        # Build a new env seeded with property values from the caller.
        new_env = {}
        if caller_env
          Array(anf['properties']).each do |prop|
            name = prop['name']
            new_env[name] = caller_env[name] if caller_env.key?(name)
          end
          # A helper reads +this.txPreimage+ as +load_prop txPreimage+, but it
          # is not a property, so carry the caller's binding (the F-024 Integer
          # input amount) or +extractAmount+ in the helper answers the
          # placeholder (ports #172).
          new_env['txPreimage'] = caller_env['txPreimage'] if caller_env.key?('txPreimage')
        end

        # Map positional args to the method's declared params.
        params = Array(private_method['params'])
        params.each_with_index do |param, i|
          new_env[param_slot(anf, param['name'])] = args[i] if i < args.length
        end

        body = Array(private_method['body'])
        child_delta = {}
        # Save & shadow the caller's body-index so this private method's
        # binding names (which can collide with the caller's, e.g. +t0+)
        # don't pollute intent-intrinsic assert-context lookups in the
        # caller's frame after we return.
        saved_index = Thread.current[:runar_method_body_index]
        Thread.current[:runar_method_body_index] = {} if saved_index
        # Private methods have their own binding namespace, so they get their own
        # byte-op side-map (binding names like +t0+ can collide with the
        # caller's). F-0202: the raw stack bytes of each argument cross the
        # boundary under the parameter's name. Mirrors the TS +evalMethodCall+.
        saved_script_bytes = (Thread.current[:runar_script_bytes] ||= {})
        # F-0488: so do the bytes of each property, in both directions.
        method_script_bytes = {}
        Array(anf['properties']).each do |prop|
          raw = saved_script_bytes[prop['name']]
          method_script_bytes[prop['name']] = raw if raw
        end
        params.each_with_index do |param, i|
          raw = saved_script_bytes[arg_names[i]]
          slot = param_slot(anf, param['name'])
          if raw
            method_script_bytes[slot] = raw
          else
            method_script_bytes.delete(slot)
          end
        end
        Thread.current[:runar_script_bytes] = method_script_bytes
        begin
          eval_bindings(body, new_env, child_delta, data_outputs, raw_outputs, ordered_outputs, anf)
        ensure
          Thread.current[:runar_method_body_index] = saved_index
          Thread.current[:runar_script_bytes] = saved_script_bytes
        end
        # The call's value IS the helper's last binding: carry its raw bytes out,
        # or clear a stale entry under this binding's name.
        if binding_name
          returned = body.empty? ? nil : method_script_bytes[body.last['name']]
          if returned
            saved_script_bytes[binding_name] = returned
          else
            saved_script_bytes.delete(binding_name)
          end
        end

        # Propagate state mutations back to the caller environment.
        state_delta&.merge!(child_delta)
        if caller_env
          child_delta.each { |k, v| caller_env[k] = v }
        end
        child_delta.each_key do |k|
          if method_script_bytes.key?(k)
            saved_script_bytes[k] = method_script_bytes[k]
          else
            saved_script_bytes.delete(k)
          end
        end

        body.empty? ? nil : new_env[body.last['name']]
      end

      # ---------------------------------------------------------------------------
      # Hash helpers
      # ---------------------------------------------------------------------------

      # sha256Compress as the compiled script computes it (one block
      # compression), refusing exactly what the script refuses (F-114: a state
      # that is not 32 bytes or a block that is not 64) with the diagnostics
      # every tier shares.
      #
      # @return [String] hex-encoded 32-byte state
      def sha256_compress_fn(state_hex, block_hex)
        state = [(state_hex || '').to_s].pack('H*')
        block = [(block_hex || '').to_s].pack('H*')
        raise ArgumentError, "sha256Compress: state must be 32 bytes, got #{state.bytesize}" unless state.bytesize == 32
        raise ArgumentError, "sha256Compress: block must be 64 bytes, got #{block.bytesize}" unless block.bytesize == 64

        SHA256_COMPRESS_HOST.sha256_compress(state.unpack1('H*'), block.unpack1('H*'))
      end

      # sha256Finalize as the compiled script computes it, refusing exactly what
      # the script refuses (F-114 state size, F-142 remaining length,
      # GK-BUG-013 and F-0389 msgBitLen) with the diagnostics every tier shares.
      #
      # @return [String] hex-encoded 32-byte digest
      def sha256_finalize_fn(state_hex, remaining_hex, msg_bit_len)
        state = [(state_hex || '').to_s].pack('H*')
        remaining = [(remaining_hex || '').to_s].pack('H*')
        raise ArgumentError, 'sha256Finalize: msgBitLen must be a bigint' unless msg_bit_len.is_a?(Integer)
        raise ArgumentError, "sha256Finalize: state must be 32 bytes, got #{state.bytesize}" unless state.bytesize == 32
        if remaining.bytesize > 119
          raise ArgumentError, "sha256Finalize: remaining must be 0-119 bytes, got #{remaining.bytesize}"
        end
        unless msg_bit_len >= 0 && msg_bit_len < (1 << 64)
          raise ArgumentError, "sha256Finalize: msgBitLen must be in [0, 2^64), got #{msg_bit_len}"
        end
        excess = msg_bit_len - (8 * remaining.bytesize)
        unless excess >= 0 && (excess % 512).zero?
          raise ArgumentError, "sha256Finalize: msgBitLen must be 8 * remaining length plus a multiple of 512, got #{msg_bit_len}"
        end

        blocks = remaining.bytesize + 1 + 8 <= 64 ? 1 : 2
        padded = (remaining + "\x80".b).ljust(blocks * 64 - 8, "\x00".b) + [msg_bit_len].pack('Q>')
        out = state.unpack1('H*')
        blocks.times { |i| out = SHA256_COMPRESS_HOST.sha256_compress(out, padded[i * 64, 64].unpack1('H*')) }
        out
      end

      # The real sha256_compress lives in Runar::Builtins (an instance-method
      # module); this object hosts it for sha256_finalize_fn.
      SHA256_COMPRESS_HOST = Object.new.extend(Runar::Builtins)

      # Compute a named hash function over hex-encoded input.
      #
      # @param name      [String] 'sha256', 'hash256', 'ripemd160', or 'hash160'
      # @param input_val [Object] hex-encoded byte string
      # @return [String] hex-encoded digest
      def hash_fn(name, input_val)
        hex_str = (input_val || '').to_s
        data    = [hex_str].pack('H*')

        case name
        when 'sha256'   then Digest::SHA256.hexdigest(data)
        when 'hash256'  then Digest::SHA256.hexdigest(Digest::SHA256.digest(data))
        when 'ripemd160' then Digest::RMD160.hexdigest(data)
        when 'hash160'  then Digest::RMD160.hexdigest(Digest::SHA256.digest(data))
        else ''
        end
      end

      # ---------------------------------------------------------------------------
      # Real ECDSA / preimage verification (used by execute_on_chain_authoritative)
      # ---------------------------------------------------------------------------

      # Coerce a checkSig / checkPreimage arg into a hex string. Accepts
      # hex strings (returned as-is) and 8-bit binary strings (encoded to
      # hex). Returns nil if the value is not coercible to bytes.
      def to_hex_arg(v)
        return nil if v.nil?

        case v
        when String
          # Even-length hex string: pass through.
          if v.length.even? && v.match?(/\A[0-9a-fA-F]*\z/)
            v
          else
            nil
          end
        else
          nil
        end
      end

      # N-197: why +OP_CHECKSIG+ would ABORT the whole script on these
      # operands, or +nil+ when it would run and push a boolean. Mirrors
      # @bsv/sdk +Spend+'s +checkSignatureEncoding+ then
      # +checkPublicKeyEncoding+ (version-1 rules): a non-empty signature must
      # be strict DER (BIP66) with a low S; the public key -- checked even when
      # the signature is empty -- must be 33 bytes behind 0x02/0x03 or 65 bytes
      # behind 0x04 and decode to a curve point. An empty signature, or a
      # well-formed one that does not verify, is not an encoding abort (+Spend+
      # has no NULLFAIL; it pushes false); the +checkSig+ call site applies
      # NULLFAIL after verification (N-198). A non-empty signature is in
      # checksig format, DER followed by exactly one sighash-type byte, as
      # +Spend+ requires: bare DER with no sighash byte aborts (N-255). Operands that are not hex at all are left to +verify_ecdsa_real+.
      def check_sig_encoding_error(sig_val, pk_val)
        sig_hex = to_hex_arg(sig_val)
        pk_hex  = to_hex_arg(pk_val)
        return nil if sig_hex.nil? || pk_hex.nil?

        unless sig_hex.empty?
          sig = [sig_hex].pack('H*').bytes
          return 'the signature is not strict DER' if sig.length < 2 || sig.length != sig[1] + 3

          parsed = Runar::ECDSA.parse_der_signature_bytes([sig_hex].pack('H*'))
          return 'the signature is not strict DER' if parsed.nil?
          return 'the signature does not have a low S value' unless parsed[1].between?(1, Runar::ECDSA::CURVE_N >> 1)
        end
        pk = [pk_hex].pack('H*').bytes
        shape_ok = ([0x02, 0x03].include?(pk[0]) && pk.length == 33) || (pk[0] == 0x04 && pk.length == 65)
        return 'the public key is not a 33-byte compressed or 65-byte uncompressed key' unless shape_ok

        begin
          x, y = Runar::ECDSA.decompress_pubkey_bytes(pk.pack('C*'))
          return 'the public key is not a point on secp256k1' if x >= Runar::ECDSA::CURVE_P || y >= Runar::ECDSA::CURVE_P
        rescue ArgumentError
          return 'the public key is not a point on secp256k1'
        end
        nil
      end

      # Verify an ECDSA signature against a 32-byte sighash. Pubkey must be
      # SEC1 (33-byte compressed or 65-byte uncompressed); signature must be
      # DER with an optional trailing sighash type byte (stripped by
      # +Runar::ECDSA.parse_der_signature_bytes+). Returns +false+ on any
      # decode error so the enclosing +assert(...)+ fires. The +checkSig+ call
      # site first applies +check_sig_encoding_error+ and aborts on a malformed
      # encoding, as +OP_CHECKSIG+ does (N-197); so does +checkMultiSig+, per
      # examined pair (N-259).
      #
      # The 32-byte sighash is the ECDSA digest itself (no extra hash) — this
      # mirrors the on-chain +OP_CHECKSIG+ semantic, where the script
      # interpreter feeds the BIP-143 sighash directly into ECDSA-verify. The
      # test fixtures' signatures are produced by +ECDSA-sign(sighash, priv)+
      # against the same 32-byte sighash with no additional hashing.
      def verify_ecdsa_real(sig_val, pk_val, sighash_bytes)
        return false unless sighash_bytes.is_a?(String) && sighash_bytes.bytesize == 32

        sig_hex = to_hex_arg(sig_val)
        pk_hex  = to_hex_arg(pk_val)
        return false if sig_hex.nil? || pk_hex.nil?

        begin
          Runar::ECDSA.verify(sighash_bytes.unpack1('H*'), sig_hex, pk_hex)
        rescue StandardError
          false
        end
      end

      # N-259: +OP_CHECKMULTISIG+ as +@bsv/sdk+ +Spend+ runs it over the
      # compiled layout +0 <sig1..sigN> N <pk1..pkM> M+. The LAST signature is
      # examined against the LAST key first and both lists are walked toward
      # the first. Each examined pair passes the N-197 encoding gates first and
      # a malformed one aborts (a pair never reached is never checked); a
      # signature that verifies consumes its key, a key is consumed either way,
      # and the check fails once fewer keys remain than signatures. N > M
      # aborts, as in +Spend+. NULLFAIL (BIP146, N-198): a failing check with
      # ANY non-empty signature aborts on a node (+Spend+ has no NULLFAIL);
      # only an all-empty one returns +false+.
      # rubocop:disable Metrics/AbcSize, Metrics/MethodLength
      def verify_multi_sig_real(sigs_val, pks_val, sighash_bytes)
        return false unless sigs_val.is_a?(Array) && pks_val.is_a?(Array)

        if sigs_val.length > pks_val.length
          raise "checkMultiSig: #{sigs_val.length} signatures for #{pks_val.length} public keys — " \
                'OP_CHECKMULTISIG aborts the script when there are more signatures than keys'
        end

        isig = sigs_val.length - 1
        ikey = pks_val.length - 1
        success = true
        while success && isig >= 0
          reason = check_sig_encoding_error(sigs_val[isig], pks_val[ikey])
          if reason
            raise "checkMultiSig: #{reason} — OP_CHECKMULTISIG aborts the script on a malformed " \
                  'signature or public key encoding, it does not push false'
          end
          if !to_hex_arg(sigs_val[isig]).to_s.empty? &&
             verify_ecdsa_real(sigs_val[isig], pks_val[ikey], sighash_bytes)
            isig -= 1
          end
          ikey -= 1
          success = false if isig > ikey # fewer keys left than signatures
        end
        if !success && sigs_val.any? { |s| !to_hex_arg(s).to_s.empty? }
          raise 'checkMultiSig: a signature is non-empty and the check fails (NULLFAIL) — ' \
                'OP_CHECKMULTISIG aborts the script under NULLFAIL (BIP146) rather than push ' \
                'false; a multisig that must fail takes empty signatures (EMPTY_SIG)'
        end
        success
      end
      # rubocop:enable Metrics/AbcSize, Metrics/MethodLength

      # F-0227: where the compiled extractors split each field out of the BIP-143
      # preimage, as [offset, length, kind]. A negative offset counts from the
      # end; scriptCode (length nil) runs from byte 104 to 52 bytes before the
      # end. +:unsigned+ is a zero-padded OP_BIN2NUM, +:signed+ a plain one.
      PREIMAGE_FIELDS = {
        'extractVersion' => [0, 4, :unsigned],
        'extractHashPrevouts' => [4, 32, :bytes],
        'extractHashSequence' => [36, 32, :bytes],
        'extractOutpoint' => [68, 36, :bytes],
        'extractInputIndex' => [100, 4, :signed],
        'extractScriptCode' => [104, nil, :bytes],
        'extractAmount' => [-52, 8, :signed],
        'extractSequence' => [-44, 4, :unsigned],
        'extractOutputHash' => [-40, 32, :bytes],
        'extractOutputs' => [-40, 32, :bytes],
        'extractLocktime' => [-8, 4, :unsigned],
        'extractSigHashType' => [-4, 4, :unsigned]
      }.freeze

      # The bytes +func+ splits out of the preimage, as hex; raises where the
      # script's OP_SPLIT aborts.
      def preimage_field(func, preimage)
        hex = to_hex_arg(preimage)
        raise "#{func}: on-chain mode aborts: the preimage must be hex" if hex.nil?

        size = hex.length / 2
        offset, length, = PREIMAGE_FIELDS[func]
        first = offset.negative? ? size + offset : offset
        last = length ? first + length : size - 52
        if first.negative? || last < first || last > size
          raise "#{func}: preimage of #{size} bytes is too short; OP_SPLIT aborts"
        end

        hex[(first * 2)...(last * 2)]
      end

      def extract_from_preimage(func, preimage)
        field = preimage_field(func, preimage)
        case PREIMAGE_FIELDS[func][2]
        when :unsigned then bin2num_int("#{field}00")
        when :signed then bin2num_int(field)
        else field
        end
      end

      # The script in a scriptCode (hex), or nil when its CompactSize length is
      # wrong.
      def script_code_script(script_code)
        first = script_code[0, 2].to_i(16)
        size = { 0xfd => 2, 0xfe => 4, 0xff => 8 }.fetch(first, 0)
        script = script_code[(2 + size * 2)..] || ''
        length = size.zero? ? first : bin2num_int("#{script_code[2, size * 2]}00")
        length * 2 == script.length ? script : nil
      end

      # Refuse unless the scriptCode of every SigHashPreimage argument whose hash256
      # is the sighash is this contract's: the state of the call, and the code the
      # artifact and +constructor_args+ give, from where the method checks that
      # argument. Each one gets an entry in +:runar_script_bytes+, which follows the
      # value through aliases, branches and helpers; no other ByteString has one.
      # Returns the preimage, or nil.
      def bind_preimage(method, anf, env, constructor_args, ctx)
        stateful = Array(anf['properties']).any? { |p| !p['readonly'] }
        bound = nil
        Array(method['params']).each do |param|
          name = param['name']
          slot = param_slot(anf, name)
          next unless param['type'] == 'SigHashPreimage' && verify_preimage_real(env[slot], ctx.sighash)

          script = script_code_script(preimage_field('extractScriptCode', env[slot]))
          tail = stateful ? "6a#{check_preimage_state(script, anf, env, method['name'], name)}" : ''
          check_preimage_script(script, tail, constructor_args, ctx, method['name'], name)
          bound = to_hex_arg(env[slot])
          Thread.current[:runar_script_bytes][slot] = [bound].pack('H*').bytes
        end
        bound
      end

      # Refuse unless +script+ is the script of the artifact with
      # +constructor_args+ and the state in +tail+, from after the
      # OP_CODESEPARATOR the method checks its preimage at. An inscription in it
      # is data, not code: it is taken over.
      def check_preimage_script(script, tail, constructor_args, ctx, method_name, binding_name)
        refuse = ->(reason) { raise Runar::SDK::OnChainUnverifiableError.new(method_name, binding_name, reason) }
        if ctx.artifact.nil?
          refuse.call("the artifact is needed to compare the preimage's scriptCode with the contract's script")
        end
        begin
          contract = RunarContract.new(ctx.artifact, constructor_args)
          inscription = Ordinals.parse_inscription_envelope(script || '')
          contract.with_inscription(inscription) if inscription
          expected = contract.send(:preimage_script, method_name, binding_name, tail)
        rescue StandardError => e
          refuse.call("the contract's script cannot be built: #{e.message}")
        end
        return if script && script.casecmp?(expected)

        refuse.call("the preimage's scriptCode is not the script of this contract")
      end

      OTHER_DIGEST = 'a signature covers another digest than the supplied sighash: ' \
                     'it is checked at another point of the script than the preimage, or has another sighash type'
      private_constant :OTHER_DIGEST

      # On chain each check hashes the transaction with the script from the last
      # OP_CODESEPARATOR on, and a signature brings its own sighash type. This mode
      # has one digest: that of the preimage, where the method checks it. Refuse a
      # non-empty signature that has another one, before that check or of another
      # type. Without a preimage the type is unknown and is not checked.
      def check_signature_digest(sigs, binding_name)
        preimage = Thread.current[:runar_bound_preimage]
        (sigs.is_a?(Array) ? sigs : [sigs]).each do |sig|
          hex = to_hex_arg(sig).to_s
          next if hex.empty?

          Thread.current[:runar_signature_checked] = true
          next if preimage.nil?
          next if Thread.current[:runar_preimage_checked] && sighash_type?(preimage, hex[-2..])

          raise Runar::SDK::OnChainUnverifiableError.new(Thread.current[:runar_strict_method], binding_name, OTHER_DIGEST)
        end
      end

      # The last four bytes of a BIP-143 preimage (hex) are its sighash type,
      # little-endian.
      def sighash_type?(preimage, type_hex)
        "#{type_hex}000000".casecmp?(preimage[-8..])
      end

      # +checkPreimage+ of the binding +ref+ on chain: false when the hash differs,
      # or the sighash type is not the one the script appends to its signature
      # (+node+, the +check_preimage+ value: +sighashFlag+, default 0x41). The
      # operand must be an argument that +bind_preimage+ compared with the contract's
      # script. Equal bytes from elsewhere are not enough: this check may cover
      # another part of it.
      def check_bound_preimage(ref, env, ctx, binding_name, node = {})
        refuse = lambda do |reason|
          raise Runar::SDK::OnChainUnverifiableError.new(Thread.current[:runar_strict_method], binding_name, reason)
        end
        refuse.call(OTHER_DIGEST) if Thread.current[:runar_signature_checked]
        return false unless verify_preimage_real(env[ref], ctx.sighash)
        unless Thread.current[:runar_script_bytes].key?(ref)
          refuse.call('the preimage is not a SigHashPreimage argument of the method, so its scriptCode was not checked')
        end

        preimage = to_hex_arg(env[ref])
        return false unless sighash_type?(preimage, format('%02x', node['sighashFlag'] || 0x41))
        if node['bindingVariant'] == 'all' && [preimage[0, 8]].pack('H*').unpack1('l<') <= 1
          refuse.call('the method has @bindingVariant all, so it needs a transaction with nVersion greater than 1')
        end
        Thread.current[:runar_preimage_checked] = true
      end

      # Refuse unless the state section of the script, after its last OP_RETURN, is
      # the serialization of the mutable properties the interpreter runs with. The
      # whole section is compared: with a variable-length field, another state's
      # bytes can end with the caller's. Returns the section.
      def check_preimage_state(script, anf, env, method_name, binding_name)
        at = script ? State.find_last_op_return(script) : -1
        section = at.negative? ? nil : script[(at + 2)..]
        fields = Array(anf['properties']).reject { |p| p['readonly'] }.each_with_index.map do |p, i|
          StateField.new(name: p['name'], type: p['type'], index: i)
        end
        begin
          state = State.serialize_state(fields, env)
        rescue StandardError => e
          raise Runar::SDK::OnChainUnverifiableError.new(
            method_name, binding_name, "the current state cannot be serialized: #{e.message}"
          )
        end
        return state if section && section.casecmp?(state)

        raise Runar::SDK::OnChainUnverifiableError.new(
          method_name, binding_name, "the preimage's scriptCode does not carry the state the call runs with"
        )
      end

      # Verify that +SHA256(SHA256(preimage)) == sighash+ — the on-chain
      # +OP_PUSH_TX+ semantic for +checkPreimage+.
      def verify_preimage_real(preimage_val, sighash_bytes)
        return false unless sighash_bytes.is_a?(String) && sighash_bytes.bytesize == 32

        pre_hex = to_hex_arg(preimage_val)
        return false if pre_hex.nil?

        pre_bytes = [pre_hex].pack('H*')
        computed = Digest::SHA256.digest(Digest::SHA256.digest(pre_bytes))
        computed == sighash_bytes
      end

      # ---------------------------------------------------------------------------
      # Numeric helpers
      # ---------------------------------------------------------------------------

      # Convert any value to an Integer.
      #
      # Handles Ruby Integer, Float, Boolean, and String (including "42n" BigInt
      # notation from JSON serialization).
      #
      # @param v [Object]
      # @return [Integer]
      def to_int(v)
        case v
        when Integer then v
        when TrueClass  then 1
        when FalseClass then 0
        when Float   then v.to_i
        when String
          # "42n" format from JSON serialized bigints.
          if v.match?(/\A-?\d+n\z/)
            v.chomp('n').to_i
          elsif v.match?(/\A-?\d+\z/)
            v.to_i
          else
            # F-0161: a non-numeric string read as a number used to become 0,
            # a value the script never computes. Refuse it.
            raise "ANF interpreter: #{v.inspect} is not a number and cannot be read as one"
          end
        else
          0
        end
      end

      # Determine truthiness of a value using Runar/Bitcoin Script semantics.
      #
      # @param v [Object]
      # @return [Boolean]
      #
      # Matches on-chain Bitcoin Script OP_IF semantics for truthiness.
      # A value is falsy if it is empty, all-zero bytes, or negative zero (0x80).
      def is_truthy(v) # rubocop:disable Naming/PredicateName
        case v
        when TrueClass  then true
        when FalseClass then false
        when Integer    then v != 0
        when Float      then v != 0.0
        when String
          return false if v.empty?
          return false if v == '0' || v == 'false'
          # Hex-encoded byte string: apply Bitcoin Script semantics
          if v.length.even? && v.match?(/\A[0-9a-fA-F]*\z/)
            bytes = [v].pack('H*').bytes
            return false if bytes.empty?
            # All-zero bytes: falsy (e.g. "00", "0000")
            return false if bytes.all?(&:zero?)
            # Negative zero: all zeros except last byte is 0x80 (e.g. "80", "0080")
            return false if bytes[0...-1].all?(&:zero?) && bytes[-1] == 0x80
          end
          true
        else false
        end
      end

      # ---------------------------------------------------------------------------
      # Byte encoding helpers
      # ---------------------------------------------------------------------------

      # Convert an integer to a little-endian sign-magnitude hex string --
      # exactly what OP_NUM2BIN computes (NEW-013).
      #
      # The order of the two steps below is load-bearing. This used to set the
      # sign bit on the last MAGNITUDE byte and pad zeros AFTER it, so
      # +num2bin(-1, 2)+ produced +8100+ while the script produces +0180+. The
      # result is the bytes the SDK puts in the call transaction, so the wrong
      # order built continuations the deployed script rejects -- and six of the
      # seven SDKs shared the mistake, which is why tier-vs-tier parity never
      # caught it.
      #
      # The engine pads FIRST and then puts the sign bit on the new
      # most-significant byte.
      #
      # @param n        [Integer]
      # @param byte_len [Integer]
      # @return [String] hex-encoded bytes (2 * byte_len characters)
      def num2bin_hex(n, byte_len)
        # 1. Minimal BSV script-number encoding: little-endian magnitude with
        #    the sign in bit 7 of the top byte, growing one byte when magnitude
        #    data already occupies that bit.
        negative = n < 0

        result_bytes = []
        tmp = n.abs
        while tmp > 0
          result_bytes << (tmp & 0xff)
          tmp >>= 8
        end
        unless result_bytes.empty?
          if (result_bytes.last & 0x80) != 0
            result_bytes << (negative ? 0x80 : 0x00)
          elsif negative
            result_bytes[-1] |= 0x80
          end
        end

        # 2a. D12 BM-F5: a negative size, or a field too narrow for the value,
        #     makes OP_NUM2BIN abort ("impossible encoding"). This used to
        #     truncate, an invented value the covenant refuses. An
        #     equal-length encoding is already final and needs no sign-bit move.
        raise "num2bin: negative size #{byte_len} -- OP_NUM2BIN aborts" if byte_len.negative?
        if result_bytes.length > byte_len
          raise "num2bin: #{n} needs #{result_bytes.length} bytes, more than the requested #{byte_len} " \
                '-- OP_NUM2BIN aborts'
        end
        return result_bytes.map { |b| format('%02x', b) }.join if result_bytes.length == byte_len

        # 2b. Padded: lift the sign bit off the magnitude, zero-extend, and
        #     re-apply it to the byte that is now most significant.
        sign_bit = 0
        unless result_bytes.empty?
          sign_bit = result_bytes.last & 0x80
          result_bytes[-1] &= 0x7f
        end
        result_bytes << 0x00 while result_bytes.length < byte_len
        result_bytes[byte_len - 1] |= 0x80 if sign_bit != 0

        result_bytes.map { |b| format('%02x', b) }.join
      end

      # Convert a little-endian sign-magnitude hex string to an integer.
      #
      # @param hex_str [String]
      # @return [Integer]
      def bin2num_int(hex_str)
        return 0 if hex_str.nil? || hex_str.empty?

        result_bytes = hex_str.scan(/../).map { |h| h.to_i(16) }
        return 0 if result_bytes.empty?

        negative = (result_bytes.last & 0x80) != 0
        result_bytes[-1] &= 0x7f

        result = 0
        result_bytes.each_with_index { |b, i| result |= b << (8 * i) }

        negative ? -result : result
      end

      # ---------------------------------------------------------------------------
      # Script-number bitwise / shift semantics (byte-array ops, NOT numeric)
      #
      # OP_AND/OP_OR/OP_XOR/OP_INVERT/OP_LSHIFT/OP_RSHIFT operate on the RAW BYTES
      # of the operands' minimal script-number encoding, not on their numeric
      # value. AND/OR/XOR require equal-length operands and abort otherwise;
      # shifts treat the byte array as a big-endian bit string, preserve its
      # length, and abort on a negative count. These helpers reproduce exactly
      # what the on-chain opcodes do so the interpreter (which models values as
      # integers) agrees with the deployed script byte-for-byte. Mirrors
      # packages/runar-testing/src/vm/utils.ts scriptNumber{Bitwise,Invert,Shift}.
      # ---------------------------------------------------------------------------

      # Encode an integer as minimal little-endian sign-magnitude bytes (Bitcoin
      # script-number format). 0 → []. Matches encode_script_number in the
      # compiler codegen and the TS vm/utils encodeScriptNumber.
      #
      # @param n [Integer]
      # @return [Array<Integer>] minimal byte values
      def encode_scriptnum_bytes(n)
        return [] if n == 0

        negative = n < 0
        abs_n    = n.abs
        bytes    = []
        while abs_n > 0
          bytes << (abs_n & 0xff)
          abs_n >>= 8
        end
        if (bytes.last & 0x80) != 0
          bytes << (negative ? 0x80 : 0x00)
        elsif negative
          bytes[-1] |= 0x80
        end
        bytes
      end

      # Decode minimal little-endian sign-magnitude bytes back to an integer.
      # [] → 0. Reuses the existing #bin2num_int decoder.
      #
      # @param bytes [Array<Integer>]
      # @return [Integer]
      def decode_scriptnum_bytes(bytes)
        return 0 if bytes.empty?

        bin2num_int(bytes.map { |b| format('%02x', b) }.join)
      end

      # Whether a +bin_op+ is a NUMERIC byte-array op (& | ^ << >>) — i.e. one
      # whose operands are script numbers rather than ByteStrings. Mirrors the TS
      # +isNumericByteOp+ guard: the op is one of the byte-array ops, the result
      # is not a ByteString, and neither operand is a (hex) string. Only these
      # thread the raw-stack-byte side-map; ByteString ops keep their own path.
      #
      # @param op          [String]
      # @param result_type [String, nil]
      # @param left        [Object]
      # @param right       [Object]
      # @return [Boolean]
      def numeric_byte_op?(op, result_type, left, right)
        %w[& | ^ << >>].include?(op) &&
          result_type != 'bytes' &&
          !left.is_a?(String) &&
          !right.is_a?(String)
      end

      # Source operators that consume their operands as SCRIPT NUMBERS, mapped
      # to the opcode they lower to. Those opcodes decode with
      # +fRequireMinimal = true+ and abort on a non-minimally-encoded operand.
      #
      # Deliberately EXCLUDES the byte-array ops +& | ^ ~+ (which take
      # non-minimal bytes and only require equal length) and the boolean ops
      # +&& ||+ (OP_BOOLAND/OP_BOOLOR read truthiness, not a decoded number).
      # +<< >>+ are handled separately: only their COUNT operand is a number.
      NUMERIC_CONSUMER_OPCODES = {
        '+' => 'OP_ADD',
        '-' => 'OP_SUB',
        '*' => 'OP_MUL',
        '/' => 'OP_DIV',
        '%' => 'OP_MOD',
        '==' => 'OP_NUMEQUAL',
        '===' => 'OP_NUMEQUAL',
        '!=' => 'OP_NUMNOTEQUAL',
        '!==' => 'OP_NUMNOTEQUAL',
        '<' => 'OP_LESSTHAN',
        '<=' => 'OP_LESSTHANOREQUAL',
        '>' => 'OP_GREATERTHAN',
        '>=' => 'OP_GREATERTHANOREQUAL',
      }.freeze

      # Abort when the operand bound to +ref+ carries threaded stack bytes that
      # are NOT the minimal encoding of its decoded value — exactly the
      # condition on which a numeric opcode's +fRequireMinimal+ decode fails
      # on-chain. A shift preserves its operand's byte length, so +1 >> 1+
      # leaves the 1-byte [0x00]; re-minimising it to 0 off-chain reports a
      # spend the deployed script rejects, locking the UTXO.
      #
      # Only bindings produced by a byte-array op appear in +sbytes+; every
      # other value is minimal on-chain, so an absent entry is always fine. The
      # check is confined to the numeric consumers (see
      # {NUMERIC_CONSUMER_OPCODES}): OP_AND/OP_OR/OP_XOR/OP_INVERT and a
      # shift's VALUE operand legitimately take non-minimal bytes, so rejecting
      # them here would break spends the chain accepts (see
      # conformance/fuzz-regressions/entries/2026-07-14-chained-shift-or-nonminimal).
      #
      # @param opcode [String] opcode name for the abort message
      # @param ref    [String, nil] binding name of the operand
      # @param sbytes [Hash{String=>Array<Integer>}] raw-stack-byte side-map
      # @return [void]
      # @raise [RuntimeError] when the operand's bytes are non-minimal
      def assert_minimal_numeric_operand(opcode, ref, sbytes)
        raw = sbytes[ref]
        return if raw.nil?
        # The bound preimage is a ByteString, not a script number.
        return if hexify_scriptnum_bytes(raw).casecmp?(Thread.current[:runar_bound_preimage].to_s)

        decoded = decode_scriptnum_bytes(raw)
        minimal = encode_scriptnum_bytes(decoded)
        return if raw == minimal

        raise "#{opcode}: non-minimally encoded script number " \
              "(operand bytes #{hexify_scriptnum_bytes(raw)} decode to #{decoded}, " \
              "minimal encoding is #{hexify_scriptnum_bytes(minimal)})"
      end

      # X-0044: the exact stack bytes of a verifyRabinSig operand, as hex. A
      # numeric value is its threaded byte-op bytes when it has them, else its
      # minimal Script-number encoding; a ByteString is its raw bytes (a
      # digit-only hex padding such as "10" is bytes, never decimal).
      #
      # @param ref    [String] binding name of the operand
      # @param env    [Hash] binding environment
      # @param sbytes [Hash{String=>Array<Integer>}] raw-stack-byte side-map
      # @return [String] hex
      def rabin_operand_hex(ref, env, sbytes)
        return hexify_scriptnum_bytes(sbytes[ref]) if sbytes[ref]
        raise "verifyRabinSig: operand '#{ref}' is not bound" unless env.key?(ref) && !env[ref].nil?

        v = env[ref]
        if v.is_a?(String) && !v.match?(/\A-?\d+n\z/)
          raise "verifyRabinSig: operand #{v.inspect} is not hex-encoded bytes" unless v.match?(/\A(?:[0-9a-fA-F]{2})*\z/)

          return v
        end
        # X-0044 round 2: anything but an Integer, a boolean or a String (an
        # Array, a Float, ...) is refused instead of being read as a number.
        unless v.is_a?(Integer) || v.is_a?(String) || v == true || v == false
          raise "verifyRabinSig: unsupported operand of type #{v.class}"
        end

        hexify_scriptnum_bytes(encode_scriptnum_bytes(to_int(v)))
      end

      # X-0044: verifyRabinSig as the compiled script computes it:
      # (sig^2 + padding) mod n == SHA256(msg) mod n, with sig, padding and n
      # read as unsigned little-endian integers of their stack bytes (F-144).
      #
      # Round 2 (review B1): where the compiled script ABORTS this raises, in
      # every mode, instead of answering false. The script aborts at exactly
      # two OP_VERIFY gates, in this order (measured on the real Spend engine):
      # padding >= 65536 (BUG-010) and sig >= n (F-368; n = 0 always trips it).
      # Answering false let !verifyRabinSig(..) and the any-of-N || pattern
      # report a spend valid that the chain rejects.
      def verify_rabin_sig(refs, env, sbytes)
        raise "verifyRabinSig: expected 4 operands, got #{refs.length}" unless refs.length == 4

        msg, sig, padding, n = refs.map { |r| rabin_operand_hex(r, env, sbytes) }
        unsigned = ->(h) { [h].pack('H*').bytes.each_with_index.sum { |b, i| b << (8 * i) } }
        raise 'verifyRabinSig: padding >= 65536, the script aborts here (OP_VERIFY)' if unsigned.call(padding) >= 65_536
        raise 'verifyRabinSig: sig >= n, the script aborts here (OP_VERIFY)' if unsigned.call(sig) >= unsigned.call(n)

        Runar::RabinSig.rabin_verify(msg, sig, padding, n)
      end

      # F-0712: verifyWOTS (the legacy, non-RFC WOTS+) as the compiled script
      # computes it. Where the script ABORTS this raises instead of answering
      # false: the public key is OP_SPLIT at 32 (a shorter key aborts) and the
      # signature size is pinned to 2144 by OP_SIZE / OP_EQUALVERIFY (R-135).
      # Otherwise the verdict is OP_EQUAL of the recomputed root against
      # pk[32..], so a key of any other length (at least 32) is a plain false,
      # which is what Runar::WOTS.verify answers for it.
      def verify_wots(args)
        raise "verifyWOTS: expected 3 operands, got #{args.length}" unless args.length == 3

        %w[msg sig pubkey].zip(args).each do |name, v|
          raise "verifyWOTS: #{name} must be hex-encoded bytes" unless v.is_a?(String) && v.match?(/\A(?:[0-9a-fA-F]{2})*\z/)
        end
        msg, sig, pk = args
        if pk.length / 2 < 32
          raise "verifyWOTS: public key is #{pk.length / 2} bytes, shorter than the 32-byte pubSeed split, " \
                'the script aborts here (OP_SPLIT)'
        end
        unless sig.length / 2 == 67 * 32
          raise "verifyWOTS: signature is #{sig.length / 2} bytes, not 2144, the script aborts here (OP_EQUALVERIFY)"
        end

        Runar::WOTS.verify(msg, sig, pk)
      end

      # Render raw stack bytes as a hex string for abort messages.
      #
      # @param bytes [Array<Integer>]
      # @return [String]
      def hexify_scriptnum_bytes(bytes)
        bytes.map { |b| format('%02x', b) }.join
      end

      # ---------------------------------------------------------------------------
      # Raw-stack-byte helpers (thread non-minimal chained intermediates)
      #
      # The +*_bytes+ helpers operate on RAW stack bytes — the exact byte array a
      # value would occupy on the deployed script's stack — NOT a value's minimal
      # encoding. This matters for CHAINED expressions: a shift/bitwise RESULT can
      # be a non-minimal byte array (e.g. +2 << 8+ leaves a 1-byte +0x00+, not the
      # empty encoding of 0), and feeding it to a length-sensitive +& | ^+/shift
      # must see that real length to agree with the deployed script. #eval_value
      # threads these bytes via a per-binding side-map (Thread.current
      # +:runar_script_bytes+); values from other sources (literals, arithmetic)
      # are minimal on-chain, so their bytes are re-derived via
      # #encode_scriptnum_bytes. Mirrors the TS anf-interpreter scriptNumber*Bytes.
      # ---------------------------------------------------------------------------

      # Carry a binding's raw stack bytes across an ALIAS — a binding whose value
      # IS another binding's slot: the +load_const "@ref:<name>"+ every local
      # rebind lowers to, an +if+ adopting its taken arm's last value, a +loop+
      # adopting its body's. Without this a chained length-sensitive op
      # re-minimises the aliased value and disagrees with the deployed script
      # (NEW-006: +2 << 8+ leaves a 1-byte +0x00+ on the stack but +[]+ when
      # re-minimised from the integer 0). The same holds for +update_prop+ and
      # +load_prop+ (F-0488): stack lowering renames or copies the stack slot in
      # every one of these cases and never emits an OP_BIN2NUM.
      #
      # CLEARS when the source has no entry: the alias target is then a freshly
      # pushed, minimal value, so a stale entry left by an EARLIER binding of the
      # SAME name (+let m0 = 2 << 8; m0 = 300;+) would otherwise be read as this
      # slot's width.
      #
      # @param from [String] name of the aliased (source) binding
      # @param to   [String] name of the aliasing (target) binding
      # @return [void]
      def alias_script_bytes(from, to)
        sbytes = (Thread.current[:runar_script_bytes] ||= {})
        if sbytes.key?(from)
          sbytes[to] = sbytes[from]
        else
          sbytes.delete(to)
        end
      end

      # OP_AND/OP_OR/OP_XOR on two raw byte arrays. Aborts on a length mismatch,
      # exactly like the on-chain opcodes.
      #
      # @param op [String] '&', '|', or '^'
      # @param av [Array<Integer>] raw stack bytes of the left operand
      # @param bv [Array<Integer>] raw stack bytes of the right operand
      # @return [Array<Integer>] result bytes (same length as the operands)
      def scriptnum_bitwise_bytes(op, av, bv)
        if av.length != bv.length
          name = op == '&' ? 'OP_AND' : op == '|' ? 'OP_OR' : 'OP_XOR'
          raise "#{name}: operands must be same length"
        end
        av.each_index.map do |i|
          case op
          when '&' then av[i] & bv[i]
          when '|' then av[i] | bv[i]
          else av[i] ^ bv[i]
          end
        end
      end

      # OP_INVERT: flip every bit of the operand's raw stack bytes
      # (length-preserving).
      #
      # @param av [Array<Integer>] raw stack bytes
      # @return [Array<Integer>] inverted bytes
      def scriptnum_invert_bytes(av)
        av.map { |x| (~x) & 0xff }
      end

      # OP_LSHIFT/OP_RSHIFT on raw stack bytes as a big-endian bit string,
      # preserving byte length (LSHIFT masks off overflow MSBs). +shift+ is the
      # numeric shift count (read as a number on-chain, so only +val+'s bytes are
      # length-significant). Aborts on a negative shift count.
      #
      # @param op    [String] '<<' or '>>'
      # @param val   [Array<Integer>] raw stack bytes to shift
      # @param shift [Integer]
      # @return [Array<Integer>] shifted bytes (same length as +val+)
      def scriptnum_shift_bytes(op, val, shift)
        if shift < 0
          raise(op == '<<' ? 'OP_LSHIFT: negative shift' : 'OP_RSHIFT: negative shift')
        end

        n = shift.to_i
        return val.dup if val.empty? || n == 0

        num = 0
        val.each { |byte| num = (num << 8) | byte }
        if op == '<<'
          bit_len = val.length * 8
          num = (num << n) & ((1 << bit_len) - 1)
        else
          num >>= n
        end
        result = Array.new(val.length, 0)
        (val.length - 1).downto(0) do |i|
          result[i] = num & 0xff
          num >>= 8
        end
        result
      end

      # OP_AND/OP_OR/OP_XOR on two script-number-valued integers (minimal
      # operands). Aborts on a length mismatch, exactly like the on-chain
      # opcodes. Used for the single-op path (values fresh from minimal
      # encoding); the chained path calls #scriptnum_bitwise_bytes directly.
      #
      # @param op [String] '&', '|', or '^'
      # @return [Integer]
      def scriptnum_bitwise(op, a, b)
        decode_scriptnum_bytes(
          scriptnum_bitwise_bytes(op, encode_scriptnum_bytes(a), encode_scriptnum_bytes(b)),
        )
      end

      # OP_INVERT on a script-number-valued integer (minimal operand).
      #
      # @param a [Integer]
      # @return [Integer]
      def scriptnum_invert(a)
        decode_scriptnum_bytes(scriptnum_invert_bytes(encode_scriptnum_bytes(a)))
      end

      # OP_LSHIFT/OP_RSHIFT on a script-number-valued integer (minimal operand).
      # Aborts on a negative shift count.
      #
      # @param op    [String] '<<' or '>>'
      # @param a     [Integer]
      # @param shift [Integer]
      # @return [Integer]
      def scriptnum_shift(op, a, shift)
        decode_scriptnum_bytes(scriptnum_shift_bytes(op, encode_scriptnum_bytes(a), shift))
      end

      # ---------------------------------------------------------------------------
      # Math helpers
      # ---------------------------------------------------------------------------

      # Integer square root using Newton's method (matching the Python reference).
      #
      # @param v [Integer]
      # @return [Integer]
      def integer_sqrt(v)
        return 0 if v <= 0

        x = v
        y = (x + 1) / 2
        while y < x
          x = y
          y = (x + v / x) / 2
        end
        x
      end

      # Integer base-2 logarithm (floor).
      #
      # @param v [Integer]
      # @return [Integer]
      def integer_log2(v)
        # The script is exact for every n > 0 and aborts for n <= 0 (N-103).
        raise 'log2: non-positive input' if v <= 0

        v.bit_length - 1
      end

      # ---------------------------------------------------------------------------
      # Private helpers
      # ---------------------------------------------------------------------------

      # Detect whether an assert predicate ref is +check_preimage(...)+.
      # The check is unenforceable without a real sighash, so under
      # +execute_strict_with_witness+ we skip it (mirroring the TS
      # AST interpreter, which does not run check_preimage in the test
      # harness either).
      def check_preimage_assert?(pred_ref)
        idx_map = Thread.current[:runar_method_body_index]
        return false unless idx_map

        pred = idx_map[pred_ref]
        pred.is_a?(Hash) && pred['kind'] == 'check_preimage'
      end

      # F-164 (round 2): Ruby port of the TS reference's
      # +detectAutoInjectedPrologueAsserts+
      # (packages/runar-sdk/src/anf-interpreter.ts) -- see that function's
      # doc comment for the full rationale. Structural (shape/position-
      # based, NOT binding-name-based) detection of the fixed 8-binding
      # sequence +compilers/ruby/lib/runar_compiler/frontend/anf_lower.rb+'s
      # stateful-prologue emitter injects at the START of every public
      # StatefulSmartContract method:
      #
      #   [0] load_param txPreimage
      #   [1] check_preimage(preimage: [0])
      #   [2] assert([1])                              <- mocked in strict mode
      #   [3] load_param txPreimage
      #   [4] call extractSigHashType([3])
      #   [5] load_const <declared sighash mode>
      #   [6] bin_op === ([4], [5])
      #   [7] assert([6])                              <- mocked in strict mode
      #
      # This sequence can only appear at index 0 of a method body -- the
      # compiler emits it before a single line of developer code, so a
      # user-written assert (even one that also calls
      # +extractSigHashType+) is lowered AFTER it, at a later index, and is
      # never matched here.
      #
      # We don't mark these two ANF nodes with the existing
      # +isAutoInjectedStateCheck+ field the way the exit-time
      # continuation-hash assert is marked: that field is part of the
      # serialized ANF IR, and setting it on the prologue asserts would add
      # a key to +conformance/tests/*/expected-ir.json+ for every stateful
      # fixture -- a compiler-golden move this item must not cause.
      #
      # @param body [Array<Hash>] the method's top-level binding list
      # @return [Set] identity set (by +object_id+ -- Ruby Hashes compare
      #   by value with +==+, so this is the identity-equivalent of the TS
      #   reference's +Set<ANFValue>+ object-reference check) of the two
      #   mocked assert VALUE hashes
      def detect_auto_injected_prologue_asserts(body)
        return Set.new if body.length < 8

        b0, b1, b2, b3, b4, b5, b6, b7 = body[0..7]
        is_load_tx_preimage = lambda do |b|
          b['value']['kind'] == 'load_param' && b['value']['name'] == 'txPreimage'
        end
        return Set.new unless is_load_tx_preimage.call(b0)

        v1, v2, v3, v4, v5, v6, v7 = [b1, b2, b3, b4, b5, b6, b7].map { |b| b['value'] }
        return Set.new unless v1['kind'] == 'check_preimage' && v1['preimage'] == b0['name']
        return Set.new unless v2['kind'] == 'assert' && v2['value'] == b1['name']
        return Set.new unless is_load_tx_preimage.call(b3)
        return Set.new unless v4['kind'] == 'call' && v4['func'] == 'extractSigHashType' &&
                               Array(v4['args']).first == b3['name']
        return Set.new unless v5['kind'] == 'load_const'
        return Set.new unless v6['kind'] == 'bin_op' && v6['op'] == '===' &&
                               v6['left'] == b4['name'] && v6['right'] == b5['name']
        return Set.new unless v7['kind'] == 'assert' && v7['value'] == b6['name']

        Set.new([v2.object_id, v7.object_id])
      end

      # Detect whether an assert predicate ref is the auto-emitted
      # continuation-hash check the compiler appends to every
      # stateful-contract public method. Pattern:
      #
      #   bin_op === bytes (hash256_ref, extractOutputHash_ref)
      #     where hash256_ref = call hash256(cat_ref)
      #       and cat_ref     = call cat(state_ref, change_ref)
      #       and state_ref   = call computeStateOutput(...)
      #             OR  state_ref upstream depends on get_state_script
      #       and change_ref  = call buildChangeOutput(...)
      #
      # Only matches when the structural shape is unambiguously the
      # compiler-emitted continuation check; otherwise returns false.
      def continuation_hash_assert?(pred_ref)
        idx_map = Thread.current[:runar_method_body_index]
        return false unless idx_map

        pred = idx_map[pred_ref]
        return false unless pred.is_a?(Hash) && pred['kind'] == 'bin_op'
        return false unless ['===', '==', '!==', '!='].include?(pred['op'])

        left  = idx_map[pred['left']]
        right = idx_map[pred['right']]
        return false unless left.is_a?(Hash) && left['kind'] == 'call' && left['func'] == 'hash256'
        return false unless right.is_a?(Hash) && right['kind'] == 'call' && right['func'] == 'extractOutputHash'

        cat_ref = Array(left['args']).first
        cat_node = cat_ref ? idx_map[cat_ref] : nil
        return false unless cat_node.is_a?(Hash) && cat_node['kind'] == 'call' && cat_node['func'] == 'cat'

        cat_args = Array(cat_node['args'])
        state_node = cat_args[0] ? idx_map[cat_args[0]] : nil
        change_node = cat_args[1] ? idx_map[cat_args[1]] : nil

        # The "state half" of the cat is one of three shapes the compiler
        # emits depending on the contract surface:
        #   - +call computeStateOutput(...)+ — standard stateful contract
        #     desugar path
        #   - +get_state_script+ ANF kind — earlier IR shape some methods
        #     bake out directly
        #   - +add_output(...)+ — when the user's body calls
        #     +this.addOutput(satoshis, ...stateValues)+, the compiler reuses
        #     that node as the state-output reference and concats it with the
        #     change output for the continuation hash.
        state_ok = state_node.is_a?(Hash) && (
          (state_node['kind'] == 'call' && state_node['func'] == 'computeStateOutput') ||
          state_node['kind'] == 'get_state_script' ||
          state_node['kind'] == 'add_output'
        )
        change_ok = change_node.is_a?(Hash) && change_node['kind'] == 'call' && change_node['func'] == 'buildChangeOutput'

        state_ok && change_ok
      end

      # If the binding referenced by an +assert+ predicate originated in
      # one of the three intent-intrinsic desugar shapes, return a
      # contextual error string matching the TS source-level interpreter.
      # Otherwise return +nil+ so the caller falls back to the generic
      # {AssertionFailureError} message.
      #
      # Recognised shapes (LEFT = bin_op +===+ bytes operand):
      # - +hash256(<load_param '_prevOutScript_<idx>'>)+ → emit
      #   "extractPrevOutputScript(<idx>): hash256(witness) !== expectedHash"
      # - +hash256(<load_param '_serialisedOutputs'>)+ → emit
      #   "requireOutputP2PKH: hash256(serialisedOutputs) !== preimage.hashOutputs"
      # - +substr(<load_param '_serialisedOutputs'>, 0, *)+ → emit
      #   "requireOutputP2PKH(<idx>): output bytes mismatch" (with
      #   +<idx> = offset / 34+)
      #
      # @param pred_ref [String] the +value['value']+ ref on the assert node
      # @return [String, nil]
      def intent_assert_context(pred_ref)
        return nil unless Thread.current[:runar_witness_bytes]

        idx_map = Thread.current[:runar_method_body_index]
        return nil unless idx_map

        pred = idx_map[pred_ref]
        return nil unless pred.is_a?(Hash) && pred['kind'] == 'bin_op'
        return nil unless ['===', '==', '!==', '!='].include?(pred['op'])

        left = idx_map[pred['left']]
        return nil unless left.is_a?(Hash) && left['kind'] == 'call'

        call_args = Array(left['args'])
        first_arg = call_args.first ? idx_map[call_args.first] : nil

        if left['func'] == 'hash256' && first_arg.is_a?(Hash) && first_arg['kind'] == 'load_param'
          name = first_arg['name'].to_s
          if name.start_with?('_prevOutScript_')
            idx = name.sub('_prevOutScript_', '')
            return "extractPrevOutputScript(#{idx}): hash256(witness) !== expectedHash"
          elsif name == '_serialisedOutputs'
            return 'requireOutputP2PKH: hash256(serialisedOutputs) !== preimage.hashOutputs'
          end
        end

        if left['func'] == 'substr' && first_arg.is_a?(Hash) && first_arg['kind'] == 'load_param' &&
           first_arg['name'].to_s == '_serialisedOutputs'
          offset_node = call_args[1] ? idx_map[call_args[1]] : nil
          length_node = call_args[2] ? idx_map[call_args[2]] : nil
          length_val = length_node.is_a?(Hash) ? length_node['value'] : nil
          # Only emit the requireOutputP2PKH-substr error for the 34-byte
          # canonical-P2PKH window; other substr( _serialisedOutputs, ...)
          # callsites would be unrelated.
          if length_val.to_i == 34
            offset_val = offset_node.is_a?(Hash) ? offset_node['value'].to_i : 0
            idx = offset_val / 34
            return "requireOutputP2PKH(#{idx}): output bytes mismatch"
          end
        end

        nil
      end

      # Find a public method by name in the ANF IR.
      #
      # @param anf         [Hash]
      # @param method_name [String]
      # @return [Hash, nil]
      def find_public_method(anf, method_name)
        Array(anf['methods']).find do |m|
          m['name'] == method_name && m['isPublic']
        end
      end
    end
  end
end
