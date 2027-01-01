# frozen_string_literal: true

require 'digest'
require_relative 'types'
require_relative 'errors'
require_relative 'provider'
require_relative 'signer'
require_relative 'state'
require_relative 'deployment'
require_relative 'calling'
require_relative 'oppushtx'
require_relative 'anf_interpreter'
require_relative 'wallet'
require_relative 'ordinals'

# RunarContract — runtime wrapper for a compiled Runar contract.
#
# Handles deployment, method invocation, state tracking, and script
# construction. Mirrors the Python SDK RunarContract class in structure and
# behavior.
#
# Public method names (get_state, set_state, get_locking_script, etc.) mirror
# the Python and Go SDKs for cross-language consistency. The Naming/AccessorMethodName
# and Naming/PredicatePrefix cops are suppressed on these methods because matching
# the SDK interface across four languages takes priority over Ruby naming conventions.
#
# Usage (stateless):
#
#   artifact = Runar::SDK::RunarArtifact.from_json(File.read('Contract.json'))
#   contract = Runar::SDK::RunarContract.new(artifact, [pub_key_hash])
#   contract.connect(provider, signer)
#   txid, _tx = contract.deploy
#   txid, _tx = contract.call('unlock', [sig, pub_key])
#
# Usage (stateful):
#
#   contract = Runar::SDK::RunarContract.new(artifact, [0])   # count = 0
#   txid, _tx = contract.deploy(provider, signer)
#   txid, _tx = contract.call('increment', [], provider, signer)
#   contract.get_state  # => { 'count' => 1 }
#
# Method visibility notes:
#   - State helpers (encode_push_data, encode_script_int, serialize_state, etc.)
#     are called via State.method_name — they are public module-function methods
#     on Runar::SDK::State.
#   - Deployment/calling/oppushtx helpers (select_utxos, build_deploy_transaction,
#     etc.) are called via SDK.method_name — they are public module-function
#     methods on Runar::SDK.

module Runar
  module SDK
    # Producer-side marker (issue #106) for the deliberately-empty branch of an
    # OR-CHECKSIG method — checkSig(sigA, pkA) || checkSig(sigB, pkB), where the
    # `||` short-circuits (NEW-014): the second OP_CHECKSIG runs only when the
    # first branch FAILS, and the first then ran with a non-empty signature. Only the
    # matching branch supplies a real signature; the failing branch MUST push an
    # empty signature (OP_0) or BIP146 NULLFAIL rejects the whole spend.
    #
    # Pass EMPTY_SIG as the call arg for the non-matching Sig slot: the SDK
    # pushes OP_0 for it and never signs it, distinct from nil (auto-sign) and
    # an explicit hex-bytes value. Coexists with nil at the same call —
    # call('execute', [nil, EMPTY_SIG]) signs only slot 0. A globally-interned
    # symbol so identity holds process-wide.
    EMPTY_SIG = :__runar_sdk_empty_sig__

    # Type guard: is this call arg the EMPTY_SIG marker (issue #106)?
    def self.empty_sig?(value)
      value.equal?(EMPTY_SIG)
    end

    # rubocop:disable Naming/AccessorMethodName, Naming/PredicatePrefix
    class RunarContract
      attr_reader :artifact, :inscription

      # @param artifact         [RunarArtifact] compiled contract artifact
      # @param constructor_args [Array]         constructor argument values
      # @raise [ArgumentError] when arg count does not match the ABI
      def initialize(artifact, constructor_args, restoring: false)
        expected = artifact.abi.constructor_params.length
        actual   = constructor_args.length
        if actual != expected
          raise ArgumentError,
                "RunarContract: expected #{expected} constructor args for " \
                "#{artifact.contract_name}, got #{actual}"
        end

        unless restoring
          check_byte_string_ctor_args(artifact, constructor_args)
          # F-0162: numeric / boolean params take native values; nil is refused for every type.
          artifact.abi.constructor_params.zip(constructor_args).each do |param, arg|
            problem = RunarContract.typed_arg_problem(param.type, arg, true)
            next if problem.nil?

            raise InvalidConstructorArgError,
                  "RunarContract: constructor arg '#{param.name}' (#{param.type}) " \
                  "of #{artifact.contract_name} #{problem}"
          end
          check_pq_pubkey_ctor_args(artifact, constructor_args)
        end

        @artifact         = artifact
        @constructor_args = constructor_args.dup
        @state            = {}
        @code_script      = ''
        @current_utxo     = nil
        @provider         = nil
        @signer           = nil
        @inscription      = nil
        # Witness values for intent-covenant intrinsic auto-injected params.
        # `_prevOutScript_<i>` values are stored per-input-index in
        # `@prev_out_scripts`; `_serialisedOutputs` is stored in
        # `@serialised_outputs`. Both are lowercase hex strings (normalized
        # in the setters). Read by the call-builder when assembling the
        # unlocking script for methods that use extractPrevOutputScript /
        # requireOutputP2PKH.
        @prev_out_scripts   = {}
        @serialised_outputs = nil

        init_state_from_constructor_args(restoring)
      end

      # Supply the prev-output locking-script witness for input +input_index+.
      # Required for methods that call +extractPrevOutputScript(input_index)+,
      # which the compiler lowers into an auto-injected
      # +_prevOutScript_<input_index>+ ABI param.
      #
      # @param input_index [Integer] literal input index passed to extractPrevOutputScript
      # @param value       [String]  hex string (with or without 0x prefix) — case-insensitive
      def set_prev_out_script(input_index, value)
        @prev_out_scripts[input_index] = SDK.normalize_witness_hex(value)
      end

      # Supply the serialised-outputs witness for the current call. Required
      # for methods that call +requireOutputP2PKH(...)+, which the compiler
      # lowers into an auto-injected +_serialisedOutputs+ ABI param.
      #
      # @param value [String] hex string (with or without 0x prefix)
      def set_serialised_outputs(value)
        @serialised_outputs = SDK.normalize_witness_hex(value)
      end

      # Attach a 1sat ordinals inscription to this contract.
      #
      # The inscription envelope is injected into the locking script between the
      # compiled code and the state section (if any). Once deployed, the inscription
      # is immutable -- it persists identically across all state transitions.
      #
      # N-043 -- RAISES when the envelope would break the contract's own
      # +SIZE(_codePart)+ pin. A stateful contract with a variable-length state
      # section carries an equality pin on the deployed code-part length, and
      # the envelope lands INSIDE the code part (see #get_code_part_hex). The
      # compiler bakes that number before any inscription exists, so the pinned
      # length and the real one differ by the envelope's size and every honest
      # spend aborts at OP_VERIFY -- with the funds already committed. Refusing
      # here turns a permanent, silent lock into a loud error before a single
      # satoshi moves.
      #
      # @param insc [Inscription] inscription data (content_type + hex data)
      # @return [self] for chaining
      # @raise [ArgumentError] when the envelope would break an exact code-part
      #   length pin
      def with_inscription(insc)
        previous = @inscription
        @inscription = insc
        begin
          assert_code_part_length_pin_honoured
        rescue ArgumentError
          @inscription = previous
          raise
        end
        self
      end

      # Return the UTXO currently tracked by this contract, or nil if not deployed.
      #
      # @return [Utxo, nil]
      def get_utxo
        @current_utxo
      end

      # Store provider and signer for use by subsequent deploy/call invocations.
      #
      # @param provider [Provider]
      # @param signer   [Signer]
      def connect(provider, signer)
        @provider = provider
        @signer   = signer
      end

      # Deploy the contract to the blockchain.
      #
      # Builds the locking script (code + optional state), selects UTXOs,
      # constructs and signs the transaction, broadcasts it, and begins
      # tracking the contract UTXO.
      #
      # @param provider [Provider, nil]      overrides connected provider
      # @param signer   [Signer, nil]        overrides connected signer
      # @param options  [DeployOptions, nil] deployment parameters
      # @return [Array(String, TransactionData)] [txid, transaction]
      def deploy(provider = nil, signer = nil, options = nil)
        provider = resolve_provider(provider, 'deploy')
        signer   = resolve_signer(signer, 'deploy')
        opts     = options || DeployOptions.new

        # F-0072: the coins that pay are the funding signer's, so look them up at
        # its address and never guess who gets the change.
        require_change_address(opts, 'deploy')
        funding_signer = opts.funding_signer || signer
        address        = funding_signer.get_address
        change_address = opts.change_address.to_s.empty? ? address : opts.change_address
        SDK.assert_no_published_test_key(
          provider.get_network, address, change_address, "#{@artifact.contract_name}.deploy"
        )
        locking_script = get_locking_script

        # DoS-bound: reject pathological scripts BEFORE any signing / broadcast.
        SDK.assert_script_hex_under_limit(
          locking_script, SDK::MAX_SCRIPT_BYTES,
          "#{@artifact.contract_name}.deploy"
        )

        # R-062: and refuse to fund a script reaching a builtin the compiler
        # does not claim is sound unless the caller says so here, in the same
        # breath as the money.
        SDK.assert_unsound_primitives_acknowledged(
          @artifact, opts.acknowledge_unsound,
          "#{@artifact.contract_name}.deploy"
        )

        fee_rate  = provider.get_fee_rate
        all_utxos = provider.get_utxos(address)

        raise "RunarContract.deploy: no UTXOs found for #{address}" if all_utxos.empty?

        utxos         = SDK.select_utxos(all_utxos, opts.satoshis, locking_script.length / 2, fee_rate: fee_rate)
        change_script = SDK.build_p2pkh_script(change_address)

        tx_hex, input_count = SDK.build_deploy_transaction(
          locking_script, utxos, opts.satoshis, change_address, change_script, fee_rate: fee_rate
        )

        # Sign all P2PKH funding inputs. Funding inputs are signed by
        # funding_signer when set (#134): the deploy signer may not own the
        # funding coins. Defaults to the connected signer.
        signed_tx = tx_hex
        pub_key   = funding_signer.get_public_key
        input_count.times do |i|
          utxo      = utxos[i]
          sig       = funding_signer.sign(signed_tx, i, utxo.script, utxo.satoshis)
          unlock    = State.encode_push_data(sig) + State.encode_push_data(pub_key)
          signed_tx = SDK.insert_unlocking_script(signed_tx, i, unlock)
        end

        txid = provider.broadcast(signed_tx)

        @current_utxo = Utxo.new(
          txid: txid, output_index: 0,
          satoshis: opts.satoshis, script: locking_script
        )

        tx = begin
          provider.get_transaction(txid)
        rescue StandardError
          TransactionData.new(
            txid: txid, version: 1,
            outputs: [TxOutput.new(satoshis: opts.satoshis, script: locking_script)],
            raw: signed_tx
          )
        end

        [txid, tx]
      end

      # Deploy the contract using a BRC-100 wallet.
      #
      # The wallet owns the coins and creates the transaction itself via
      # +create_action+. Requires the contract to be connected to a
      # WalletProvider (via +connect+).
      #
      # @param satoshis    [Integer]     satoshis to lock in the contract output (default: 1)
      # @param description [String, nil] human-readable description for the wallet action
      # @param acknowledge_unsound [Array<String>] builtins the caller accepts despite
      #   the compiler not claiming they are sound (R-062). Required — naming each one —
      #   when the artifact declares +unsound_primitives+; ignored otherwise. Same
      #   mechanism and same error as +DeployOptions#acknowledge_unsound+ on +deploy+.
      # @return [Hash] { txid: String, output_index: Integer }
      def deploy_with_wallet(satoshis: 1, description: nil, acknowledge_unsound: [])
        unless @provider.is_a?(WalletProvider)
          raise 'deploy_with_wallet requires a connected WalletProvider. ' \
                'Call connect(wallet_provider, signer) first.'
        end

        wallet = @provider.wallet
        basket = @provider.basket
        locking_script = get_locking_script
        desc = description || 'Runar contract deployment'

        # DoS-bound: reject pathological scripts BEFORE involving the wallet.
        SDK.assert_script_hex_under_limit(
          locking_script, SDK::MAX_SCRIPT_BYTES,
          "#{@artifact.contract_name}.deploy_with_wallet"
        )

        # R-062: the wallet is a SECOND funding path, and it must make the same
        # decision +deploy+ makes. Before +create_action+, so no wallet is ever
        # asked for the coins.
        SDK.assert_unsound_primitives_acknowledged(
          @artifact, acknowledge_unsound,
          "#{@artifact.contract_name}.deploy_with_wallet"
        )

        result = wallet.create_action(
          description: desc,
          outputs: [{
            locking_script: locking_script,
            satoshis: satoshis,
            output_description: "Deploy #{@artifact.contract_name}",
            basket: basket
          }]
        )

        txid = result[:txid] || result['txid'] || ''
        raw_tx = result[:raw_tx] || result['raw_tx']
        output_index = 0

        # Cache the raw tx if available. F-0150: the wallet's raw_tx must hash
        # to the txid it reported, or the cache would hold another
        # transaction's bytes under this txid.
        if raw_tx && !raw_tx.empty?
          WalletProvider.verify_raw_tx_txid(txid, raw_tx)
          @provider.cache_tx(txid, raw_tx)
        end

        @current_utxo = Utxo.new(
          txid: txid,
          output_index: output_index,
          satoshis: satoshis,
          script: locking_script
        )

        { txid: txid, output_index: output_index }
      end

      # Invoke a public method (spend the contract UTXO).
      #
      # For stateful contracts, the preimage and k=1 OP_PUSH_TX signature are
      # computed automatically. For methods with +Sig+ params, a 72-byte
      # placeholder is substituted during transaction construction then replaced
      # with a real signature.
      #
      # @param method_name [String]          ABI method name
      # @param args        [Array]           user-supplied arguments
      # @param provider    [Provider, nil]   overrides connected provider
      # @param signer      [Signer, nil]     overrides connected signer
      # @param options     [CallOptions, nil]
      # @return [Array(String, TransactionData)] [txid, transaction]
      def call(method_name, args = [], provider = nil, signer = nil, options = nil)
        provider = resolve_provider(provider, 'call')
        signer   = resolve_signer(signer, 'call')

        prepared   = prepare_call(method_name, args, provider, signer, options)
        signatures = {}
        prepared.sig_indices.each do |idx|
          # Stateful contracts: checkPreimage is auto-injected at method entry,
          # so the user checkSig executes AFTER the OP_CODESEPARATOR — the
          # sighash must be computed over the subscript trimmed at that
          # separator. Issue #42: the trim must land at the *real* on-chain
          # codesep byte position, which get_code_sep_index now recovers via
          # find_codesep_offsets.
          # Stateless contracts: the user controls statement order and may place
          # checkSig BEFORE the codesep (e.g. CovenantVault) — those must use the
          # FULL script, so the trim stays gated on the parent class. A stateful
          # contract with ZERO mutable fields (empty state_fields) still injects
          # checkPreimage at entry, so the trim is gated on parent_stateful
          # (artifact parent_class), NOT is_stateful (issue #44).
          # F-0204: that is the rule for an artifact without
          # script_code_params; with the field, each Sig gets the part the
          # compiler recorded for it.
          signatures[idx] = signer.sign(
            prepared.tx_hex, 0,
            sig_subscript(prepared.contract_utxo.script, method_name, idx, prepared.sig_sep_idx),
            prepared.contract_utxo.satoshis
          )
        end

        # Not finalize_call: that one checks signatures made outside the SDK, and
        # MockSigner returns a placeholder.
        finalize_call_and_commit(prepared, signatures, provider)
      end

      # Prepare a method call without signing the primary contract input's Sig
      # params. Returns a +PreparedCall+ struct for use with +finalize_call+.
      #
      # P2PKH funding inputs ARE signed. Only the primary contract input's Sig
      # params are left as 72-byte placeholders.
      #
      # prepare_call does not change the tracked state or UTXO, on success or
      # on error: the post-call state rides in +PreparedCall#state_after+ and
      # finalize_call commits it only after a successful broadcast. An
      # abandoned PreparedCall needs no cleanup.
      #
      # @param method_name [String]
      # @param args        [Array, nil]
      # @param provider    [Provider, nil]
      # @param signer      [Signer, nil]
      # @param options     [CallOptions, nil]
      # @return [PreparedCall]
      def prepare_call(method_name, args = [], provider = nil, signer = nil, options = nil)
        # D12 SDK-F1/F2: prepare_call never leaves the tracked state or UTXO
        # changed -- on success OR on any error. The post-call state travels in
        # the PreparedCall (+state_after+) and finalize_call commits it only
        # after a successful broadcast, so an abandoned or superseded
        # PreparedCall needs no cleanup.
        state_snapshot = Marshal.load(Marshal.dump(@state))
        utxo_snapshot  = @current_utxo
        begin
          prepare_call_impl(method_name, args, provider, signer, options)
        ensure
          @state        = state_snapshot
          @current_utxo = utxo_snapshot
        end
      end

      # rubocop:disable Metrics/AbcSize, Metrics/MethodLength, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity
      def prepare_call_impl(method_name, args, provider, signer, options)
        provider = resolve_provider(provider, 'prepare_call')
        signer   = resolve_signer(signer, 'prepare_call')
        args     = Array(args)
        # The state this call starts from (prepare_call restores it on exit).
        state_before = @state.dup

        method = find_method(method_name)
        unless method
          raise ArgumentError,
                "RunarContract.prepare_call: method '#{method_name}' not found in #{@artifact.contract_name}"
        end

        is_stateful = !@artifact.state_fields.empty?
        # parent_stateful gates ONLY the issue-#42/#44 terminal sighash subscript
        # trim. A StatefulSmartContract with zero mutable fields has empty
        # state_fields yet still injects checkPreimage at method entry, so its
        # user checkSig runs after the OP_CODESEPARATOR. parent_class is the
        # authoritative signal; fall back to is_stateful for older artifacts.
        parent_class    = @artifact.respond_to?(:parent_class) ? @artifact.parent_class.to_s : ''
        parent_stateful = parent_class.empty? ? is_stateful : parent_class == 'StatefulSmartContract'

        method_needs_change     = method.params.any? { |p| p.name == '_changePKH' }
        method_needs_new_amount = method.params.any? { |p| p.name == '_newAmount' }
        # Whether the unlocking script is prefixed with _codePart. New artifacts
        # carry the authoritative uses_code_part flag (true for continuation
        # builders AND terminal var-length-state readers -- issue #100). Older
        # artifacts lack it; fall back to the legacy rule (codePart iff change).
        method_uses_code_part = method.uses_code_part.nil? ? method_needs_change : method.uses_code_part

        # Drop auto-injected continuation params AND intent-intrinsic witness
        # params (`_prevOutScript_<i>`, `_serialisedOutputs`) from the
        # user-facing arg count check. Witness values come from
        # set_prev_out_script / set_serialised_outputs, not from the args array.
        # Shared with the typed-wrapper codegen (F-245).
        user_params = method.params.reject do |p|
          SDK.sdk_supplied_param?(p.name, p.type, is_stateful)
        end

        if user_params.length != args.length
          raise ArgumentError,
                "RunarContract.prepare_call: method '#{method_name}' expects " \
                "#{user_params.length} args, got #{args.length}"
        end

        unless @current_utxo
          raise 'RunarContract.prepare_call: contract is not deployed. Call deploy() or from_txid() first.'
        end

        # DoS-bound: reject pathological scripts BEFORE any signing / broadcast.
        SDK.assert_script_hex_under_limit(
          @current_utxo.script, SDK::MAX_SCRIPT_BYTES,
          "#{@artifact.contract_name}.call(#{method_name})"
        )

        contract_utxo = Utxo.new(
          txid: @current_utxo.txid, output_index: @current_utxo.output_index,
          satoshis: @current_utxo.satoshis, script: @current_utxo.script
        )
        opts           = options || CallOptions.new

        # F-1345: a terminal stateful method has no continuation output. Without
        # terminal_outputs the contract value goes back to the caller as change;
        # re-creating the contract here would report e.g. a burn that never
        # happened. Options that describe a continuation are refused. An artifact
        # without the flag keeps the continuation: absent also means "not terminal".
        is_terminal_method = is_stateful && method.is_terminal == true
        refuse_continuation_options(method_name, opts) if is_terminal_method

        # Funding (and terminal fee) inputs are signed by funding_signer when
        # set (#134). The method's own Sig args stay with the connected signer.
        # F-0072: the coins that pay are the funding signer's, so look them up at
        # its address and never guess who gets the change. A call with
        # terminal_outputs looks up no coins and has no change output.
        require_change_address(opts, 'prepare_call') if Array(opts.terminal_outputs).empty?
        funding_signer = opts.funding_signer || signer
        address        = funding_signer.get_address
        change_address = opts.change_address.to_s.empty? ? address : opts.change_address

        extra_input_count = Array(opts.additional_contract_inputs).length
        estimated_inputs  = 1 + extra_input_count + 1
        resolved_args, sig_indices, preimage_index, prevouts_indices =
          resolve_method_args(args, user_params, signer, estimated_inputs: estimated_inputs)

        # F-0162: numeric / boolean args take native values, and no nil
        # survives auto-resolution (it would be encoded as an empty push).
        user_params.each_with_index do |param, i|
          problem = RunarContract.typed_arg_problem(param.type, resolved_args[i], true)
          next if problem.nil?

          raise ArgumentError,
                "RunarContract.prepare_call: method '#{method_name}' arg '#{param.name}' (#{param.type}) #{problem}"
        end

        # N-045 (defence in depth): a fixed-width method arg must have its
        # declared width -- a covenant may copy it straight into its state.
        user_params.each_with_index do |param, i|
          State.check_fixed_width_value(
            resolved_args[i], param.type,
            "RunarContract.prepare_call: method '#{method_name}' arg '#{param.name}' (index #{i})"
          )
        end

        # Soft heuristic (issue #106): warn only for likely OR-CHECKSIG, not
        # genuine multi-sig. Two or more AUTO-signed Sig slots on an OR-CHECKSIG
        # method means every branch gets a real signature, and the branch that
        # fails then carries a non-empty invalid one -- which BIP146 NULLFAIL
        # rejects, taking the whole spend with it. Pass EMPTY_SIG for the
        # non-matching branch instead.
        if sig_indices.length >= 2 && likely_or_checksig?
          warn("runar-sdk: warning: #{@artifact.contract_name}.call('#{method_name}') " \
               "has #{sig_indices.length} auto-signed Sig slots. If this is an " \
               "OR-CHECKSIG method, pass EMPTY_SIG for the non-matching " \
               "branch(es) to satisfy BIP146 NULLFAIL (issue #106).")
        end

        needs_op_push_tx    = preimage_index >= 0 || is_stateful
        method_selector_hex = compute_method_selector(method_name, is_stateful)
        # F-0204: refuse a method no single digest covers before building anything.
        recorded_separator(method_name, 'Sig', sig_indices) unless sig_indices.empty?
        # A preimage the caller supplied needs no lookup. A contract with state
        # fields takes none from the caller: the SDK supplies them all.
        preimage_slots = unless is_stateful
                           user_params.each_index.select { |i| user_params[i].type == 'SigHashPreimage' && args[i].nil? }
                         end
        code_sep_idx        = get_code_sep_index(find_method_index(method_name), preimage_slots)

        change_pkh_hex = compute_change_pkh(signer, is_stateful, method_needs_change, opts)

        # Pre-resolve intent-intrinsic witness hex (raises
        # WitnessValueMissingError if a `_prevOutScript_<i>` or
        # `_serialisedOutputs` param wasn't set on the contract). Resolving
        # up-front means the error is raised BEFORE any signing / broadcast.
        intent_witness_hex = build_intent_witness_hex(method)

        # Auto-compute new state via ANF interpreter when artifact has ANF IR.
        # This also resolves data outputs declared via this.addDataOutput(...)
        # in the method body, which the SDK needs to emit in the tx so the
        # on-chain continuation-hash check matches at spend time. The ANF
        # interpreter must run even when an explicit new_state is supplied,
        # because data outputs are part of the method's spend-time behavior
        # (not state) and the caller cannot pre-compute them.
        resolved_data_outputs = Array(opts.data_outputs).map do |entry|
          if entry.is_a?(Hash)
            { script: entry[:script] || entry['script'], satoshis: entry[:satoshis] || entry['satoshis'] }
          else
            entry
          end
        end
        # State-class outputs (state continuation + raw) in source order, from
        # the ANF interpreter. Empty for methods that emit no add_raw_output(...)
        # (finding G1) — the raw-output rebuild below is a no-op in that case.
        anf_ordered_outputs = []
        if is_stateful && @artifact.anf
          named_args = build_named_args(user_params, resolved_args)
          # The interpreter knows only the EXPANDED scalar property names, so a
          # grouped FixedArray entry has to be spread over its synthetic leaves
          # first — see flatten_fixed_array_state.
          flat_state = flatten_fixed_array_state(@state, @artifact.state_fields)
          # F-024 (R14): a default single-output continuation reads its own
          # satoshis (continuationAmount() = _newAmount) and the spent UTXO's
          # (extractAmount(txPreimage)); both are known before the tx is built,
          # and the state the script re-derives must match.
          interp_args = named_args.dup
          if @current_utxo
            interp_args['txPreimage'] = @current_utxo.satoshis.to_i
            if method_needs_new_amount
              # opts.satoshis is nil for a hand-built CallOptions, or a
              # generated typed wrapper's default options (N-143) — same
              # "unspecified" meaning as 0 (TS parity: `options?.satoshis ??
              # currentUtxo.satoshis`).
              interp_args['_newAmount'] =
                (opts.satoshis && opts.satoshis.positive? ? opts.satoshis : @current_utxo.satoshis).to_i
            end
          end
          # R67: extractScriptCode(txPreimage) gets the contract's OWN real
          # codePart (post-OP_CODESEPARATOR, CompactSize-prefixed exactly as
          # the BIP-143 preimage carries it) instead of the historical empty
          # dummy, so a method like FungibleToken#merge that inspects its
          # own scriptCode during off-chain state derivation sees realistic
          # bytes rather than aborting substr on an empty value.
          # get_code_sep_index is the SAME call every other signing path
          # uses to trim the codePart to the post-separator subscript.
          # N-189: trim the SPENT UTXO's locking script (the subscript the
          # primary input's preimage signs), not the bare codePart --
          # BIP-143's scriptCode carries the +OP_RETURN <state>+ tail too.
          utxo_script_hex = contract_utxo.script
          code_sep_idx = get_code_sep_index(find_method_index(method_name), preimage_slots)
          script_code_body = code_sep_idx >= 0 ? utxo_script_hex[(code_sep_idx + 1) * 2..] : utxo_script_hex
          # D12 D2: the real outpoint / nLockTime / input-0 nSequence of the
          # transaction this call builds, instead of the historical dummies
          # (36 zero bytes / 0 / 0xfffffffe) that made a state field derived
          # from them diverge from the script.
          Thread.current[:runar_mock_preimage_bytes] = {
            'scriptCode' => compact_size_hex(script_code_body.length / 2) + script_code_body,
            'outpoint' => [contract_utxo.txid].pack('H*').reverse.unpack1('H*') +
              [contract_utxo.output_index.to_i].pack('V').unpack1('H*')
          }
          saved_mock_preimage = Thread.current[:runar_mock_preimage]
          Thread.current[:runar_mock_preimage] = {
            'version' => SDK.call_tx_version(@artifact, method_name),
            'locktime' => (opts.locktime || 0).to_i,
            'sequence' => SDK.resolve_input_sequence(opts.locktime, opts.sequence)
          }
          begin
            computed_state, anf_data_outputs, _anf_raw_outputs, anf_ordered_outputs =
              ANFInterpreter.compute_new_state_and_data_outputs(
                @artifact.anf, method_name, flat_state, interp_args,
                constructor_args: @constructor_args
              )
          ensure
            Thread.current[:runar_mock_preimage_bytes] = nil
            Thread.current[:runar_mock_preimage] = saved_mock_preimage
          end
          if opts.new_state.nil?
            opts = opts.dup
            # ...and the post-state comes back under those same synthetic names.
            # serialize_state reads a FixedArray field from its GROUPED entry
            # ONLY, so without regrouping the continuation commits the pre-call
            # array and the covenant's hashOutputs binding rejects the spend.
            opts.new_state = regroup_fixed_array_state(computed_state, @artifact.state_fields)
          end
          if resolved_data_outputs.empty? && anf_data_outputs.any?
            resolved_data_outputs = anf_data_outputs.map do |d|
              { script: d[:script], satoshis: d[:satoshis] }
            end
          end
        end

        # Terminal call path: build a transaction with exact outputs, no funding inputs.
        if opts.terminal_outputs && !opts.terminal_outputs.empty?
          return prepare_terminal(
            method_name, resolved_args, provider, signer, opts,
            is_stateful, parent_stateful, needs_op_push_tx, method_needs_change, method_uses_code_part,
            sig_indices, preimage_index,
            method_selector_hex, change_pkh_hex, contract_utxo, code_sep_idx,
            intent_witness_hex
          )
        end

        # Multi-output path: build contract_outputs from opts.outputs when present.
        # Single-output path: fall through to build_continuation.
        has_multi_output = is_stateful && opts.outputs && !Array(opts.outputs).empty?
        contract_outputs = nil
        new_locking_script = ''
        new_satoshis = 0

        # D25: a bind-class contract's every continuation carries the hidden
        # _spentOutpointHash = sha256(outpoint this input spends), written by
        # the covenant itself. A caller-supplied state (outputs / new_state)
        # cannot be expected to know it -- left out, serialize_state has no
        # value; copied from get_state, it is the PREVIOUS outpoint's hash and
        # the covenant rejects the spend. No other value can ever validate, so
        # it is always overwritten.
        outpoint_binding =
          if is_stateful && @artifact.state_fields.any? { |f| f.name == TWIN_BINDING_FIELD }
            Digest::SHA256.hexdigest(
              [contract_utxo.txid].pack('H*').reverse + [contract_utxo.output_index.to_i].pack('V')
            )
          end
        with_outpoint_binding = lambda do |st|
          outpoint_binding ? (st || {}).merge(TWIN_BINDING_FIELD => outpoint_binding) : st
        end
        if opts.new_state
          opts = opts.dup
          opts.new_state = with_outpoint_binding.call(opts.new_state)
        end

        if has_multi_output
          # N-075: get_code_part_hex carries the inscription envelope, as the
          # single-output path's get_locking_script does.
          code_script = get_code_part_hex
          # The _newAmount argument, as in TS; it was pushed as 0 on this path.
          new_satoshis = @current_utxo.satoshis
          contract_outputs = Array(opts.outputs).each_with_index.map do |out_spec, idx|
            state_dict = out_spec.is_a?(OutputSpec) ? out_spec.state : (out_spec['state'] || out_spec[:state])
            sats = out_spec.is_a?(OutputSpec) ? out_spec.satoshis : (out_spec['satoshis'] || out_spec[:satoshis] || 1)
            state_dict = with_outpoint_binding.call(state_dict)
            state_hex = State.serialize_state(@artifact.state_fields, state_dict)
            # F-0448: outputs[0] is the tracked continuation, so its state is
            # the next state.
            merge_state(state_dict.transform_keys(&:to_s)) if idx.zero?
            { script: "#{code_script}6a#{state_hex}", satoshis: sats }
          end
        elsif !is_terminal_method
          new_locking_script, new_satoshis = build_continuation(is_stateful, opts, anf_ordered_outputs)
        end

        # Finding G1: a method that calls add_raw_output(...) folds the raw
        # output(s) into the covenant continuation hashOutputs IN SOURCE ORDER,
        # interleaved with the state continuation add_output(...). The single
        # continuation branch above only builds the state output, so the built
        # tx's outputs would mismatch hashOutputs and input 0's OP_VERIFY would
        # reject. Rebuild an ORDERED contract_outputs from the interpreter's
        # source-ordered output list. Purely additive: absent raw outputs this
        # is a no-op and existing behaviour is byte-for-byte untouched.
        if is_stateful && anf_ordered_outputs.any? { |o| o[:kind] == :raw }
          state_entries = anf_ordered_outputs.select { |o| o[:kind] == :state }
          # Fail closed. The SDK only threads a SINGLE continuation
          # (new_locking_script / new_satoshis). Multi-output calls, multiple
          # continuations, or a missing continuation script are not
          # representable — raise rather than silently drop outputs and strand
          # the funds.
          if has_multi_output || state_entries.length >= 2 ||
             (state_entries.length == 1 && new_locking_script.to_s.empty?)
            raise "RunarContract.call(#{method_name}): cannot build a transaction that " \
                  "interleaves raw outputs with #{state_entries.length} state continuation(s); " \
                  'the SDK currently supports raw outputs alongside a single state ' \
                  'continuation only (finding G1).'
          end
          contract_outputs = anf_ordered_outputs.map do |o|
            if o[:kind] == :raw
              { script: o[:script], satoshis: o[:satoshis] }
            else
              { script: new_locking_script, satoshis: o[:satoshis] }
            end
          end
          # Keep the preimage's newAmount (build_stateful_unlock) in step with
          # the continuation output's sats — add_output(0, ...) makes it 0, not
          # the input value the single-continuation branch defaulted to.
          new_satoshis = state_entries.first[:satoshis] if state_entries.length == 1
        elsif is_stateful && !has_multi_output && anf_ordered_outputs.length >= 2
          # F-0448: the single-continuation branch above can only build one of
          # two or more add_output continuations, and the covenant commits to all
          # of them.
          raise "RunarContract.call(#{method_name}): the method emits #{anf_ordered_outputs.length} " \
                'state continuations, but without CallOptions.outputs the SDK builds only one and ' \
                'the covenant would reject the spend. Pass CallOptions.outputs with one entry per ' \
                'add_output, in source order.'
        end

        # DoS-bound: also reject pathological continuation scripts BEFORE broadcast.
        if new_locking_script && !new_locking_script.empty?
          SDK.assert_script_hex_under_limit(
            new_locking_script, SDK::MAX_SCRIPT_BYTES,
            "#{@artifact.contract_name}.call(#{method_name}).continuation"
          )
        end

        # Normalise additional contract inputs to Utxo objects.
        extra_contract_utxos = Array(opts.additional_contract_inputs).map do |item|
          case item
          when Utxo then item
          when Hash
            Utxo.new(
              txid: item[:txid] || item['txid'],
              output_index: item[:output_index] || item['output_index'],
              satoshis: item[:satoshis] || item['satoshis'],
              script: item[:script] || item['script']
            )
          else item
          end
        end

        # N-227 Part 2 / N-258: the is_stateful branch below
        # (stateful_preimage_passes) builds a REAL per-input unlock (its own
        # OP_PUSH_TX preimage + signed Sig args) for every extra contract input
        # via build_stateful_unlock. The non-stateful branch does the same
        # (N-258) only for a zero-mutable-field StatefulSmartContract whose
        # preimage the SDK derives (parent_stateful and needs_op_push_tx); there
        # each extra input gets its own preimage and Sig. Any other
        # non-stateful call (a plain SmartContract, or a caller-supplied
        # preimage) has no per-input unlock builder, and shipping the SIZING
        # placeholder as the FINAL unlocking script would broadcast an invalid
        # spend for every input after the primary. Fail closed there.
        if !extra_contract_utxos.empty? && !is_stateful && !(parent_stateful && needs_op_push_tx)
          raise ArgumentError,
                "RunarContract.call(#{method_name}): additional_contract_inputs is not " \
                'supported for this call — only a StatefulSmartContract (with an ' \
                'SDK-derived preimage) builds a real unlock for each extra contract ' \
                'input; any other path would ship a placeholder unlock and the ' \
                'resulting tx would be invalid'
        end

        # D25: a SIGHASH_SINGLE continuation (the default for a contract whose
        # continuation methods are all mutate-only) commits ONE output per
        # input, at that input's index. A call that spends extra contract
        # inputs into the one continuation (a many-to-one merge) is exactly the
        # twin-input shape SINGLE refuses: every extra input would need its own
        # continuation at its own index, so the tx cannot verify. Fail closed
        # before building it.
        if !extra_contract_utxos.empty? && (resolve_sighash_type(method_name) & 0x1F) == 0x03
          raise ArgumentError,
                "RunarContract.call(#{method_name}): additionalContractInputs cannot be spent into one " \
                'continuation by a SIGHASH_SINGLE method (the default for a contract whose continuation ' \
                'methods are all mutate-only, D25): SINGLE commits each input to its own output at its own ' \
                'index. Merge with an addOutput method instead (see FungibleToken.merge), or build each ' \
                "input's continuation with assembleMultiContractCall"
        end

        # Resolve per-input args for additional contract inputs.
        raw_per_input_args = Array(opts.additional_contract_input_args)
        resolved_per_input_args = extra_contract_utxos.each_with_index.map do |_, i|
          input_args = (raw_per_input_args[i] || resolved_args).dup
          user_params.each_with_index do |param, j|
            case param.type
            when 'Sig'    then input_args[j] = '00' * 72 if input_args[j].nil?
            when 'PubKey' then input_args[j] = signer.get_public_key if input_args[j].nil?
            # Placeholders of the real size, only in the slots that are rebuilt
            # for each input. A nil anywhere else is refused below.
            when 'SigHashPreimage' then input_args[j] = '00' * 181 if input_args[j].nil? && j == preimage_index
            when 'ByteString'
              input_args[j] = '00' * (36 * estimated_inputs) if input_args[j].nil? && prevouts_indices.include?(j)
            end
            # F-0162: numeric / boolean args take native values, and no nil
            # survives auto-resolution.
            problem = RunarContract.typed_arg_problem(param.type, input_args[j], true)
            unless problem.nil?
              raise ArgumentError,
                    "RunarContract.prepare_call (additional contract input): method '#{method_name}' " \
                    "arg '#{param.name}' (#{param.type}) #{problem}"
            end
          end
          input_args
        end

        fee_rate          = provider.get_fee_rate
        change_script     = SDK.build_p2pkh_script(change_address)
        all_funding_utxos = provider.get_utxos(address)
        # Never fund with an outpoint this tx already spends as a contract input
        # (the primary, or any additional_contract_inputs -- F-045: a merge's
        # second token UTXO listed at the same address was picked as a P2PKH
        # funding input too, spending one outpoint twice).
        candidate_funding_utxos = all_funding_utxos.reject do |u|
          (u.txid == @current_utxo.txid && u.output_index == @current_utxo.output_index) ||
            extra_contract_utxos.any? { |x| x.txid == u.txid && x.output_index == u.output_index }
        end

        # Coin selection for funding inputs (#133): don't sweep the whole
        # wallet. Compute how much the funding must cover -- the contract's own
        # input value already offsets the contract/data outputs -- and pick the
        # smallest largest-first set via select_utxos (the strategy deploy uses).
        contract_output_sats =
          (contract_outputs ? contract_outputs.sum { |o| o[:satoshis] } : (new_satoshis || 0)) +
          resolved_data_outputs.sum { |o| o[:satoshis] }
        contract_input_sats =
          @current_utxo.satoshis + extra_contract_utxos.sum(&:satoshis)
        funding_target = [0, contract_output_sats - contract_input_sats].max
        # Fee sizing hint for select_utxos: the continuation script length
        # (falls back to the first multi-output script, else 0 for stateless).
        funding_lock_len =
          if new_locking_script && !new_locking_script.empty?
            new_locking_script.length / 2
          elsif contract_outputs && contract_outputs.first
            contract_outputs.first[:script].length / 2
          elsif is_terminal_method
            # No continuation, but the unlock still carries a preimage (and maybe
            # codePart) as long as the spent script (F-1345).
            contract_utxo.script.length / 2
          else
            0
          end

        # Placeholder unlocking scripts are built HERE (before funding coin-
        # selection) so their byte sizes feed the funding fee estimate. Intent-
        # witness hex is included (before the selector, N-412) so size estimation accounts for the witness
        # pushes; the real ABI-correct unlock is rebuilt by build_stateful_unlock
        # below for stateful methods.
        unlocking_script = if needs_op_push_tx
                             build_stateful_prefix('00' * 72, method_uses_code_part) +
                               build_unlocking_script(method_name, resolved_args, intent_witness_hex)
                           else
                             build_unlocking_script(method_name, resolved_args, intent_witness_hex)
                           end

        # Build placeholder unlocking scripts for extra contract inputs.
        # Witness hex suffixed for sizing — build_stateful_unlock builds the real scripts.
        extra_unlock_placeholders = extra_contract_utxos.each_with_index.map do |_, i|
          args_for_placeholder = resolved_per_input_args[i] || resolved_args
          build_stateful_prefix('00' * 72, method_uses_code_part) +
            build_unlocking_script(method_name, args_for_placeholder) +
            intent_witness_hex
        end

        # C2: contract-input unlock bytes. select_utxos/estimate_deploy_fee
        # otherwise model ONLY the funding inputs (148-byte P2PKH each) +
        # continuation + change — they are blind to the contract input(s) being
        # spent. For a MERGE each covenant input embeds both parent txs as method
        # args (tens of KB), so ignoring them under-provisions the funding;
        # build_call_transaction then sees change <= 0 and DROPS the change
        # output, and the merge covenant — which reconstructs
        # [continuation][P2PKH change] UNCONDITIONALLY — fails its hashOutputs
        # OP_VERIFY. Size the funding fee against the SAME serialized per-input
        # bytes build_call_transaction uses (32 outpoint + 4 index + varint +
        # script + 4 sequence) for the primary contract input plus every extra
        # one, then add a per-contract-input overestimate covering the components
        # the real build_stateful_unlock adds that the placeholders omit (opSig
        # codePart ~= locking script + BIP-143 preimage scriptCode ~= locking
        # script + a fixed buffer for sig/amount/selector/varint framing).
        # Over-estimating only pulls slightly more funding (bigger change) — safe.
        per_input_bytes = lambda do |unlock_hex|
          len = unlock_hex.length / 2
          vi  = len < 0xFD ? 1 : len <= 0xFFFF ? 3 : len <= 0xFFFFFFFF ? 5 : 9
          32 + 4 + vi + len + 4
        end
        num_contract_inputs         = 1 + extra_contract_utxos.length
        per_contract_input_overhead = (2 * funding_lock_len) + 512
        contract_input_bytes =
          per_input_bytes.call(unlocking_script) +
          extra_unlock_placeholders.sum { |u| per_input_bytes.call(u) } +
          (num_contract_inputs * per_contract_input_overhead)

        # C15: size the funding fee against ALL outputs, not just the single
        # continuation that funding_lock_len already covers. estimate_deploy_fee
        # counts one output of funding_lock_len bytes; add the framing (8 +
        # varint + scriptLen) of every OTHER contract output (extra multi-outputs
        # + raw outputs, finding G1) and every data output so selection does not
        # stop one UTXO short on multi-output / large-dataOutput calls. Single-
        # output calls net 0 (estimate unchanged). Over-estimating is safe.
        output_framing = lambda do |byte_len|
          vi = byte_len < 0xFD ? 1 : byte_len <= 0xFFFF ? 3 : byte_len <= 0xFFFFFFFF ? 5 : 9
          8 + vi + byte_len
        end
        all_output_byte_lens =
          if contract_outputs
            contract_outputs.map { |o| o[:script].length / 2 }
          elsif new_locking_script && !new_locking_script.empty?
            [new_locking_script.length / 2]
          else
            []
          end
        all_output_byte_lens += resolved_data_outputs.map { |o| o[:script].length / 2 }
        total_output_framing = all_output_byte_lens.sum { |n| output_framing.call(n) }
        extra_output_bytes = [0, total_output_framing - output_framing.call(funding_lock_len)].max

        additional_utxos =
          if candidate_funding_utxos.empty?
            []
          else
            SDK.select_utxos(
              candidate_funding_utxos, funding_target, funding_lock_len,
              fee_rate: fee_rate,
              extra_input_bytes: contract_input_bytes,
              extra_output_bytes: extra_output_bytes
            )
          end

        # Cap funding inputs when the caller sets max_funding_inputs (#133).
        # select_utxos returns the minimal largest-first set; if that still
        # exceeds the cap the funding can't cover outputs + fee within budget,
        # so fail loudly instead of broadcasting an underfunded tx.
        if !opts.max_funding_inputs.nil? && additional_utxos.length > opts.max_funding_inputs
          raise "RunarContract.call(#{method_name}): funding requires #{additional_utxos.length} " \
                "input(s) but max_funding_inputs=#{opts.max_funding_inputs}. Increase " \
                'max_funding_inputs, use larger UTXOs, or consolidate.'
        end

        # (unlocking_script + extra_unlock_placeholders are built above, before
        # funding coin-selection, so their byte sizes feed the funding fee
        # estimate — findings C2 / C15.)

        call_options = { version: SDK.call_tx_version(@artifact, method_name) }
        call_options[:contract_outputs] = contract_outputs if contract_outputs
        call_options[:data_outputs] = resolved_data_outputs if resolved_data_outputs.any?
        # Thread CallOptions#locktime so contracts asserting
        # extractLocktime(preimage) can succeed. nil → 0 (legacy).
        call_options[:locktime] = opts.locktime unless opts.locktime.nil?
        # Thread CallOptions#sequence (#131): a non-zero locktime needs
        # non-final input sequences or consensus ignores nLockTime.
        call_options[:sequence] = opts.sequence unless opts.sequence.nil?
        if extra_contract_utxos.any?
          call_options[:additional_contract_inputs] = extra_contract_utxos.each_with_index.map do |utxo, i|
            { utxo: utxo, unlocking_script: extra_unlock_placeholders[i] }
          end
        end

        tx_hex, _input_count, change_amount = SDK.build_call_transaction(
          contract_utxo, unlocking_script, new_locking_script,
          new_satoshis, change_address, change_script,
          additional_utxos.empty? ? nil : additional_utxos,
          fee_rate: fee_rate,
          options: call_options.empty? ? nil : call_options
        )

        p2pkh_start_idx = 1 + extra_contract_utxos.length
        signed_tx = sign_funding_inputs(tx_hex, additional_utxos, funding_signer, p2pkh_start_idx)

        signed_tx, change_amount, final_preimage =
          compute_preimage_passes(
            signed_tx, contract_utxo, resolved_args, sig_indices,
            method_name, method_needs_change, method_needs_new_amount,
            change_pkh_hex, method_selector_hex, code_sep_idx,
            change_amount, new_satoshis, new_locking_script,
            change_address, change_script, additional_utxos, fee_rate, signer,
            is_stateful, needs_op_push_tx, preimage_index,
            contract_outputs: contract_outputs,
            data_outputs: resolved_data_outputs,
            extra_contract_utxos: extra_contract_utxos,
            resolved_per_input_args: resolved_per_input_args,
            prevouts_indices: prevouts_indices,
            intent_witness_hex: intent_witness_hex,
            locktime: opts.locktime,
            sequence: opts.sequence,
            funding_signer: funding_signer,
            method_uses_code_part: method_uses_code_part
          )
        if is_terminal_method && change_amount <= 0 && resolved_data_outputs.empty?
          # F-1345: with no change the tx would have no output at all.
          raise "RunarContract.prepare_call: insufficient funds: the inputs of terminal method '#{method_name}' " \
                'do not cover the fee, so nothing would be returned. Fund the signer address (or pass ' \
                'funding_signer) and call again.'
        end

        # D25: the ALL|FORKID digest when the covenant mode differs.
        sighash = user_sig_digest(final_preimage, signed_tx, contract_utxo, code_sep_idx, method_name)
        recorded_sig_sep = recorded_sig_separator(method_name, sig_indices)
        if recorded_sig_sep
          sighash = user_sig_digest_at(signed_tx, contract_utxo, recorded_sig_sep)
        elsif (final_preimage.nil? || final_preimage.empty?) && !sig_indices.empty?
          sighash = no_covenant_user_sig_digest(method_name, signed_tx, contract_utxo, code_sep_idx, parent_stateful)
        end

        prepared = build_prepared_call(
          sighash, final_preimage, signed_tx,
          sig_indices, method_name, resolved_args, method_selector_hex,
          is_stateful, needs_op_push_tx, method_needs_change, change_pkh_hex,
          change_amount, method_needs_new_amount, new_satoshis, preimage_index,
          contract_utxo, new_locking_script, code_sep_idx,
          has_multi_output: has_multi_output,
          contract_outputs: contract_outputs || [],
          intent_witness_hex: intent_witness_hex,
          parent_stateful: parent_stateful,
          method_uses_code_part: method_uses_code_part
        )
        prepared.state_before = state_before
        prepared.state_after  = @state.dup
        prepared
      end
      # rubocop:enable Metrics/AbcSize, Metrics/MethodLength, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity

      # Complete a prepared call by injecting external signatures and broadcasting.
      #
      # @param prepared   [PreparedCall]            result of +prepare_call+
      # @param signatures [Hash<Integer, String>]   map from arg index to hex signature:
      #   strict DER plus one sighash byte, or empty. Anything else is refused
      #   (ArgumentError) before anything is broadcast.
      # @param provider   [Provider, nil]           overrides connected provider
      # @param late_args  [Hash<Integer, String>, nil] map from arg index to hex,
      #   for byte-string arguments whose value is only known after signing
      #   (for example a WOTS+ signature over sha256 of the ECDSA signature).
      #   Each was passed to +prepare_call+ as a hex placeholder of the SAME
      #   byte length, so the transaction size, and so the fee, is unchanged;
      #   the unlocking script is not covered by the sighash, so +signatures+
      #   still hold. Sig and SigHashPreimage slots, non-byte-string params and
      #   a length change are refused (ArgumentError) before anything is
      #   broadcast, so the same PreparedCall can be finalized again.
      # @return [Array(String, TransactionData)] [txid, transaction]
      # rubocop:disable Metrics/MethodLength
      def finalize_call(prepared, signatures, provider = nil, late_args: nil)
        # Refuse bad late arguments before anything else, so a mistake can be
        # corrected and finalize retried with the same PreparedCall.
        check_late_args(prepared, late_args) if late_args && !late_args.empty?
        prepared.sig_indices.each do |idx|
          next unless signatures.key?(idx) # F-247 reports a missing one
          next if SDK.empty_sig?(signatures[idx]) || ECDSA.checksig_format_or_empty?(signatures[idx])

          raise ArgumentError,
                "RunarContract#finalize_call: signature for argument #{idx} of method '#{prepared.method_name}' " \
                'is not strict DER followed by one sighash-type byte (an empty signature is allowed). ' \
                'OP_CHECKSIG aborts on it; nothing was broadcast.'
        end
        finalize_call_and_commit(prepared, signatures, provider, late_args)
      end

      # +finalize_call+ without its input checks.
      def finalize_call_and_commit(prepared, signatures, provider, late_args = nil)
        # Only a PreparedCall that still spends the tracked UTXO owns the
        # state: a repeat of one that was already committed must not touch it.
        spent      = prepared.contract_utxo
        owns_state = !@current_utxo.nil? && !spent.nil? &&
                     @current_utxo.txid == spent.txid && @current_utxo.output_index == spent.output_index
        result = finalize_call_once(prepared, signatures, provider, late_args)
        # D12 SDK-F1/F2: prepare_call left @state untouched, so the post-call
        # state is committed here, only after a successful broadcast. A failed
        # finalize has nothing to roll back (and must not: restoring
        # state_before would clobber another PreparedCall's commit).
        @state = prepared.state_after.dup if owns_state && prepared.state_after
        result
      end
      # rubocop:enable Metrics/MethodLength

      # Validate +finalize_call+'s late arguments against the prepared call:
      # each index names a user-visible byte-string param (not Sig /
      # SigHashPreimage) whose prepare-time value was a hex placeholder of the
      # same byte length.
      # rubocop:disable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/MethodLength, Metrics/PerceivedComplexity
      def check_late_args(prepared, late_args)
        where = 'RunarContract#finalize_call: late argument'
        method = find_method(prepared.method_name)
        raise ArgumentError, "#{where}: method '#{prepared.method_name}' not found in the ABI" unless method

        user_params = method.params.reject { |p| SDK.sdk_supplied_param?(p.name, p.type, prepared.is_stateful) }
        hex_re = /\A(?:[0-9a-fA-F]{2})*\z/
        late_args.each do |idx, value|
          # A negative index would wrap around to the last argument.
          unless idx.is_a?(Integer) && idx >= 0 && idx < user_params.length
            raise ArgumentError,
                  "#{where} #{idx.inspect}: method '#{prepared.method_name}' has no argument at that index"
          end

          param = user_params[idx]
          if %w[Sig SigHashPreimage].include?(param.type) || prepared.sig_indices.include?(idx)
            raise ArgumentError,
                  "#{where} #{idx} ('#{param.name}'): #{param.type} slots are filled by the " \
                  'signatures map or the SDK, not by late_args'
          end
          unless BYTE_STRING_CTOR_TYPES.include?(param.type)
            raise ArgumentError,
                  "#{where} #{idx} ('#{param.name}'): only byte-string params can be supplied late, " \
                  "this one is #{param.type}"
          end
          unless value.is_a?(String) && value.match?(hex_re)
            raise ArgumentError, "#{where} #{idx} ('#{param.name}'): value must be an even-length hex string"
          end

          placeholder = prepared.resolved_args[idx]
          unless placeholder.is_a?(String) && placeholder.match?(hex_re)
            raise ArgumentError,
                  "#{where} #{idx} ('#{param.name}'): prepare_call must have been given a hex placeholder for it"
          end
          next if placeholder.length == value.length

          raise ArgumentError,
                "#{where} #{idx} ('#{param.name}'): must have the same byte length as its prepare_call " \
                "placeholder (#{placeholder.length / 2} bytes), got #{value.length / 2}. A different " \
                'length changes the transaction size the fee was computed for.'
        end
      end
      # rubocop:enable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/MethodLength, Metrics/PerceivedComplexity

      # rubocop:disable Metrics/MethodLength
      def finalize_call_once(prepared, signatures, provider, late_args = nil)
        provider = resolve_provider(provider, 'finalize_call')

        # F-247: every declared sig_indices slot MUST be covered by
        # `signatures`. A missing entry would otherwise leave
        # resolved_args[idx] at the 72-zero-byte placeholder stubbed in by
        # prepare_call — a well-formed but all-zero signature push that
        # would silently reach provider.broadcast below instead of being
        # refused up front.
        missing_sig_indices = prepared.sig_indices.reject { |idx| signatures.key?(idx) }
        unless missing_sig_indices.empty?
          raise "RunarContract#finalize_call: missing signature(s) for method " \
                "'#{prepared.method_name}' at sig_indices #{missing_sig_indices} (F-247). " \
                'Every index in prepared.sig_indices must have a corresponding entry in ' \
                'the signatures hash, or finalize_call would broadcast a 72-byte all-zero ' \
                'placeholder signature in its place'
        end

        resolved_args = prepared.resolved_args.dup
        prepared.sig_indices.each { |idx| resolved_args[idx] = signatures[idx] if signatures.key?(idx) }
        # Then the late arguments (validated in finalize_call).
        (late_args || {}).each { |idx, value| resolved_args[idx] = value }

        primary_unlock = assemble_primary_unlock(prepared, resolved_args)
        final_tx       = SDK.insert_unlocking_script(prepared.tx_hex, 0, primary_unlock)
        txid           = provider.broadcast(final_tx)

        update_tracked_utxo(txid, prepared)

        tx = begin
          provider.get_transaction(txid)
        rescue StandardError
          TransactionData.new(txid: txid, version: SDK.call_tx_version(@artifact, prepared.method_name), raw: final_tx)
        end

        [txid, tx]
      end
      # rubocop:enable Metrics/MethodLength
      private :finalize_call_once, :finalize_call_and_commit, :check_late_args
      private :prepare_call_impl

      # Reconnect to an existing deployed contract by looking up the transaction
      # on-chain.
      #
      # @param artifact      [RunarArtifact]
      # @param txid          [String]   txid of the deploy transaction
      # @param output_index  [Integer]  index of the contract output
      # @param provider      [Provider]
      # @return [RunarContract]
      # rubocop:disable Metrics/AbcSize, Metrics/MethodLength
      def self.from_txid(artifact, txid, output_index, provider)
        tx = provider.get_transaction(txid)
        if output_index.negative? || output_index >= tx.outputs.length
          raise ArgumentError,
                "RunarContract.from_txid: output index #{output_index} out of range " \
                "(tx has #{tx.outputs.length} outputs)"
        end

        output     = tx.outputs[output_index]
        # N-320: the script is untrusted. Refuse anything that is not whole
        # bytes of hex before any reader sees it — the N-317 rule.
        unless ScriptUtils.hex_bytes?(output.script)
          raise MalformedScriptError, 'RunarContract.from_txid: script is not an even-length hex string'
        end
        # #119: recover the real constructor args baked into the deployed script
        # instead of 0 placeholders, so the ANF continuation formula and the
        # codesep-offset walk operate on the true values.
        contract   = new(artifact, restore_constructor_args(artifact, output.script), restoring: true)

        stateful = !artifact.state_fields.empty?
        code_script = if stateful
                        last_or = State.find_last_op_return(output.script)
                        last_or != -1 ? output.script[0, last_or] : output.script
                      else
                        output.script
                      end

        contract.instance_variable_set(:@code_script, code_script)

        # Detect inscription envelope in the code portion.
        if code_script && !code_script.empty?
          insc = Ordinals.parse_inscription_envelope(code_script)
          contract.instance_variable_set(:@inscription, insc) if insc
        end

        contract.instance_variable_set(
          :@current_utxo,
          Utxo.new(txid: txid, output_index: output_index, satoshis: output.satoshis, script: output.script)
        )

        if stateful
          state = State.extract_state_from_script(artifact, output.script)
          # N-320 (C10, as in TS): no state section at all is a refusal, not
          # constructor-initial values presented as live on-chain state.
          if state.nil?
            raise MalformedScriptError,
                  "RunarContract.from_txid: no state section (OP_RETURN) in the script, but " \
                  "#{artifact.contract_name} declares #{artifact.state_fields.length} state field(s)"
          end
          contract.instance_variable_set(:@state, state)
        end

        # F-0308: a script of another contract would put foreign code into the
        # next continuation.
        ScriptUtils.require_deployed_from(artifact, output.script, 'RunarContract.from_txid')

        contract
      end
      # rubocop:enable Metrics/AbcSize, Metrics/MethodLength

      # Reconnect to an existing deployed contract from a UTXO.
      #
      # This is the synchronous equivalent of +from_txid+ -- use it when the
      # UTXO data is already available (e.g. from an overlay service or cache)
      # without needing a Provider to fetch the transaction.
      #
      # @param artifact [RunarArtifact]
      # @param utxo     [Utxo, Hash] the UTXO containing the contract output.
      #   Accepts a Utxo struct or a Hash with :txid, :output_index, :satoshis, :script keys.
      # @return [RunarContract]
      def self.from_utxo(artifact, utxo)
        utxo = normalize_utxo(utxo)
        # N-320: the script is untrusted. Refuse anything that is not whole
        # bytes of hex before any reader sees it — the N-317 rule.
        unless ScriptUtils.hex_bytes?(utxo.script)
          raise MalformedScriptError, 'RunarContract.from_utxo: script is not an even-length hex string'
        end
        # #119: recover the real constructor args baked into the deployed script
        # instead of 0 placeholders (see restore_constructor_args).
        contract   = new(artifact, restore_constructor_args(artifact, utxo.script), restoring: true)

        stateful = !artifact.state_fields.empty?
        code_script = if stateful
                        last_or = State.find_last_op_return(utxo.script)
                        last_or != -1 ? utxo.script[0, last_or] : utxo.script
                      else
                        utxo.script
                      end

        contract.instance_variable_set(:@code_script, code_script)

        # Detect inscription envelope in the code portion. Keep it in @code_script
        # (do NOT strip) so that stateful continuation outputs preserve it.
        if code_script && !code_script.empty?
          insc = Ordinals.parse_inscription_envelope(code_script)
          contract.instance_variable_set(:@inscription, insc) if insc
        end

        contract.instance_variable_set(
          :@current_utxo,
          Utxo.new(txid: utxo.txid, output_index: utxo.output_index,
                   satoshis: utxo.satoshis, script: utxo.script)
        )

        if stateful
          state = State.extract_state_from_script(artifact, utxo.script)
          # N-320 (C10, as in TS): no state section at all is a refusal, not
          # constructor-initial values presented as live on-chain state.
          if state.nil?
            raise MalformedScriptError,
                  "RunarContract.from_utxo: no state section (OP_RETURN) in the script, but " \
                  "#{artifact.contract_name} declares #{artifact.state_fields.length} state field(s)"
          end
          contract.instance_variable_set(:@state, state)
        end

        # F-0308: a script of another contract would put foreign code into the
        # next continuation.
        ScriptUtils.require_deployed_from(artifact, utxo.script, 'RunarContract.from_utxo')

        contract
      end

      # F-0162: param types whose arg is encoded as a Script number / as OP_0 or OP_1.
      NUMERIC_ARG_TYPES = %w[bigint int RabinSig RabinPubKey].freeze
      BOOLEAN_ARG_TYPES = %w[boolean bool].freeze

      # F-0162: check a constructor / method arg against its numeric or boolean
      # ABI type. +encode_arg+ dispatches on the value, not the type, and treats
      # every String as hex: the decimal string "800001" for a bigint deadline
      # was baked as 03 80 00 01 (65664), a decimal Rabin modulus string became
      # raw bytes, and nil became an empty push. A numeric param takes an
      # Integer, a boolean param true / false (bool/int cross-typing is
      # byte-identical and left alone); String, nil, Float and everything else
      # is refused, never parsed. With +refuse_nil_all+, nil is refused for every
      # type (callers that auto-resolve nil slots run this after resolving
      # them). FixedArray leaves are checked one by one. Returns the problem, or
      # nil. Same rule in all seven SDKs.
      def self.typed_arg_problem(type, value, refuse_nil_all)
        leaf = State.unwrap_fixed_array_leaf(type)
        leaves = type.to_s.strip.start_with?('FixedArray<') && value.is_a?(Array) ? value.flatten : [value]
        native = ->(v) { v.is_a?(Integer) || v == true || v == false }
        leaves.each do |v|
          if NUMERIC_ARG_TYPES.include?(leaf)
            return 'must be an integer (Integer), not a string or other value' unless native.call(v)
          elsif BOOLEAN_ARG_TYPES.include?(leaf)
            return 'must be a boolean, not a string or other value' unless native.call(v)
          elsif refuse_nil_all && v.nil?
            return 'must not be nil'
          end
        end
        nil
      end

      # Normalize a UTXO argument to a Utxo struct.
      # @api private
      def self.normalize_utxo(utxo)
        case utxo
        when Utxo then utxo
        when Hash
          Utxo.new(
            txid: utxo[:txid] || utxo['txid'],
            output_index: utxo[:output_index] || utxo['output_index'] || utxo[:outputIndex] || utxo['outputIndex'],
            satoshis: utxo[:satoshis] || utxo['satoshis'],
            script: utxo[:script] || utxo['script'] || ''
          )
        else
          utxo
        end
      end
      private_class_method :normalize_utxo

      # Recover the positional constructor argument list from a deployed locking
      # script (#119), so a restored contract (from_utxo / from_txid) operates on
      # the real baked-in values rather than 0 placeholders.
      #
      # extract_constructor_args returns a name→value map keyed by ABI param
      # name; abi.constructor_params is already ordered by paramIndex, so mapping
      # over it yields the positional array the RunarContract constructor expects.
      #
      # Params that carry no constructor slot (mutable state fields — their value
      # lives in the OP_RETURN state section, restored separately by
      # extract_state_from_script) are absent from the extracted map and fall
      # back to 0, matching the prior placeholder behaviour.
      #
      # @param artifact [RunarArtifact]
      # @param script_hex [String] deployed locking script hex
      # @return [Array]
      def self.restore_constructor_args(artifact, script_hex)
        params = artifact.abi.constructor_params
        return [] if params.empty?

        extracted = ScriptUtils.extract_constructor_args(artifact, script_hex)
        params.map { |p| extracted.key?(p.name) ? extracted[p.name] : 0 }
      end
      private_class_method :restore_constructor_args

      # Return the full locking script hex (code script + optional envelope + optional OP_RETURN + state).
      #
      # When loaded from chain, @code_script already contains the inscription
      # envelope (if any). When built from the template, we splice it in.
      #
      # @return [String]
      def get_locking_script
        built_from_template = @code_script.empty?
        script = built_from_template ? build_code_script : @code_script

        # Inject inscription envelope between code and state (template-built only;
        # chain-loaded @code_script already includes it).
        if built_from_template && @inscription
          script += Ordinals.build_inscription_envelope(@inscription.content_type, @inscription.data)
        end

        unless @artifact.state_fields.empty?
          state_hex = State.serialize_state(@artifact.state_fields, @state)
          script    = "#{script}6a#{state_hex}" unless state_hex.empty? # OP_RETURN
        end

        script
      end

      # Build the unlocking script for a method call without broadcasting.
      #
      # N-412: +witness_hex+ is the method's pre-encoded intent-witness
      # pushes (build_intent_witness_hex). The auto-injected
      # _prevOutScript_<i> / _serialisedOutputs params are the LAST ABI
      # params, so they go after the args and before the selector -- the slot
      # the stateful unlock gives them too (after the preimage).
      #
      # @param method_name [String]
      # @param args        [Array]
      # @param witness_hex [String]
      # @return [String] hex-encoded unlocking script
      def build_unlocking_script(method_name, args, witness_hex = '')
        script              = args.map { |a| encode_arg(a) }.join + witness_hex
        public_methods_list = get_public_methods

        if public_methods_list.length > 1
          method_index = public_methods_list.index { |m| m.name == method_name }
          raise ArgumentError, "build_unlocking_script: public method '#{method_name}' not found" unless method_index

          script += State.encode_script_int(method_index)
        end

        script
      end

      # Build the code script (artifact script with constructor args spliced in).
      #
      # For each constructor slot, the 1-byte placeholder at +byte_offset+ in
      # the artifact script is replaced with the encoded arg value. Slots are
      # processed in descending byte_offset order so earlier substitutions do
      # not shift the offsets of later ones.
      #
      # @return [String] hex-encoded code script
      # rubocop:disable Metrics/AbcSize, Metrics/MethodLength
      def build_code_script
        script = @artifact.script.dup

        # Collect all substitutions: constructor slots + codeSepIndex slots.
        # Process in descending byte offset so splicing doesn't shift later offsets.
        substitutions = []

        if @artifact.constructor_slots.any?
          @artifact.constructor_slots.each do |slot|
            encoded = encode_arg(resolve_constructor_arg(slot.param_index))
            substitutions << { byte_offset: slot.byte_offset, encoded: encoded }
          end
        end

        if @artifact.code_sep_index_slots.any?
          resolved = resolved_code_sep_slot_values
          @artifact.code_sep_index_slots.each_with_index do |slot, i|
            encoded = encode_arg(resolved[i])
            substitutions << { byte_offset: slot.byte_offset, encoded: encoded }
          end
        end

        # F-0141: a code_part_len_slots-only artifact still needs its length
        # pins patched; skipping this block deployed the template placeholder
        # and made every spend fail (matches Java ContractScript.buildCodeScript).
        if substitutions.any? || @artifact.code_part_len_slots.any?
          substitutions.sort_by! { |s| -s[:byte_offset] }
          substitutions.each do |sub|
            hex_offset = sub[:byte_offset] * 2
            script = "#{script[0, hex_offset]}#{sub[:encoded]}#{script[hex_offset + 2..]}"
          end

          # N-051: the deploy-time code-part length pins. The inscription
          # envelope, when present, is part of `_codePart` (see #get_code_part_hex).
          envelope_len = if @inscription
                           Ordinals.build_inscription_envelope(@inscription.content_type,
                                                               @inscription.data).length / 2
                         else
                           0
                         end
          script = patch_code_part_len_slots(script, substitutions, script.length / 2 + envelope_len)
        end
        # R84: no fallback append for args without a constructor slot. A
        # ctor arg with no corresponding constructor_slots entry means the
        # property it initializes was eliminated by DCE (never read by any
        # surviving method), so there is no placeholder in the compiled
        # template for it to fill -- appending it would deploy a script
        # that is not the one the compiler produced (and fails the
        # consensus clean-stack rule on spend; see packages/runar-sdk's
        # n013-dce-eliminated-ctor-args.test.ts). Matches the Java SDK,
        # which never had this fallback.

        script
      end
      # rubocop:enable Metrics/AbcSize, Metrics/MethodLength

      # N-051 -- write the deployed code-part length into every
      # +code_part_len_slots+ field of a spliced code script.
      #
      # The compiler cannot know the deployed length of a code part that bakes
      # a variable-width readonly constructor arg (a ByteString, a bigint), so
      # the SIZE(_codePart) equality pin carries a 4-byte little-endian field
      # the SDK fills in. The field is fixed-width, so writing it changes no
      # length and no offset. A wrong or missing value is fail-safe on chain
      # (honest spends fail OP_NUMEQUAL); it is never a lower bound.
      #
      # @param spliced [String] the template with every OP_0 placeholder substituted
      # @param subs [Array<Hash>] those substitutions, by TEMPLATE byte offset
      #   (each replaced one placeholder byte with +:encoded+)
      # @param code_part_len [Integer] the deployed code-part length in bytes,
      #   including any inscription envelope (it is part of `_codePart`)
      # @return [String]
      def patch_code_part_len_slots(spliced, subs, code_part_len)
        slots = @artifact.code_part_len_slots
        return spliced if slots.nil? || slots.empty?

        unless code_part_len.is_a?(Integer) && code_part_len >= 0 && code_part_len <= 0x7fffffff
          raise ArgumentError,
                "patch_code_part_len_slots: code part length #{code_part_len} does not fit the 4-byte pin field"
        end

        le = [code_part_len].pack('V').unpack1('H*')
        template = @artifact.script
        out = spliced
        slots.each do |slot|
          off = slot.byte_offset
          # The template must carry `04 <4 bytes> OP_BIN2NUM OP_NUMEQUAL
          # OP_VERIFY` here; anything else means the descriptor does not
          # describe this script.
          unless off.is_a?(Integer) && off >= 1 &&
                 template[(off - 1) * 2, 2] == '04' && template[(off + 4) * 2, 6] == '819c69'
            raise ArgumentError,
                  "patch_code_part_len_slots: #{@artifact.contract_name} codePartLenSlots entry at " \
                  "byteOffset #{off} does not point at a verify_code_part_len length field " \
                  '(corrupted or mismatched artifact)'
          end

          shift = 0
          subs.each { |s| shift += s[:encoded].length / 2 - 1 if s[:byte_offset] < off }
          at = (off + shift) * 2
          out = "#{out[0, at]}#{le}#{out[(at + 8)..]}"
        end
        out
      end
      private :patch_code_part_len_slots

      # Return a copy of the current state.
      #
      # @return [Hash]
      def get_state
        @state.dup
      end

      # Update state values directly (useful for testing).
      #
      # @param new_state [Hash]
      def set_state(new_state)
        merge_state(new_state)
      end

      private

      # Compute the BIP-143 sighash digest -- +hash256(preimage)+, i.e.
      # +sha256(sha256(preimage))+ -- that is ACTUALLY ECDSA-signed by
      # +OP_CHECKSIG+ on-chain. Returns +''+ for an empty preimage.
      #
      # Deep-review finding C19: +PreparedCall#sighash+ previously stored only
      # +sha256(preimage)+ (a SINGLE hash). The default +call+ path never reads
      # that field -- it re-derives the digest inside +LocalSigner#sign+
      # (BIP143.bip143_sighash -> double SHA-256) -- so the bug stayed invisible
      # there. But the documented multi-signer path hands +PreparedCall#sighash+
      # to an EXTERNAL signer (a BRC-100-style +WalletSigner#sign_hash(digest)+
      # wallet / hardware device) that ECDSA-signs those 32 bytes DIRECTLY with
      # no further hashing. Handed the single-hashed value, such a signer signs
      # the wrong message and the node's real +OP_CHECKSIG+ rejects the spend.
      # Mirrors +computeBip143Sighash+ in packages/runar-sdk/src/contract.ts.
      #
      # @param preimage_hex [String] hex-encoded BIP-143 preimage
      # @return [String] 64-char hex digest, or +''+ for an empty preimage
      def compute_bip143_sighash(preimage_hex)
        return '' if preimage_hex.nil? || preimage_hex.empty?

        bytes = [preimage_hex].pack('H*')
        Digest::SHA256.hexdigest(Digest::SHA256.digest(bytes))
      end

      # D25: the digest an external signer signs for a user +Sig+ argument
      # (TS +userSigDigest+). User signatures are ALL|FORKID (the byte every
      # signer appends), so when the method's covenant preimage is built under
      # another mode (SIGHASH_SINGLE is the default for a mutate-only contract)
      # the digest is recomputed over the same tx, subscript and code separator
      # under ALL|FORKID. The covenant's own preimage (+PreparedCall#preimage+)
      # is unchanged.
      def user_sig_digest(covenant_preimage, tx_hex, utxo, code_sep_idx, method_name)
        return '' if covenant_preimage.nil? || covenant_preimage.empty?
        return compute_bip143_sighash(covenant_preimage) if resolve_sighash_type(method_name) == SDK::SIGHASH_ALL_FORKID

        compute_bip143_sighash(
          SDK.compute_op_push_tx_preimage(tx_hex, 0, utxo.script, utxo.satoshis, code_sep_idx,
                                          SDK::SIGHASH_ALL_FORKID)
        )
      end

      # F-0083/F1: may public method +method_index+ execute an OP_CODESEPARATOR
      # of +script_hex+? False only when every separator provably sits inside
      # ANOTHER public method's dispatch branch (OP_DUP <k> OP_NUMEQUAL OP_IF
      # OP_DROP .. OP_ELSE for k < n-1, <n-1> OP_NUMEQUALVERIFY .. OP_ENDIF for
      # the last). Separators outside every branch (e.g. a prologue), a
      # single-method script, a malformed push or an unrecognised dispatch shape
      # all answer true, so the caller fails closed.
      def method_may_execute_code_separator?(script_hex, num_public, method_index)
        return true unless script_hex.length.even? && script_hex.match?(/\A\h*\z/)

        b = [script_hex].pack('H*').bytes
        ops = []
        i = 0
        while i < b.length
          o = b[i]
          hdr = 1
          n = 0
          if o.between?(0x01, 0x4b)
            n = o
          elsif o == 0x4c && i + 1 < b.length
            hdr = 2
            n = b[i + 1]
          elsif o == 0x4d && i + 2 < b.length
            hdr = 3
            n = b[i + 1] | (b[i + 2] << 8)
          elsif o == 0x4e && i + 4 < b.length
            hdr = 5
            n = b[i + 1] | (b[i + 2] << 8) | (b[i + 3] << 16) | (b[i + 4] << 24)
          elsif [0x4c, 0x4d, 0x4e, 0x65, 0x66].include?(o) # truncated push / OP_VERIF / OP_VERNOTIF
            return true
          end
          e = i + hdr + n
          return true if e > b.length

          ops << [o, i, e]
          i = e
        end
        seps = ops.each_index.select { |j| ops[j][0] == 0xab }
        return false if seps.empty?
        return true if num_public <= 1

        eq = ->(j, h) { j < ops.length && script_hex[ops[j][1] * 2...ops[j][2] * 2] == h }
        body_end = lambda do |from|
          depth = 0
          (from...ops.length).each do |j|
            case ops[j][0]
            when 0x63, 0x64 then depth += 1
            when 0x68
              return j if depth.zero?

              depth -= 1
            when 0x67
              return j if depth.zero?
            end
          end
          -1
        end
        others = []
        p = 0
        p += 1 while p < ops.length && [0x61, 0xab].include?(ops[p][0]) # OP_NOP / OP_CODESEPARATOR prologue
        (0...(num_public - 1)).each do |k|
          return true unless eq.call(p, '76') && eq.call(p + 1, State.encode_script_int(k)) &&
                             eq.call(p + 2, '9c') && eq.call(p + 3, '63') && eq.call(p + 4, '75')

          finish = body_end.call(p + 5)
          return true if finish.negative? || ops[finish][0] != 0x67

          others << [p + 5, finish] if k != method_index
          p = finish + 1
        end
        return true unless eq.call(p, State.encode_script_int(num_public - 1)) && eq.call(p + 1, '9d')

        finish = body_end.call(p + 2)
        return true if finish.negative? || ops[finish][0] != 0x68

        others << [p + 2, finish] if num_public - 1 != method_index
        seps.any? { |j| others.none? { |a, z| j >= a && j < z } }
      end

      # F-0083: a stateless Sig method with no checkPreimage has no covenant
      # preimage, but its user Sigs still need a digest to sign: BIP-143
      # ALL|FORKID of input 0 over the subscript +call+ signs with (full locking
      # script unless the contract is parent_stateful).
      # The parent_stateful arm is not reached by any test: a stateful method
      # always carries a covenant preimage, so it never gets here.
      # F-0083/F1: if THIS method may execute an OP_CODESEPARATOR, its Sig needs
      # a post-separator subscript the SDK cannot determine without a covenant
      # preimage -- fail closed with no digest.
      def no_covenant_user_sig_digest(method_name, tx_hex, utxo, code_sep_idx, parent_stateful)
        unless parent_stateful
          names = get_public_methods.map(&:name)
          idx = names.index(method_name)
          return '' if idx.nil? || method_may_execute_code_separator?(utxo.script, names.length, idx)
        end
        user_sig_digest_at(tx_hex, utxo, parent_stateful ? code_sep_idx : -1)
      end

      # The ALL|FORKID digest of input 0 over the script part after the
      # separator at +sep_idx+ (-1 = the whole script).
      def user_sig_digest_at(tx_hex, utxo, sep_idx)
        compute_bip143_sighash(
          SDK.compute_op_push_tx_preimage(tx_hex, 0, utxo.script, utxo.satoshis, sep_idx, SDK::SIGHASH_ALL_FORKID)
        )
      end

      # ---------------------------------------------------------------------------
      # Initialisation helpers
      # ---------------------------------------------------------------------------

      # rubocop:disable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity
      # F-0182: a field with initial_value takes its compile-time default; any
      # other field is seeded from constructor_args[ctor_param_index], the
      # compiler-declared argument position. Neither +index+ (a declaration
      # position that counts initialized properties) nor a name match (the
      # constructor parameter may be named differently, or cross another
      # property) identifies the argument, so a field carrying neither is
      # refused rather than guessed. A restore (from_utxo / from_txid) replaces
      # the whole state with what it decodes from the chain, so it seeds what
      # it can and refuses nothing.
      def init_state_from_constructor_args(restoring)
        return if @artifact.state_fields.empty?

        @artifact.state_fields.each do |field|
          # "Both" is checked before the FixedArray branch so the rule is the
          # same for every field shape (and in every tier).
          cpi = field.respond_to?(:ctor_param_index) ? field.ctor_param_index : nil
          if !field.initial_value.nil? && !cpi.nil?
            next if restoring

            raise ArgumentError,
                  "RunarContract: state field '#{field.name}' of #{@artifact.contract_name} " \
                  'carries both initialValue and ctorParamIndex; the artifact is malformed'
          end
          if field.respond_to?(:fixed_array) && field.fixed_array
            if !field.initial_value.nil?
              seed_initial_value(field, restoring)
            elsif !restoring
              # A constructor parameter can never be a FixedArray, so no
              # constructor argument can seed one.
              raise ArgumentError,
                    "RunarContract: FixedArray state field '#{field.name}' of #{@artifact.contract_name} " \
                    'has no array initialValue; a constructor parameter cannot be a FixedArray, ' \
                    'so no constructor argument can seed it'
            end
            next
          end
          arg_idx, problem = state_field_seed_index(field, @constructor_args.length)
          if problem
            next if restoring

            raise ArgumentError, "RunarContract: state field '#{field.name}' of #{@artifact.contract_name} #{problem}"
          elsif arg_idx.negative?
            seed_initial_value(field, restoring)
          else
            @state[field.name] = @constructor_args[arg_idx]
          end
        end
      end

      # F-0182: [-1, nil] for the field's initial_value, [i, nil] for
      # constructor argument i, or [0, problem] when the field carries both,
      # neither, or a ctor_param_index that is not an argument position.
      def state_field_seed_index(field, arg_count)
        has_init = !field.initial_value.nil?
        cpi = field.respond_to?(:ctor_param_index) ? field.ctor_param_index : nil
        return [0, 'carries both initialValue and ctorParamIndex; the artifact is malformed'] if has_init && !cpi.nil?
        return [-1, nil] if has_init

        if cpi.nil?
          return [0, 'has neither initialValue nor ctorParamIndex, so the constructor argument that seeds it ' \
                     'is unknown (artifact predates ctorParamIndex: recompile the contract)']
        end
        unless cpi.is_a?(Integer) && cpi >= 0 && cpi < arg_count
          return [0, "has ctorParamIndex #{cpi.inspect}, which is not a constructor argument position " \
                     "(0..#{arg_count - 1})"]
        end

        [cpi, nil]
      end
      # rubocop:enable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity

      # Revive a deserialized initial_value — possibly nested — into Ruby
      # types, peeling every FixedArray wrapper off the field type.
      def revive_state_value(value, field)
        if field.respond_to?(:fixed_array) && field.fixed_array
          leaf_type = SDK::State.unwrap_fixed_array_leaf(field.type)
          return revive_nested_value(value, leaf_type)
        end

        revive_json_value(value, field.type)
      end

      def revive_nested_value(value, leaf_type)
        return value.map { |v| revive_nested_value(v, leaf_type) } if value.is_a?(Array)

        revive_json_value(value, leaf_type)
      end

      def revive_json_value(value, field_type)
        return value unless NUMERIC_ARG_TYPES.include?(field_type)

        # F-0447: String#to_i reads "12x3n" as 12, so only a whole decimal
        # integer (or an integral Float within 2^53) is accepted.
        case value
        when Integer then return value
        when String then return Integer(value.chomp('n'), 10) if value.match?(/\A-?[0-9]+n?\z/)
        when Float then return value.to_i if value == value.truncate && value.abs < 2**53
        end
        raise ArgumentError, "not an integer: #{value.inspect}"
      end

      # F-0447: seed a field from its initial_value. A malformed one is refused
      # on a fresh contract and left unseeded on a restore, which replaces the
      # state from the chain.
      def seed_initial_value(field, restoring)
        @state[field.name] = revive_state_value(field.initial_value, field)
      rescue ArgumentError => e
        return if restoring

        raise ArgumentError, "RunarContract: state field '#{field.name}' of #{@artifact.contract_name} " \
                             "has an initialValue that is #{e.message}"
      end

      # ---------------------------------------------------------------------------
      # prepare_call decomposition helpers
      # ---------------------------------------------------------------------------

      # rubocop:disable Metrics/AbcSize, Metrics/MethodLength, Metrics/CyclomaticComplexity, Metrics/ParameterLists
      def prepare_terminal(
        method_name, resolved_args, provider, signer, opts,
        is_stateful, parent_stateful, needs_op_push_tx, method_needs_change, method_uses_code_part,
        sig_indices, preimage_index,
        method_selector_hex, change_pkh_hex, contract_utxo, code_sep_idx,
        intent_witness_hex = ''
      )
        # N-271: this builder lays out exactly one contract input (plus an
        # optional fee/funding input below) and never reads
        # opts.additional_contract_inputs -- accepting it here would
        # silently spend less than the caller asked for while reporting
        # success. Fail closed instead of dropping the extra UTXOs.
        unless Array(opts.additional_contract_inputs).empty?
          raise ArgumentError,
                "RunarContract.call(#{method_name}): additional_contract_inputs is only " \
                'supported on the OP_PUSH_TX call path. Terminal calls spend the contract ' \
                'into a caller-supplied output set and take a single contract input.'
        end

        # Fee input (#118) is signed by funding_signer when set (#134); nil →
        # the connected signer.
        funding_signer = opts.funding_signer || signer
        fee_utxo = opts.fee_utxo ? self.class.send(:normalize_utxo, opts.fee_utxo) : nil
        # Normalize terminal outputs — accept TerminalOutput structs or hashes.
        term_outputs = Array(opts.terminal_outputs).map do |item|
          case item
          when TerminalOutput
            item
          when Hash
            script = item['scriptHex'] || item[:script_hex] || item['script_hex'] || ''
            sats = item['satoshis'] || item[:satoshis] || 0
            TerminalOutput.new(script_hex: script, satoshis: sats)
          else
            item
          end
        end

        # Build placeholder unlocking script (terminal has no change output).
        # Intent-witness hex is included (before the selector, N-412) — the real ABI-correct
        # unlock is built by build_stateful_terminal_unlock below for stateful.
        term_unlock_script = if needs_op_push_tx
                               build_stateful_prefix('00' * 72, method_uses_code_part) +
                                 build_unlocking_script(method_name, resolved_args, intent_witness_hex)
                             else
                               build_unlocking_script(method_name, resolved_args, intent_witness_hex)
                             end

        # Terminal calls (auction close/claim/withdraw) typically assert
        # extractLocktime(preimage) >= deadline. Default 0 preserves legacy
        # behavior for contracts that don't check locktime.
        terminal_locktime = opts.locktime || 0
        # Sequence (#131): all-final inputs make nLockTime a consensus no-op --
        # when a non-zero locktime is set, default to 0xfffffffe so the terminal
        # method's extractLocktime assertion is actually enforced.
        terminal_sequence = SDK.resolve_input_sequence(opts.locktime, opts.sequence)

        # Build raw terminal transaction: contract input (+ optional fee input),
        # exact outputs, no change.
        build_terminal_tx = lambda do |unlock|
          tx = +''
          tx << SDK.to_le32(SDK.call_tx_version(@artifact, method_name))
          tx << SDK.encode_varint(fee_utxo ? 2 : 1)
          tx << SDK.reverse_hex(contract_utxo.txid)
          tx << SDK.to_le32(contract_utxo.output_index)
          tx << SDK.encode_varint(unlock.length / 2)
          tx << unlock
          tx << SDK.to_le32(terminal_sequence)
          # Fee input (#118): a plain P2PKH input added BEFORE the OP_PUSH_TX
          # preimage is computed so hashPrevouts covers it. Empty scriptSig at
          # build time; its P2PKH sig is filled in after the tx is final.
          if fee_utxo
            tx << SDK.reverse_hex(fee_utxo.txid)
            tx << SDK.to_le32(fee_utxo.output_index)
            tx << '00'
            tx << SDK.to_le32(terminal_sequence)
          end
          tx << SDK.encode_varint(term_outputs.length)
          term_outputs.each do |out|
            tx << SDK.to_le64(out.satoshis)
            tx << SDK.encode_varint(out.script_hex.length / 2)
            tx << out.script_hex
          end
          tx << SDK.to_le32(terminal_locktime)
          tx
        end

        term_tx              = build_terminal_tx.call(term_unlock_script)
        final_preimage       = ''

        if is_stateful
          # Two-pass stateful terminal: compute preimage with placeholder, then stabilize.
          build_stateful_terminal_unlock = lambda do |tx|
            # N-253: preimage only -- the stateful unlock carries no OP_PUSH_TX signature.
            preimage = SDK.compute_op_push_tx_preimage(
              tx, 0, contract_utxo.script, contract_utxo.satoshis, code_sep_idx,
              resolve_sighash_type(method_name)
            )
            args_hex   = resolved_args.map { |a| encode_arg(a) }.join
            change_hex = ''
            if method_needs_change && !change_pkh_hex.empty?
              change_hex = State.encode_change_pkh(change_pkh_hex) + State.encode_script_int(0)
            end
            unlock = build_stateful_prefix('', method_uses_code_part) +
                     args_hex +
                     change_hex +
                     State.encode_push_data(preimage) +
                     intent_witness_hex +
                     method_selector_hex
            [unlock, preimage]
          end

          # First pass — size the unlocking script.
          first_unlock, = build_stateful_terminal_unlock.call(term_tx)
          term_tx = build_terminal_tx.call(first_unlock)

          # Second pass — stable preimage with final TX layout.
          final_unlock, preimage = build_stateful_terminal_unlock.call(term_tx)
          term_tx              = SDK.insert_unlocking_script(term_tx, 0, final_unlock)
          final_preimage       = preimage

        elsif needs_op_push_tx || !sig_indices.empty?
          # N-433: preimage only -- build_stateful_prefix discards the signature.
          if needs_op_push_tx
            preimage_hex = SDK.compute_op_push_tx_preimage(
              term_tx, 0, contract_utxo.script, contract_utxo.satoshis, code_sep_idx,
              resolve_sighash_type(method_name)
            )
            resolved_args[preimage_index] = preimage_hex
          end

          real_unlock = build_unlocking_script(method_name, resolved_args, intent_witness_hex)
          if needs_op_push_tx
            real_unlock = build_stateful_prefix('', false) + real_unlock
            tmp_tx      = SDK.insert_unlocking_script(term_tx, 0, real_unlock)
            final_pre = SDK.compute_op_push_tx_preimage(
              tmp_tx, 0, contract_utxo.script, contract_utxo.satoshis, code_sep_idx,
              resolve_sighash_type(method_name)
            )
            resolved_args[preimage_index] = final_pre
            final_preimage                = final_pre
            real_unlock = build_stateful_prefix('', false) +
                          build_unlocking_script(method_name, resolved_args, intent_witness_hex)
          end
          term_tx = SDK.insert_unlocking_script(term_tx, 0, real_unlock)
          final_preimage = resolved_args[preimage_index] if final_preimage.empty? && needs_op_push_tx
        end

        refuse_high_terminal_fee(method_name, term_tx, contract_utxo, fee_utxo, term_outputs, provider) unless opts.allow_high_fee

        # Sign the fee input (#118). Its BIP-143 P2PKH sighash covers only
        # hashPrevouts / hashOutputs / its own outpoint -- NOT input 0's
        # scriptSig -- so it stays valid even after finalize_call rewrites input
        # 0. Owned by funding_signer || signer (composes with #134). The fee
        # input sits at index 1, right after the primary contract input.
        if fee_utxo
          fee_sig    = funding_signer.sign(term_tx, 1, fee_utxo.script, fee_utxo.satoshis)
          fee_pubkey = funding_signer.get_public_key
          fee_unlock = State.encode_push_data(fee_sig) + State.encode_push_data(fee_pubkey)
          term_tx    = SDK.insert_unlocking_script(term_tx, 1, fee_unlock)
        end

        # D25: the ALL|FORKID digest when the covenant mode differs.
        sighash = user_sig_digest(final_preimage, term_tx, contract_utxo, code_sep_idx, method_name)
        recorded_sig_sep = recorded_sig_separator(method_name, sig_indices)
        if recorded_sig_sep
          sighash = user_sig_digest_at(term_tx, contract_utxo, recorded_sig_sep)
        elsif (final_preimage.nil? || final_preimage.empty?) && !sig_indices.empty?
          sighash = no_covenant_user_sig_digest(method_name, term_tx, contract_utxo, code_sep_idx, parent_stateful)
        end

        PreparedCall.new(
          sighash: sighash,
          preimage: final_preimage,
          tx_hex: term_tx,
          sig_indices: sig_indices,
          method_name: method_name,
          resolved_args: resolved_args,
          method_selector_hex: method_selector_hex,
          is_stateful: is_stateful,
          parent_stateful: parent_stateful,
          is_terminal: true,
          needs_op_push_tx: needs_op_push_tx,
          method_needs_change: method_needs_change,
          method_uses_code_part: method_uses_code_part,
          change_pkh_hex: change_pkh_hex,
          change_amount: 0,
          method_needs_new_amount: false,
          new_amount: 0,
          preimage_index: preimage_index,
          contract_utxo: contract_utxo,
          new_locking_script: '',
          new_satoshis: 0,
          has_multi_output: false,
          contract_outputs: [],
          code_sep_idx: code_sep_idx,
          sig_sep_idx: recorded_sig_separator(method_name, sig_indices) || (parent_stateful ? code_sep_idx : -1),
          intent_witness_hex: intent_witness_hex
        )
      end
      # rubocop:enable Metrics/AbcSize, Metrics/MethodLength, Metrics/CyclomaticComplexity, Metrics/ParameterLists

      # Spread every grouped FixedArray entry of a state record (+table+ holding
      # a possibly-nested array of length N) over the SYNTHETIC scalar names the
      # leaves are really called (+table__0+..+table__3+, +grid__0__0+..). The
      # grouped entries are kept as well, for callers that read them afterwards.
      #
      # This is the ANF-interpreter boundary. Pass +03b-expand-fixed-arrays+ runs
      # BEFORE ANF lowering, so the ANF program has no property called +table+ at
      # all — every +load_prop+ / +update_prop+ in the method body names one of
      # the synthetic leaves. Handing the interpreter the grouped map left it
      # evaluating +@table[i] += 1+ against an ABSENT property and falling back to
      # the property's initialValue; because a runtime-index write lowers to a
      # per-leaf select it rewrites EVERY leaf, so a call on a contract restored
      # from chain rewound the whole array to its deploy-time contents.
      #
      # Mirrors +flattenFixedArrayState+ in packages/runar-sdk/src/contract.ts,
      # +_flatten_fixed_array_state+ in packages/runar-py/runar/sdk/contract.py
      # and +flattenFixedArrayState+ in packages/runar-go/sdk_contract.go,
      # including their two rules: a non-array value is NOT spread over N leaves
      # (nothing sensible to spread), and an explicitly-supplied scalar wins over
      # the grouped array it is also spelled inside.
      #
      # @param state        [Hash]
      # @param state_fields [Array<StateField>]
      # @return [Hash]
      def flatten_fixed_array_state(state, state_fields)
        out = state.dup
        Array(state_fields).each do |field|
          next unless field.respond_to?(:fixed_array) && field.fixed_array

          value = state[field.name]
          next unless value.is_a?(Array)

          flat = State.flatten_nested_value(value, State.parse_fixed_array_dims(field.type))
          field.fixed_array[:synthetic_names].each_with_index do |synth, i|
            out[synth] = flat[i] unless out.key?(synth)
          end
        end
        out
      end

      # Apply +update+ to the tracked state, FixedArray fields in grouped form
      # only (F-0448). The interpreter boundary prefers the scalar names of a
      # field (+grid__0+) to its grouped value, so a scalar kept from an earlier
      # call would hide a grouped value written later. In +update+ the grouped
      # value wins, as in +State.serialize_state+; scalars without it are folded
      # into the tracked grouped value.
      def merge_state(update)
        merged = @state.merge(update)
        Array(@artifact.state_fields).each do |field|
          next unless field.respond_to?(:fixed_array) && field.fixed_array

          names = field.fixed_array[:synthetic_names]
          if !update.key?(field.name) && names.any? { |n| merged.key?(n) }
            merged[field.name] = regroup_fixed_array_state(merged, [field])[field.name]
          end
          names.each { |n| merged.delete(n) }
        end
        @state = merged
      end

      # Rebuild each grouped FixedArray entry of a state record from the
      # synthetic scalar leaves the ANF interpreter writes, so +get_state+ and
      # +State.serialize_state+ — which reads a FixedArray field from its GROUPED
      # entry only — both see the post-call value rather than the pre-call one.
      # Synthetic entries are left in place; non-FixedArray fields pass through.
      #
      # A field whose leaves are entirely absent from the map is left alone: the
      # method did not touch that array, so there is nothing to reconstruct. A
      # leaf the method did not write falls back to its pre-call value from the
      # grouped entry, so a partial write keeps the untouched slots instead of
      # zeroing them.
      #
      # Mirrors +regroupFixedArrayState+ / +_regroup_fixed_array_state+ in the
      # TS, Python and Go SDKs.
      #
      # @param state        [Hash]
      # @param state_fields [Array<StateField>]
      # @return [Hash]
      def regroup_fixed_array_state(state, state_fields)
        out = state.dup
        Array(state_fields).each do |field|
          next unless field.respond_to?(:fixed_array) && field.fixed_array

          names = field.fixed_array[:synthetic_names]
          written = names.map { |synth| out.key?(synth) }
          next unless written.any?

          flat = names.each_with_index.map { |synth, i| written[i] ? out[synth] : nil }
          dims = State.parse_fixed_array_dims(field.type)
          prior = state[field.name]
          if prior.is_a?(Array)
            prior_flat = State.flatten_nested_value(prior, dims)
            flat.each_index { |i| flat[i] = prior_flat[i] unless written[i] }
          end
          out[field.name] = State.regroup_flat_value(flat, dims)
        end
        out
      end

      # Map positional resolved_args to a Hash keyed by parameter name.
      #
      # Mirrors the Python SDK's _build_named_args helper. Used to build the
      # named-args dict passed to ANFInterpreter.compute_new_state.
      #
      # @param user_params  [Array<ABIParam>]
      # @param resolved_args [Array]
      # @return [Hash]
      def build_named_args(user_params, resolved_args)
        result = {}
        user_params.each_with_index do |param, i|
          result[param.name] = resolved_args[i] if i < resolved_args.length
        end
        result
      end

      # rubocop:disable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/MethodLength
      def resolve_method_args(args, user_params, signer, estimated_inputs: 2)
        resolved_args    = args.dup
        sig_indices      = []
        preimage_index   = -1
        prevouts_indices = []

        user_params.each_with_index do |param, i|
          case param.type
          when 'Sig'
            # Only a nil Sig slot is auto-signed. EMPTY_SIG (issue #106) is not
            # nil, so it is never added to sig_indices and never signed — it
            # stays in resolved_args and encode_arg emits OP_0 (empty sig) for
            # the failing OR-CHECKSIG branch (satisfies BIP146 NULLFAIL).
            if args[i].nil?
              sig_indices << i
              resolved_args[i] = '00' * 72
            end
          when 'PubKey'
            resolved_args[i] = signer.get_public_key if args[i].nil?
          when 'SigHashPreimage'
            if args[i].nil?
              preimage_index   = i
              resolved_args[i] = '00' * 181
            end
          when 'ByteString'
            if args[i].nil?
              raise nil_non_sig_arg_error(param, i) unless auto_prevouts_param?(param)

              prevouts_indices << i
              # 36 bytes per input (txid 32 + vout 4) as placeholder
              resolved_args[i] = '00' * (36 * estimated_inputs)
            end
          end
        end

        [resolved_args, sig_indices, preimage_index, prevouts_indices]
      end

      # Does the locking script look like OR-CHECKSIG rather than genuine
      # multi-sig? Scopes the issue #106 soft warning.
      #
      # ASM, not a hex substring test: `script.include?('9b')` matches any byte
      # pair anywhere, push data included, and even straddles two adjacent
      # opcodes' nibbles.
      #
      # NEW-014: `||` no longer lowers to OP_BOOLOR -- it lowers to real
      # OP_IF / OP_ELSE / OP_ENDIF control flow. The NULLFAIL hazard SURVIVES
      # that change: when the FIRST branch fails, its OP_CHECKSIG has already
      # run with a non-empty signature, which is exactly what BIP146 rejects.
      # Short-circuiting removes the hazard only when the first branch
      # succeeds, so both the legacy and the branch-shaped forms must warn.
      def likely_or_checksig?
        asm = @artifact.asm.to_s.upcase
        return false if asm.empty?
        return false if asm.include?('OP_CHECKMULTISIG')
        return false unless asm.include?('OP_CHECKSIG')

        asm.include?('OP_BOOLOR') || asm.include?('OP_IF')
      end

      # rubocop:enable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/MethodLength

      # The well-known ByteString parameter the SDK fills in with the
      # transaction's concatenated outpoints (36 bytes per input) once the input
      # list has converged. It is the ONLY ByteString slot for which a nil call
      # arg is a request rather than a mistake.
      AUTO_PREVOUTS_PARAM_NAME = 'allPrevouts'
      # D25 hidden state field (mirrors the compiler's TWIN_BINDING_FIELD).
      TWIN_BINDING_FIELD = '_spentOutpointHash'

      # Is a nil arg for +param+ the SDK's auto-compute sentinel? Mirrors the Zig
      # SDK's name gate (sdk_contract.zig): nil for any other ByteString param is
      # a caller error, not a stub request.
      def auto_prevouts_param?(param)
        param.name == AUTO_PREVOUTS_PARAM_NAME
      end

      # Build-time error for a nil arg with no auto-resolution rule. Silently
      # substituting the allPrevouts stub here produces a transaction that
      # broadcasts and then fails at script execution with an opaque error;
      # failing at build time names the offending parameter instead.
      def nil_non_sig_arg_error(param, index)
        ArgumentError.new(
          "RunarContract#prepare_call: nil arg for #{param.type} param " \
          "'#{param.name}' (index #{index}): nil is only auto-resolved for Sig " \
          '(auto-signed), PubKey (taken from the signer), SigHashPreimage, and ' \
          "the '#{AUTO_PREVOUTS_PARAM_NAME}' outpoint slot. Pass an explicit " \
          "value (hex string, or '' for an empty ByteString)"
        )
      end

      # The covenant's _changePKH is hash160(opts.change_pub_key, default the
      # signer's key), exactly as TS. N-426: an explicit change_address that is not
      # that key builds a spend the network rejects, so refuse it before any
      # signing or broadcast.
      def compute_change_pkh(signer, is_stateful, method_needs_change, opts)
        return '' unless is_stateful && method_needs_change

        # F-0072: the covenant pays the change to a pubkey hash, and the caller
        # named it: 76a914<pkh>88ac.
        if opts.funding_signer && !opts.change_address.to_s.empty? && opts.change_pub_key.to_s.empty?
          return SDK.build_p2pkh_script(opts.change_address)[6, 40]
        end

        change_pub_key = opts.change_pub_key.to_s.empty? ? signer.get_public_key : opts.change_pub_key
        pub_key_bytes = [change_pub_key].pack('H*')
        pkh = Digest::RMD160.digest(Digest::SHA256.digest(pub_key_bytes)).unpack1('H*')
        unless opts.change_address.to_s.empty? ||
               SDK.build_p2pkh_script(opts.change_address) == SDK.build_p2pkh_script(pkh)
          raise ArgumentError, SDK.change_address_mismatch_message(opts.change_address)
        end
        pkh
      end

      # F-0072: with a funding_signer the caller must name the change address.
      def require_change_address(opts, where)
        return if opts.funding_signer.nil? || !opts.change_address.to_s.empty?

        raise ArgumentError,
              "RunarContract.#{where}: funding_signer is set without change_address. The funding signer's coins " \
              'pay for this transaction, so name the address that gets the change'
      end

      # F-0071: terminal_outputs leave no change, so the rest of the inputs is
      # miner fee. Refuse a fee far above the estimate before anything is signed.
      def refuse_high_terminal_fee(method_name, term_tx, contract_utxo, fee_utxo, term_outputs, provider)
        fee = contract_utxo.satoshis + (fee_utxo ? fee_utxo.satoshis : 0) - term_outputs.sum(&:satoshis)
        return if fee <= SDK::TERMINAL_FEE_FLOOR_SATS

        # The fee input is still unsigned: 41 of its 148 bytes are in the tx.
        size_bytes = term_tx.length / 2 + (fee_utxo ? 107 : 0)
        bound = SDK.terminal_fee_bound(size_bytes, provider.get_fee_rate)
        return if fee <= bound

        raise ArgumentError,
              "RunarContract.prepare_call(#{method_name}): refusing to pay #{fee} sats as miner fee; the limit " \
              "for this #{size_bytes}-byte transaction is #{bound} sats. A call with terminal_outputs has no " \
              'change output, so all input value above the outputs is fee. Add an output for the surplus, use a ' \
              'smaller fee coin, or set allow_high_fee to pay it.'
      end

      # F-1345: outputs / new_state / satoshis describe a continuation output,
      # which a terminal stateful method does not have.
      def refuse_continuation_options(method_name, opts)
        unusable = []
        unusable << 'CallOptions.outputs' unless Array(opts.outputs).empty?
        unusable << 'CallOptions.new_state' unless opts.new_state.nil? || opts.new_state.empty?
        unusable << 'CallOptions.satoshis' unless opts.satoshis.nil? || opts.satoshis.zero?
        return if unusable.empty?

        raise ArgumentError,
              "RunarContract.prepare_call: method '#{method_name}' is terminal and has no continuation output, " \
              "so #{unusable.join(', ')} cannot be used. Pass terminal_outputs to choose the outputs, or omit " \
              'it to return the contract value as change.'
      end

      def build_continuation(is_stateful, opts, anf_ordered_outputs = [])
        return ['', 0] unless is_stateful

        # When the ANF interpreter's ordered outputs are EXACTLY ONE entry of
        # kind :state (a single add_output, no raw outputs), use its satoshis for
        # the continuation amount — otherwise the covenant's hashOutputs binding
        # rejects the spend and the funds strand. Generalizes finding G1's
        # raw-branch read to the no-raw single-continuation path. An explicit
        # opts.satoshis (caller override) still wins; a method with NO explicit
        # add_output has an EMPTY ordered-outputs list (auto-injected
        # continuation) → keep the current-utxo default. Mirrors the TS reference
        # (prepareCall single-stateful branch).
        state_entries = anf_ordered_outputs.select { |o| o[:kind] == :state }
        single_explicit_state_sats =
          anf_ordered_outputs.length == 1 && state_entries.length == 1 ? state_entries.first[:satoshis] : nil

        new_satoshis =
          # opts.satoshis may be nil (N-143: see interp_args['_newAmount'] above) --
          # same "unspecified" meaning as 0.
          if opts.satoshis && opts.satoshis.positive?
            opts.satoshis
          elsif !single_explicit_state_sats.nil?
            single_explicit_state_sats
          else
            @current_utxo.satoshis
          end
        merge_state(opts.new_state) if opts.new_state
        [get_locking_script, new_satoshis]
      end

      def sign_funding_inputs(tx_hex, additional_utxos, signer, start_idx = 1)
        signed_tx = tx_hex
        pub_key   = signer.get_public_key
        additional_utxos.each_with_index do |utxo, i|
          idx       = start_idx + i
          sig       = signer.sign(signed_tx, idx, utxo.script, utxo.satoshis)
          unlock    = State.encode_push_data(sig) + State.encode_push_data(pub_key)
          signed_tx = SDK.insert_unlocking_script(signed_tx, idx, unlock)
        end
        signed_tx
      end

      # rubocop:disable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/MethodLength, Metrics/ParameterLists, Metrics/PerceivedComplexity
      def compute_preimage_passes(
        signed_tx, contract_utxo, resolved_args, sig_indices,
        method_name, method_needs_change, method_needs_new_amount,
        change_pkh_hex, method_selector_hex, code_sep_idx,
        change_amount, new_satoshis, new_locking_script,
        change_address, change_script, additional_utxos, fee_rate, signer,
        is_stateful, needs_op_push_tx, preimage_index,
        contract_outputs: nil,
        data_outputs: [],
        extra_contract_utxos: [],
        resolved_per_input_args: [],
        prevouts_indices: [],
        intent_witness_hex: '',
        locktime: nil,
        sequence: nil,
        funding_signer: nil,
        method_uses_code_part: nil
      )
        final_preimage = ''

        if is_stateful
          signed_tx, change_amount, final_preimage =
            stateful_preimage_passes(
              signed_tx, contract_utxo, resolved_args,
              method_name, method_needs_change, method_needs_new_amount,
              change_pkh_hex, method_selector_hex, code_sep_idx,
              change_amount, new_satoshis, new_locking_script,
              change_address, change_script, additional_utxos, fee_rate, signer,
              contract_outputs: contract_outputs,
              data_outputs: data_outputs,
              extra_contract_utxos: extra_contract_utxos,
              resolved_per_input_args: resolved_per_input_args,
              sig_indices: sig_indices,
              prevouts_indices: prevouts_indices,
              intent_witness_hex: intent_witness_hex,
              locktime: locktime,
              sequence: sequence,
              funding_signer: funding_signer,
              method_uses_code_part: method_uses_code_part
            )

          # Update resolved_args with final prevouts so finalize_call can rebuild
          # the primary unlock with the correct allPrevouts values.
          if prevouts_indices.any?
            all_prevouts = extract_all_prevouts(signed_tx)
            prevouts_indices.each { |idx| resolved_args[idx] = all_prevouts }
          end

        elsif needs_op_push_tx || !sig_indices.empty?
          signed_tx, final_preimage =
            stateless_preimage_pass(
              signed_tx, contract_utxo, resolved_args, method_name,
              code_sep_idx, needs_op_push_tx, preimage_index, intent_witness_hex
            )

          # N-227 (port of N-085): the BIP-143 scriptCode is everything AFTER
          # the checkPreimage-injected OP_CODESEPARATOR, which can sit right
          # at method entry — for a zero-mutable-field StatefulSmartContract
          # (empty state_fields makes is_stateful false here even though it
          # IS parent_stateful) that leaves almost the ENTIRE locking script
          # as scriptCode. The real preimage — and therefore the unlocking
          # script stateless_preimage_pass just spliced in — can end up far
          # bigger than the sizing pass above assumed. The is_stateful branch
          # above already re-derives fee/change from the REAL unlock via a
          # second build_call_transaction call; do the same here so
          # change_amount isn't pinned to the undersized estimate —
          # otherwise the broadcast tx pays less than the fee floor even
          # though its real byte size is larger than what fee/change were
          # computed for.
          if needs_op_push_tx
            # Reconstructs exactly what stateless_preimage_pass just spliced
            # into signed_tx's input 0 (resolved_args[preimage_index] was
            # mutated in place by that call).
            real_unlock = build_stateful_prefix('', false) +
                          build_unlocking_script(method_name, resolved_args, intent_witness_hex)

            # N-258: a zero-mutable-field StatefulSmartContract merge. Each
            # extra contract input gets a REAL unlock of the same layout as the
            # primary's: its own OP_PUSH_TX preimage (its own outpoint,
            # scriptCode and amount) and its Sig params signed at its own input
            # index over the post-OP_CODESEPARATOR subscript (the contract is
            # parent_stateful, issue #44). Built here once so the rebuild below
            # sizes fee/change against real bytes, and again after it because
            # the rebuild can move the change output that the sighash commits.
            build_extra_unlock = lambda do |tx, i|
              mu       = extra_contract_utxos[i]
              args_for = (resolved_per_input_args[i] || resolved_args).dup
              extra_pre = SDK.compute_op_push_tx_preimage(
                tx, i + 1, mu.script, mu.satoshis, code_sep_idx,
                resolve_sighash_type(method_name)
              )
              sig_sep_idx = recorded_sig_separator(method_name, sig_indices) || code_sep_idx
              sig_indices.each do |idx|
                part = sig_subscript(mu.script, method_name, idx, sig_sep_idx)
                args_for[idx] = signer.sign(tx, i + 1, part, mu.satoshis)
              end
              args_for[preimage_index] = extra_pre
              build_stateful_prefix('', false) + build_unlocking_script(method_name, args_for, intent_witness_hex)
            end
            extra_real_unlocks = extra_contract_utxos.each_index.map { |i| build_extra_unlock.call(signed_tx, i) }

            rebuild_options = { version: SDK.call_tx_version(@artifact, method_name) }
            rebuild_options[:contract_outputs] = contract_outputs if contract_outputs
            rebuild_options[:data_outputs] = data_outputs if data_outputs && !data_outputs.empty?
            rebuild_options[:locktime] = locktime unless locktime.nil?
            rebuild_options[:sequence] = sequence unless sequence.nil?
            if extra_contract_utxos.any?
              rebuild_options[:additional_contract_inputs] = extra_contract_utxos.each_with_index.map do |utxo, i|
                { utxo: utxo, unlocking_script: extra_real_unlocks[i] }
              end
            end

            tx_hex, _input_count, change_amount = SDK.build_call_transaction(
              contract_utxo, real_unlock, new_locking_script,
              new_satoshis, change_address, change_script,
              additional_utxos.empty? ? nil : additional_utxos,
              fee_rate: fee_rate,
              options: rebuild_options.empty? ? nil : rebuild_options
            )
            signed_tx = sign_funding_inputs(tx_hex, additional_utxos, funding_signer,
                                            1 + extra_contract_utxos.length)

            # The rebuild may have changed the change output's satoshis,
            # which hashOutputs (and therefore the preimage above) commits
            # to — recompute it against the REBUILT tx before embedding it
            # in the final unlock (same scriptCode => same preimage byte
            # length, so this does not reopen the sizing question above).
            signed_tx = SDK.insert_unlocking_script(signed_tx, 0, real_unlock)
            signed_tx, final_preimage =
              stateless_preimage_pass(
                signed_tx, contract_utxo, resolved_args, method_name,
                code_sep_idx, needs_op_push_tx, preimage_index, intent_witness_hex
              )

            # N-258: re-derive every extra input's preimage and Sig against the
            # rebuilt tx (its change output is final now).
            extra_contract_utxos.each_index do |i|
              signed_tx = SDK.insert_unlocking_script(signed_tx, i + 1, build_extra_unlock.call(signed_tx, i))
            end
          end

          final_preimage = resolved_args[preimage_index] if final_preimage.empty? && needs_op_push_tx
        end

        [signed_tx, change_amount, final_preimage]
      end
      # rubocop:enable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/MethodLength, Metrics/ParameterLists, Metrics/PerceivedComplexity

      # rubocop:disable Metrics/AbcSize, Metrics/MethodLength, Metrics/ParameterLists, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity
      def stateful_preimage_passes(
        signed_tx, contract_utxo, resolved_args,
        method_name, method_needs_change, method_needs_new_amount,
        change_pkh_hex, method_selector_hex, code_sep_idx,
        change_amount, new_satoshis, new_locking_script,
        change_address, change_script, additional_utxos, fee_rate, signer,
        contract_outputs: nil,
        data_outputs: [],
        extra_contract_utxos: [],
        resolved_per_input_args: [],
        sig_indices: [],
        prevouts_indices: [],
        intent_witness_hex: '',
        locktime: nil,
        sequence: nil,
        funding_signer: nil,
        method_uses_code_part: nil
      )
        # Funding inputs are signed by funding_signer when set (#134); the
        # method's own Sig args (for extra contract inputs, below) stay with the
        # connected signer. Defaults to the connected signer.
        fund_signer = funding_signer || signer
        pub_key     = fund_signer.get_public_key
        p2pkh_start = 1 + extra_contract_utxos.length

        call_opts = { version: SDK.call_tx_version(@artifact, method_name) }
        call_opts[:contract_outputs] = contract_outputs if contract_outputs
        call_opts[:data_outputs] = data_outputs if data_outputs && !data_outputs.empty?
        # Rebuild path must honor the override too: a preimage computed on a
        # rebuilt tx with locktime 0 would mismatch the final on-chain tx.
        call_opts[:locktime] = locktime unless locktime.nil?
        # Same for sequence — the second-pass preimage must see the final
        # input sequences (#131).
        call_opts[:sequence] = sequence unless sequence.nil?

        # First pass — build unlock with placeholder Sig/prevouts params.
        input0_unlock, = build_stateful_unlock(
          signed_tx, 0, contract_utxo, resolved_args,
          method_name, method_needs_change, method_needs_new_amount,
          change_pkh_hex, method_selector_hex, code_sep_idx,
          change_amount, new_satoshis,
          prevouts_indices: prevouts_indices,
          intent_witness_hex: intent_witness_hex,
          method_uses_code_part: method_uses_code_part
        )

        # First-pass unlocks for extra contract inputs.
        extra_unlocks_pass1 = extra_contract_utxos.each_with_index.map do |extra_utxo, i|
          args_for = resolved_per_input_args[i] || resolved_args
          unlock, = build_stateful_unlock(
            signed_tx, i + 1, extra_utxo, args_for,
            method_name, method_needs_change, method_needs_new_amount,
            change_pkh_hex, method_selector_hex, code_sep_idx,
            change_amount, new_satoshis,
            prevouts_indices: prevouts_indices,
            method_uses_code_part: method_uses_code_part
          )
          unlock
        end

        # Rebuild TX with real-sized unlocks for all contract inputs.
        rebuild_opts = call_opts.dup
        if extra_contract_utxos.any?
          rebuild_opts[:additional_contract_inputs] = extra_contract_utxos.each_with_index.map do |utxo, i|
            { utxo: utxo, unlocking_script: extra_unlocks_pass1[i] }
          end
        end

        tx_hex, _ic, change_amount = SDK.build_call_transaction(
          contract_utxo, input0_unlock, new_locking_script,
          new_satoshis, change_address, change_script,
          additional_utxos.empty? ? nil : additional_utxos,
          fee_rate: fee_rate,
          options: rebuild_opts.empty? ? nil : rebuild_opts
        )
        signed_tx = sign_funding_inputs(tx_hex, additional_utxos, fund_signer, p2pkh_start)

        # Second pass — stable preimage with finalised TX layout.
        final_unlock, preimage = build_stateful_unlock(
          signed_tx, 0, contract_utxo, resolved_args,
          method_name, method_needs_change, method_needs_new_amount,
          change_pkh_hex, method_selector_hex, code_sep_idx,
          change_amount, new_satoshis,
          prevouts_indices: prevouts_indices,
          intent_witness_hex: intent_witness_hex,
          method_uses_code_part: method_uses_code_part
        )
        signed_tx = SDK.insert_unlocking_script(signed_tx, 0, final_unlock)

        # Second-pass unlocks for extra contract inputs.
        # Sig params for extra inputs are signed with the signer (not kept as placeholders).
        extra_contract_utxos.each_with_index do |extra_utxo, i|
          args_for = (resolved_per_input_args[i] || resolved_args).dup

          # Sign Sig params for extra contract inputs using the signer.
          # Use subscript trimmed at OP_CODESEPARATOR, as the script verifies
          # user checkSig after the separator.
          sig_sep_idx = recorded_sig_separator(method_name, sig_indices) || code_sep_idx
          # N-296: every auto-sign Sig slot is signed for THIS input, even when
          # the per-input args carry an explicit value there (TS reference).
          sig_indices.each do |idx|
            part = sig_subscript(extra_utxo.script, method_name, idx, sig_sep_idx)
            args_for[idx] = signer.sign(signed_tx, i + 1, part, extra_utxo.satoshis)
          end

          extra_unlock, = build_stateful_unlock(
            signed_tx, i + 1, extra_utxo, args_for,
            method_name, method_needs_change, method_needs_new_amount,
            change_pkh_hex, method_selector_hex, code_sep_idx,
            change_amount, new_satoshis,
            prevouts_indices: prevouts_indices,
            method_uses_code_part: method_uses_code_part
          )
          signed_tx = SDK.insert_unlocking_script(signed_tx, i + 1, extra_unlock)
        end

        # Re-sign P2PKH funding inputs after second-pass rebuild (with
        # fund_signer — #134).
        additional_utxos.each_with_index do |utxo, i|
          sig    = fund_signer.sign(signed_tx, p2pkh_start + i, utxo.script, utxo.satoshis)
          unlock = State.encode_push_data(sig) + State.encode_push_data(pub_key)
          signed_tx = SDK.insert_unlocking_script(signed_tx, p2pkh_start + i, unlock)
        end

        [signed_tx, change_amount, preimage]
      end
      # rubocop:enable Metrics/AbcSize, Metrics/MethodLength, Metrics/ParameterLists, Metrics/CyclomaticComplexity, Metrics/PerceivedComplexity

      def stateless_preimage_pass(signed_tx, contract_utxo, resolved_args, method_name,
                                  code_sep_idx, needs_op_push_tx, preimage_index, intent_witness_hex = '')
        final_preimage = ''

        # N-433: preimage only -- build_stateful_prefix discards the signature.
        if needs_op_push_tx
          preimage_hex = SDK.compute_op_push_tx_preimage(
            signed_tx, 0, contract_utxo.script, contract_utxo.satoshis, code_sep_idx,
            resolve_sighash_type(method_name)
          )
          resolved_args[preimage_index] = preimage_hex
        end

        real_unlock = build_unlocking_script(method_name, resolved_args, intent_witness_hex)
        if needs_op_push_tx
          real_unlock = build_stateful_prefix('', false) + real_unlock
          tmp_tx      = SDK.insert_unlocking_script(signed_tx, 0, real_unlock)
          final_pre = SDK.compute_op_push_tx_preimage(
            tmp_tx, 0, contract_utxo.script, contract_utxo.satoshis, code_sep_idx,
            resolve_sighash_type(method_name)
          )
          resolved_args[preimage_index] = final_pre
          final_preimage                = final_pre
          real_unlock = build_stateful_prefix('', false) +
                        build_unlocking_script(method_name, resolved_args, intent_witness_hex)
        end
        signed_tx = SDK.insert_unlocking_script(signed_tx, 0, real_unlock)

        [signed_tx, final_preimage]
      end

      # rubocop:disable Metrics/ParameterLists
      # N-213/N-433: no OP_PUSH_TX signature is computed or threaded through
      # (no consumer post-BUG-100; PreparedCall.new below carries no
      # op_push_tx_sig kwarg).
      def build_prepared_call(
        sighash, final_preimage, signed_tx,
        sig_indices, method_name, resolved_args, method_selector_hex,
        is_stateful, needs_op_push_tx, method_needs_change, change_pkh_hex,
        change_amount, method_needs_new_amount, new_satoshis, preimage_index,
        contract_utxo, new_locking_script, code_sep_idx,
        has_multi_output: false,
        contract_outputs: [],
        intent_witness_hex: '',
        parent_stateful: nil,
        method_uses_code_part: nil
      )
        # parent_stateful gates the issue-#42/#44 terminal sighash subscript
        # trim; fall back to is_stateful when not passed (older callers).
        parent_stateful = is_stateful if parent_stateful.nil?
        # Resolve the codePart-prefix flag (issue #100). Older callers omit it;
        # fall back to the legacy rule (codePart iff change).
        method_uses_code_part = method_needs_change if method_uses_code_part.nil?
        PreparedCall.new(
          sighash: sighash,
          preimage: final_preimage,
          tx_hex: signed_tx,
          sig_indices: sig_indices,
          method_name: method_name,
          resolved_args: resolved_args,
          method_selector_hex: method_selector_hex,
          is_stateful: is_stateful,
          parent_stateful: parent_stateful,
          is_terminal: false,
          needs_op_push_tx: needs_op_push_tx,
          method_needs_change: method_needs_change,
          method_uses_code_part: method_uses_code_part,
          change_pkh_hex: change_pkh_hex,
          change_amount: change_amount,
          method_needs_new_amount: method_needs_new_amount,
          new_amount: new_satoshis,
          preimage_index: preimage_index,
          contract_utxo: contract_utxo,
          new_locking_script: new_locking_script,
          new_satoshis: new_satoshis,
          has_multi_output: has_multi_output,
          contract_outputs: contract_outputs,
          code_sep_idx: code_sep_idx,
          sig_sep_idx: recorded_sig_separator(method_name, sig_indices) || (parent_stateful ? code_sep_idx : -1),
          intent_witness_hex: intent_witness_hex
        )
      end
      # rubocop:enable Metrics/ParameterLists

      # ---------------------------------------------------------------------------
      # finalize_call helpers
      # ---------------------------------------------------------------------------

      # rubocop:disable Metrics/AbcSize
      def assemble_primary_unlock(prepared, resolved_args)
        if prepared.is_stateful
          args_hex = resolved_args.map { |a| encode_arg(a) }.join

          change_hex = ''
          if prepared.method_needs_change && !prepared.change_pkh_hex.empty?
            change_hex = State.encode_change_pkh(prepared.change_pkh_hex) +
                         State.encode_script_int(prepared.change_amount)
          end

          new_amount_hex = prepared.method_needs_new_amount ? State.encode_script_int(prepared.new_amount) : ''

          # N-213: build_stateful_prefix's first param is accepted for
          # call-site compatibility but ignored (post-BUG-100 no signature is
          # pushed) -- pass '' rather than a now-nonexistent
          # prepared.op_push_tx_sig.
          build_stateful_prefix('', prepared.method_uses_code_part) +
            args_hex + change_hex + new_amount_hex +
            State.encode_push_data(prepared.preimage) +
            prepared.intent_witness_hex +
            prepared.method_selector_hex

        elsif prepared.needs_op_push_tx
          pi = prepared.preimage_index
          resolved_args[pi] = prepared.preimage if pi >= 0
          build_stateful_prefix('', false) +
            build_unlocking_script(prepared.method_name, resolved_args, prepared.intent_witness_hex)

        else
          build_unlocking_script(prepared.method_name, resolved_args, prepared.intent_witness_hex)
        end
      end
      # rubocop:enable Metrics/AbcSize

      # rubocop:disable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/MethodLength, Metrics/PerceivedComplexity
      def update_tracked_utxo(txid, prepared)
        if prepared.is_terminal
          # Terminal call consumes the contract UTXO — no continuation to track.
          @current_utxo = nil
        elsif prepared.is_stateful && prepared.has_multi_output && !prepared.contract_outputs.empty?
          # Multi-output: track output 0 (first continuation), matching TS SDK behavior.
          first = prepared.contract_outputs[0]
          @current_utxo = Utxo.new(
            txid: txid, output_index: 0,
            satoshis: first[:satoshis],
            script: first[:script]
          )
        elsif prepared.is_stateful && !prepared.new_locking_script.empty?
          # The state continuation is normally output 0, but a method that also
          # calls add_raw_output(...) (finding G1) can push raw outputs ahead of
          # it. When contract_outputs is populated (the raw-output path) it
          # records the real source order and each output's satoshis — so track
          # the continuation at its actual index and value (which may
          # legitimately be 0). An empty contract_outputs (the common case)
          # keeps the legacy index-0 / new_satoshis-fallback behaviour
          # byte-for-byte unchanged.
          cont_idx = Array(prepared.contract_outputs).index { |o| o[:script] == prepared.new_locking_script }
          @current_utxo =
            if cont_idx
              co = prepared.contract_outputs[cont_idx]
              Utxo.new(
                txid: txid, output_index: cont_idx,
                satoshis: co[:satoshis], script: prepared.new_locking_script
              )
            else
              Utxo.new(
                txid: txid, output_index: 0,
                satoshis: prepared.new_satoshis.positive? ? prepared.new_satoshis : prepared.contract_utxo.satoshis,
                script: prepared.new_locking_script
              )
            end
        else
          @current_utxo = nil
        end
      end
      # rubocop:enable Metrics/AbcSize, Metrics/CyclomaticComplexity, Metrics/MethodLength, Metrics/PerceivedComplexity

      # ---------------------------------------------------------------------------
      # Code separator helpers
      # ---------------------------------------------------------------------------

      # R67: BIP-143's +scriptCode+ preimage field is a Bitcoin
      # CompactSize-prefixed script (same encoding as a transaction's
      # +scriptSig+/+scriptPubKey+ length), which is exactly what
      # +extractScriptCode+ extracts on-chain (+05-stack-lower.ts+'s
      # <tt>preimage[104 .. len-52]</tt> spans the varint AND the script
      # bytes together -- there is no separate trim step). Used to build
      # the REAL off-chain +scriptCode+ mock passed to the ANF interpreter.
      def compact_size_hex(byte_len)
        return format('%02x', byte_len) if byte_len < 0xfd
        return format('fd%02x%02x', byte_len & 0xff, (byte_len >> 8) & 0xff) if byte_len <= 0xffff

        format('fe%02x%02x%02x%02x', byte_len & 0xff, (byte_len >> 8) & 0xff, (byte_len >> 16) & 0xff, (byte_len >> 24) & 0xff)
      end

      # Get the code script hex (locking script without state) for use as _codePart.
      #
      # Returns the code portion that the on-chain contract uses for output
      # reconstruction. Includes the inscription envelope if one is attached --
      # this is required for stateful contracts where the on-chain hashOutputs
      # verification includes the envelope as part of the codePart.
      def get_code_part_hex
        return @code_script unless @code_script.empty?

        code = build_code_script
        if @inscription
          code += Ordinals.build_inscription_envelope(@inscription.content_type, @inscription.data)
        end
        code
      end

      # Decode the value of every EQUALITY +verify_code_part_len+ pin in a
      # compiled script.
      #
      # The compiler emits the pin as a fixed-width, unambiguous nine-byte run:
      #
      #     76 | 04 LL LL LL LL | 81 | (9c | a2) | 69
      #     OP_DUP  <len LE32>    OP_BIN2NUM  cmp  OP_VERIFY
      #
      # +9c+ is OP_NUMEQUAL -- an exact pin, the only variant a longer code part
      # can violate. +a2+ is OP_GREATERTHANOREQUAL, a lower bound that only
      # pre-N-051 artifacts carry and that extra bytes satisfy, so it is
      # deliberately not returned here.
      #
      # Called on the BUILT code script (N-051): a deploy-time pin
      # (+codePartLenSlots+) is only meaningful once patched to the deployed
      # length. A caller-supplied byte string that happens to contain this
      # nine-byte run can only make the guard refuse, never accept.
      def decode_exact_code_part_len_pins(script_hex)
        values = []
        i = 0
        while i + 18 <= script_hex.length
          seq = script_hex[i, 18]
          i += 2
          next unless seq.start_with?('7604')
          next unless seq[12, 2] == '81'
          next unless seq[14, 2] == '9c'
          next unless seq[16, 2] == '69'

          values << [seq[4, 8]].pack('H*').unpack1('V')
        end
        values
      end

      # Verify that every equality +verify_code_part_len+ pin the compiler baked
      # into this artifact still describes the code part this contract produces.
      #
      # The check is the invariant itself, not a restatement of the compiler's
      # derivation: it decodes the pinned number straight out of the built code
      # script and compares it to #get_code_part_hex. So it permits every
      # combination that actually works -- a stateless contract or a fixed-size
      # state layout carries no pin at all, a deploy-time pin (N-051) is patched
      # to the inscribed length, and a legacy lower-bound pin is satisfied by a
      # longer code part -- and rejects only the shape that would lock funds.
      def assert_code_part_length_pin_honoured
        # Decode from the code this contract really deploys: a deploy-time pin
        # (N-051 +codePartLenSlots+) is patched to the inscribed length there.
        pinned = decode_exact_code_part_len_pins(build_code_script)
        return if pinned.empty?

        actual = get_code_part_hex.length / 2
        pinned.each do |value|
          next if value == actual

          raise ArgumentError,
                "RunarContract#with_inscription: #{@artifact.contract_name} pins " \
                "SIZE(_codePart) == #{value}, but with this inscription attached the " \
                "code part is #{actual} bytes. Deploying it would make every spend " \
                'fail OP_VERIFY and lock the contract\'s funds permanently. An ' \
                'inscription cannot be attached to a stateful contract with a ' \
                'variable-length state section: the envelope is part of the code ' \
                'part, and its length is not known when the pin is compiled'
        end
      end

      def adjust_code_sep_offset(base_offset)
        shift = 0

        @artifact.constructor_slots.each do |slot|
          next unless slot.byte_offset < base_offset

          encoded = encode_arg(resolve_constructor_arg(slot.param_index))
          shift  += encoded.length / 2 - 1
        end

        # Also account for codeSepIndex slot expansions before this offset
        if @artifact.code_sep_index_slots.any?
          resolved = resolved_code_sep_slot_values
          @artifact.code_sep_index_slots.each_with_index do |slot, i|
            next unless slot.byte_offset < base_offset

            encoded = encode_arg(resolved[i])
            shift  += encoded.length / 2 - 1
          end
        end

        base_offset + shift
      end

      # Resolve adjusted codeSepIndex values for each codeSepIndexSlot.
      # Each slot stores the template-relative codeSepIndex; we adjust it
      # accounting for constructor slot expansions that precede it AND the
      # expansion of every earlier (lower byte_offset) codeSep slot that
      # precedes it (N-322, mirrors TS _resolvedCodeSepSlotValues). Slots are
      # resolved in ascending byte_offset order; the result stays aligned with
      # @artifact.code_sep_index_slots (result[i] belongs to slot i).
      def resolved_code_sep_slot_values
        slots = @artifact.code_sep_index_slots
        values = Array.new(slots.length)
        done = []
        slots.each_index.sort_by { |i| [slots[i].byte_offset, i] }.each do |i|
          slot = slots[i]
          base = slot.code_sep_index
          shift = 0
          @artifact.constructor_slots.each do |cs|
            next unless cs.byte_offset < base

            encoded = encode_arg(resolve_constructor_arg(cs.param_index))
            shift  += encoded.length / 2 - 1
          end
          done.each do |prev_offset, prev_value|
            next unless prev_offset < base

            shift += encode_arg(prev_value).length / 2 - 1
          end
          values[i] = base + shift
          done << [slot.byte_offset, values[i]]
        end
        values
      end

      # N-223: shared out-of-range guard for every +@constructor_args[param_index]+
      # read in this file. Before this fix, +build_code_script+, +adjust_code_sep_offset+,
      # and +resolved_code_sep_slot_values+ each indexed +@constructor_args+ directly;
      # a slot whose +param_index+ pointed past the end of +@constructor_args+ returned
      # +nil+, and +encode_arg+'s fallback (+value.to_s+ -> +''+ -> an empty push, i.e.
      # OP_0) silently spliced a wrong-but-valid script instead of refusing. A negative
      # +param_index+ is rejected too -- Ruby's +Array#[]+ treats a negative index as
      # "from the end", which would otherwise silently read the WRONG real arg rather
      # than failing at all.
      def resolve_constructor_arg(param_index)
        if param_index.negative? || param_index >= @constructor_args.length
          raise ArgumentError,
                "RunarContract: constructorSlots entry for #{@artifact.contract_name} has " \
                "out-of-range paramIndex #{param_index} (constructorArgs has " \
                "#{@constructor_args.length} entries)"
        end
        @constructor_args[param_index]
      end

      # F-0204 / F-0250: the script_code_params separator that all of the
      # method's params of +param_type+ share, or nil when the artifact records
      # none. When they do not share one: raises if a single digest cannot cover
      # them, which for Sigs means that every path in script_code_paths checks two
      # parts. Otherwise a spend takes one of the other paths: the result is the
      # part they share, or nil when it depends on the branch, which the SDK
      # cannot see. +slots+ limits this to the params at these arg indices (the
      # params the SDK supplies itself come after the user's, so an arg index is a
      # param index).
      def recorded_separator(method_name, param_type, slots = nil)
        entries = @artifact.script_code_params
        method  = find_method(method_name)
        return nil if entries.nil? || method.nil?

        names      = method.params.each_with_index
                            .select { |p, i| p.type == param_type && (slots.nil? || slots.include?(i)) }
                            .map { |p, _| p.name }
        parts      = entries.select { |e| e['method'] == method_name && names.include?(e['param']) }
                            .to_h { |e| [e['param'], e['separator']] }
        separators = parts.values.uniq
        return nil if separators.empty?

        if separators.length > 1 || separators.first == -2
          single = @artifact.script_code_paths.to_a
                            .select { |path| path['method'] == method_name }
                            .map { |path| parts.values_at(*path['params']).compact.uniq }
                            .select { |needed| needed.length <= 1 }.uniq
          if param_type == 'Sig' && !separators.include?(-2) && !single.empty?
            return single.length == 1 ? single.first.first : nil
          end

          raise ArgumentError,
                "RunarContract: method '#{method_name}' checks its #{param_type} params against more than one part of the " \
                'locking script (before and after an OP_CODESEPARATOR), so no single digest covers them; ' \
                'refusing to build the call (F-0204)'
        end
        separators.first
      end

      # Byte offset, in the deployed script, of the separator at this position in
      # code_separator_indices.
      def separator_offset(position)
        if position >= 0
          if @code_script.nil? || @code_script.empty?
            template = @artifact.code_separator_indices.to_a[position]
            return adjust_code_sep_offset(template) if template
          else
            real = find_codesep_offsets(@code_script)[position]
            return real if real
          end
        end
        raise ArgumentError,
              "RunarContract: scriptCodeParams names OP_CODESEPARATOR #{position}, which the script does not have (F-0204)"
      end

      # The separator offset whose following script part the method's user Sigs
      # cover (-1 = the whole script), or nil when the artifact records none.
      # Also nil without a Sig to sign (the caller passed every signature).
      def recorded_sig_separator(method_name, sig_indices)
        return nil if sig_indices.empty?

        position = recorded_separator(method_name, 'Sig', sig_indices)
        position.nil? || position == -1 ? position : separator_offset(position)
      end

      # The part of +script+ that the Sig at arg index +sig_index+ covers: the one
      # recorded for it, else what follows the separator at +fallback+ (-1 = the
      # whole script).
      def sig_subscript(script, method_name, sig_index, fallback)
        start = ((recorded_sig_separator(method_name, [sig_index]) || fallback) + 1) * 2
        start <= script.length ? script[start..] : script
      end

      # Get the byte offset of the OP_CODESEPARATOR the method's covenant
      # preimage starts after, or -1 if none.
      #
      # F-0250: the artifact's script_code_params names it. The lookup by method
      # index below is for artifacts without that field: code_separator_indices
      # has one entry per emitted separator, not one per method.
      #
      # When @code_script is set (the contract is loaded from chain, or the
      # deploy script has already been built from real constructor args), walk
      # the actual script and return the true on-chain byte position. This is
      # required because from_txid populates constructor args with dummy
      # placeholders — the real arg bytes are already baked into the on-chain
      # locking script — so adjust_code_sep_offset computes a shift of zero and
      # returns the wrong offset whenever the OP_CODESEPARATOR sits after
      # constructor slots that expand at deploy time (issue #42: NULLFAIL at
      # OP_CHECKSIG for terminal methods).
      #
      # Falls back to the legacy template-adjusted offset for synthetic /
      # unit-test paths that have no @code_script available.
      def get_code_sep_index(method_index, preimage_slots = nil)
        method   = get_public_methods[method_index]
        recorded = method && recorded_separator(method.name, 'SigHashPreimage', preimage_slots)
        return separator_offset(recorded) if recorded

        unless @code_script.nil? || @code_script.empty?
          indices = @artifact.code_separator_indices
          real_offsets = find_codesep_offsets(@code_script)
          if indices && method_index >= 0 && method_index < indices.length && method_index < real_offsets.length
            return real_offsets[method_index]
          end
          return real_offsets.first if !@artifact.code_separator_index.nil? && !real_offsets.empty?
        end

        indices = @artifact.code_separator_indices
        if indices && method_index >= 0 && method_index < indices.length
          return adjust_code_sep_offset(indices[method_index])
        end

        base = @artifact.code_separator_index
        return -1 if base.nil?

        adjust_code_sep_offset(base)
      end

      # Walk a hex-encoded script and return the byte offsets of every
      # OP_CODESEPARATOR (0xab) that sits at a real opcode boundary (i.e. not
      # inside push-data). Correctly skips all BSV push opcodes (0x01..0x4b,
      # OP_PUSHDATA1/2/4).
      #
      # Used by get_code_sep_index to recover the true on-chain byte offsets
      # when the in-memory constructor args don't reflect what was actually
      # baked into the locking script (e.g. after from_txid populates dummy
      # placeholders).
      def find_codesep_offsets(script_hex)
        # X-0043: the walker lives in oppushtx.rb so compute_op_push_tx can
        # check a code_separator_index against the same offsets.
        SDK.find_codesep_offsets(script_hex)
      end

      # The script the preimage param +param+ of +method_name+ carries: the code part
      # and +tail+, from after the OP_CODESEPARATOR the method checks it at. Raises
      # when the artifact does not say which one that is. The lookup by method index
      # is for artifacts without +script_code_params+. It can name the wrong
      # separator when there are more than one per method (stateful) or one in all
      # (stateless).
      def preimage_script(method_name, param, tail)
        methods = get_public_methods
        index = methods.index { |m| m.name == method_name }
        raise ArgumentError, "the artifact has no public method '#{method_name}'" if index.nil?

        slots = [methods[index].params.index { |p| p.name == param }].compact
        if recorded_separator(method_name, 'SigHashPreimage', slots).nil?
          parent = @artifact.parent_class.to_s
          stateful = parent.empty? ? !@artifact.state_fields.empty? : parent == 'StatefulSmartContract'
          if !@artifact.script_code_params.to_a.empty? ||
             @artifact.code_separator_indices.to_a.length > (stateful ? methods.length : 1)
            raise ArgumentError,
                  "the artifact does not record which part of the script '#{method_name}' checks '#{param}' against" \
                  '; compile the contract again with a current compiler'
          end
        end
        (get_code_part_hex + tail)[((get_code_sep_index(index, slots) + 1) * 2)..]
      end

      def has_code_separator?
        !@artifact.code_separator_index.nil? || !@artifact.code_separator_indices.to_a.empty?
      end

      # Builds the prefix for an unlocking script: optionally _codePart. This
      # implicit param is pushed before all method args. needs_code_part should
      # be true only when the method constructs continuation outputs
      # (non-terminal stateful calls). Terminal and stateless methods don't use
      # _codePart.
      #
      # BUG-100 fix: the OP_PUSH_TX signature is now derived on-chain from the
      # preimage (see codegen _lower_check_preimage), so NO signature is pushed
      # here -- the unlocking script carries only _codePart (if needed) and the
      # preimage. The op_sig_hex parameter is retained for call-site
      # compatibility but ignored.
      def build_stateful_prefix(op_sig_hex, needs_code_part)
        _ = op_sig_hex
        prefix = +''
        prefix << State.encode_push_data(get_code_part_hex) if needs_code_part && has_code_separator?
        prefix
      end

      # ---------------------------------------------------------------------------
      # Method lookup helpers
      # ---------------------------------------------------------------------------

      def find_method(name)
        @artifact.abi.methods.find { |m| m.name == name && m.is_public }
      end

      def get_public_methods
        @artifact.abi.methods.select(&:is_public)
      end

      def find_method_index(name)
        get_public_methods.index { |m| m.name == name } || 0
      end

      # Issue #123: the BIP-143 sighash mode a method's covenant/preimage is
      # built under. Resolved from the public method's ABI sigHashType; a method
      # with no @sighash directive carries none and falls back to 0x41
      # (ALL|FORKID), unchanged behaviour.
      def resolve_sighash_type(method_name)
        m = find_method(method_name)
        mode = m.respond_to?(:sig_hash_type) ? m&.sig_hash_type : nil
        mode || SDK::SIGHASH_ALL_FORKID
      end

      def compute_method_selector(method_name, is_stateful)
        return '' unless is_stateful

        public_methods_list = get_public_methods
        return '' if public_methods_list.length <= 1

        idx = public_methods_list.index { |m| m.name == method_name }
        idx ? State.encode_script_int(idx) : ''
      end

      # ---------------------------------------------------------------------------
      # Resolver helpers
      # ---------------------------------------------------------------------------

      def resolve_provider(override, context)
        p = override || @provider
        raise "RunarContract.#{context}: no provider. Call connect() or pass one." unless p

        p
      end

      def resolve_signer(override, context)
        s = override || @signer
        raise "RunarContract.#{context}: no signer. Call connect() or pass one." unless s

        s
      end

      # ---------------------------------------------------------------------------
      # Argument encoding
      # ---------------------------------------------------------------------------

      # Constructor param types whose arg is spliced into the locking script as
      # a push of hex-decoded bytes.
      BYTE_STRING_CTOR_TYPES = %w[
        ByteString PubKey Sig Addr Ripemd160 Sha256
        Point P256Point P384Point SigHashPreimage
      ].freeze

      # N-329 / N-330: a ByteString-family constructor arg must be an
      # even-length hex String. +encode_arg+ treats every String as hex, so raw
      # bytes (e.g. 20 raw Addr bytes) were emitted as a push header followed
      # by non-hex text, and its +to_s+ fallback turned nil into "" and a
      # Symbol or Float into text: corrupt locking scripts with no error. Ruby
      # has no distinct raw-bytes type (a binary String is a String), so every
      # non-String leaf is refused. Same diagnostic in the TS/Go/Python/Ruby/
      # Java/Rust tiers; Zig returns an error tag.
      def check_byte_string_ctor_args(artifact, args)
        artifact.abi.constructor_params.zip(args).each do |param, arg|
          next if param.nil?
          leaf_type = State.unwrap_fixed_array_leaf(param.type)
          next unless BYTE_STRING_CTOR_TYPES.include?(leaf_type)

          leaves = param.type.to_s.start_with?('FixedArray<') && arg.is_a?(Array) ? arg.flatten : [arg]
          unless leaves.all? { |v| v.is_a?(String) && ScriptUtils.hex_bytes?(v.b) }
            raise InvalidConstructorArgError,
                  "RunarContract: constructor arg '#{param.name}' (#{param.type}) " \
                  "of #{artifact.contract_name} must be an even-length hex string"
          end

          # N-073: a fixed-width type must have its declared width (N-045).
          leaves.each do |v|
            State.check_fixed_width_value(v, leaf_type, "RunarContract: constructor arg '#{param.name}'")
          rescue ArgumentError => e
            raise InvalidConstructorArgError, e.message
          end
        end
      end

      # D12 PQ-F1: public-key length each post-quantum verifier splits its pk
      # operand at (WOTS+: pubSeed(32) || pkRoot(32); SLH-DSA: seed(n) || root(n)).
      PQ_PUBKEY_BYTES = {
        'verifyWOTS' => 64,
        'verifyWOTSPlus' => 104,
        'verifySLHDSA_SHA2_128s' => 32, 'verifySLHDSA_SHA2_128f' => 32,
        'verifySLHDSA_SHA2_192s' => 48, 'verifySLHDSA_SHA2_192f' => 48,
        'verifySLHDSA_SHA2_256s' => 64, 'verifySLHDSA_SHA2_256f' => 64
      }.freeze

      # +pqPubKeyParams+ derived from an artifact's ANF exactly as the compilers
      # do (packages/runar-ir-schema/src/pq-pubkey.ts): every method, nested if /
      # loop bodies, +@ref:+ aliases, pk = the verifier call's third arg, kept to
      # constructor params, deduplicated, sorted by (index, scheme).
      def pq_pub_key_params_from_anf(anf, ctor_names)
        out = []
        seen = {}
        Array(anf['methods']).each do |m|
          prop_of = {}
          walk = lambda do |bindings|
            Array(bindings).each do |b|
              v = b['value'] || {}
              case v['kind']
              when 'load_prop'
                prop_of[b['name']] = v['name'] if v['name'].is_a?(String)
              when 'load_const'
                c = v['value']
                if c.is_a?(String) && c.start_with?('@ref:') && prop_of.key?(c[5..])
                  prop_of[b['name']] = prop_of[c[5..]]
                end
              when 'call'
                want = PQ_PUBKEY_BYTES[v['func']]
                prop = prop_of[Array(v['args'])[2]]
                idx = prop && ctor_names.index(prop)
                if want && idx && !seen[[prop, v['func']]]
                  seen[[prop, v['func']]] = true
                  out << { 'index' => idx, 'name' => prop, 'scheme' => v['func'], 'length' => want }
                end
              end
              %w[then else body].each { |k| walk.call(v[k]) if v[k].is_a?(Array) }
            end
          end
          walk.call(m['body'])
        end
        out.sort_by { |e| [e['index'], e['scheme']] }
      end

      # PQ-F1: refuse a constructor arg that feeds a WOTS+ / SLH-DSA verifier's
      # public key directly when it has the wrong length: the compiled verifier
      # splits the key at fixed offsets, so the deployed output would refuse the
      # owner's valid signature forever. The params come from the artifact's
      # +pqPubKeyParams+ (stateless artifacts included); an artifact that
      # predates the field falls back to the same walk over its ANF (stateful
      # only). A hash-committed key cannot be checked. Same message in all seven
      # SDKs.
      def check_pq_pubkey_ctor_args(artifact, args)
        params = artifact.pq_pub_key_params
        if params.nil?
          return unless artifact.anf.is_a?(Hash)

          params = pq_pub_key_params_from_anf(artifact.anf, artifact.abi.constructor_params.map(&:name))
        end
        params.each do |p|
          arg = args[p['index']]
          next unless arg.is_a?(String) && arg.length.even?

          got = arg.length / 2
          next if got == p['length']

          raise InvalidConstructorArgError,
                "RunarContract: constructor arg '#{p['name']}' is the #{p['scheme']} public key and must be " \
                "exactly #{p['length']} bytes, got #{got}. A locking script built from it would refuse every " \
                'valid signature, so the output could never be spent (PQ-F1)'
        end
      end

      # Encode a single method argument as Script push data.
      #
      # @param value [Integer, String, TrueClass, FalseClass]
      # @return [String] hex-encoded push instruction
      def encode_arg(value)
        # EMPTY_SIG (issue #106) -> OP_0: an empty signature push for the failing
        # branch of an OR-CHECKSIG method, so BIP146 NULLFAIL accepts the spend.
        return '00' if SDK.empty_sig?(value)

        case value
        when true    then '51'  # OP_1
        when false   then '00'  # OP_0
        when Integer then State.encode_script_int(value)
        when String  then State.encode_push_data(value)
        # F-0451: nil.to_s is "", so a missing value became an empty push.
        when nil     then raise ArgumentError, 'encode_arg: nil has no script encoding; pass an explicit value'
        else              State.encode_push_data(value.to_s)
        end
      end

      # ---------------------------------------------------------------------------
      # Transaction parsing helpers
      # ---------------------------------------------------------------------------

      # Extract all input outpoints (txid + vout, 36 bytes each) from a raw tx hex.
      #
      # Returns the concatenated outpoints as a hex string, matching the
      # BIP-143 allPrevouts format used by contracts that call extractHashPrevouts.
      #
      # @param tx_hex [String] hex-encoded raw transaction
      # @return [String] hex-encoded concatenation of all (txid LE + vout LE) pairs
      # rubocop:disable Metrics/MethodLength
      def extract_all_prevouts(tx_hex)
        # Positions are in hex chars (2 chars = 1 byte).
        pos = 8 # skip version (4 bytes = 8 hex chars)

        input_count, ic_hex_len = SDK.read_varint_hex(tx_hex, pos)
        pos += ic_hex_len

        prevouts = +''
        input_count.times do
          prevouts << tx_hex[pos, 72] # txid (32 bytes) + vout (4 bytes) = 36 bytes = 72 hex chars
          pos += 72

          script_len, sl_hex_len = SDK.read_varint_hex(tx_hex, pos)
          pos += sl_hex_len + script_len * 2 + 8 # scriptSig + sequence (4 bytes = 8 hex chars)
        end
        prevouts
      end
      # rubocop:enable Metrics/MethodLength

      # ---------------------------------------------------------------------------
      # Stateful unlock builder
      # ---------------------------------------------------------------------------

      # Build the full stateful unlocking script for an input.
      #
      # Called twice per call() invocation (two-pass preimage computation) to
      # ensure the preimage is stable after unlocking script sizes are finalised.
      # Placeholder Sig params are kept as-is so the caller can inject real
      # signatures in finalize_call.
      #
      # Returns [unlock_hex, preimage_hex].
      #
      # rubocop:disable Metrics/AbcSize, Metrics/MethodLength, Metrics/ParameterLists
      def build_stateful_unlock(tx_hex, input_idx, contract_utxo, resolved_args,
                                method_name, method_needs_change, method_needs_new_amount,
                                change_pkh_hex, method_selector_hex, code_sep_idx,
                                change_amount, new_satoshis,
                                prevouts_indices: [], intent_witness_hex: '',
                                method_uses_code_part: nil)
        # Issue #123: build the preimage under the method's declared @sighash mode.
        # N-253: preimage only -- the stateful unlock carries no OP_PUSH_TX signature.
        preimage = SDK.compute_op_push_tx_preimage(
          tx_hex, input_idx, contract_utxo.script, contract_utxo.satoshis, code_sep_idx,
          resolve_sighash_type(method_name)
        )

        # Inject real allPrevouts into any ByteString placeholders.
        effective_args = if prevouts_indices.any?
                           all_prevouts = extract_all_prevouts(tx_hex)
                           args = resolved_args.dup
                           prevouts_indices.each { |idx| args[idx] = all_prevouts }
                           args
                         else
                           resolved_args
                         end

        args_hex = effective_args.map { |a| encode_arg(a) }.join

        change_hex = ''
        if method_needs_change && !change_pkh_hex.empty?
          change_hex = State.encode_change_pkh(change_pkh_hex) + State.encode_script_int(change_amount)
        end

        new_amount_hex = method_needs_new_amount ? State.encode_script_int(new_satoshis) : ''

        # Older artifacts lack uses_code_part — fall back to the legacy rule
        # (codePart iff change). New artifacts carry the authoritative flag
        # (true for terminal var-length-state readers — issue #100).
        uses_code_part = method_uses_code_part.nil? ? method_needs_change : method_uses_code_part

        unlock = build_stateful_prefix('', uses_code_part) +
                 args_hex + change_hex + new_amount_hex +
                 State.encode_push_data(preimage) +
                 intent_witness_hex +
                 method_selector_hex

        [unlock, preimage]
      end

      # Build the trailing intent-intrinsic witness hex for `method`, in ABI
      # order (+_prevOutScript_*+ first, then +_serialisedOutputs+). Raises
      # +WitnessValueMissingError+ for any auto-injected param the caller
      # hasn't supplied via +set_prev_out_script+ / +set_serialised_outputs+.
      def build_intent_witness_hex(method)
        out = String.new
        method.params.each do |p|
          if p.name.start_with?('_prevOutScript_')
            idx_str = p.name.sub('_prevOutScript_', '')
            idx = Integer(idx_str, 10)
            value = @prev_out_scripts[idx]
            if value.nil?
              raise WitnessValueMissingError.new(
                param_name: p.name, method_name: method.name,
                contract_name: @artifact.contract_name
              )
            end
            out << State.encode_push_data(value)
          elsif p.name == '_serialisedOutputs'
            if @serialised_outputs.nil?
              raise WitnessValueMissingError.new(
                param_name: p.name, method_name: method.name,
                contract_name: @artifact.contract_name
              )
            end
            out << State.encode_push_data(@serialised_outputs)
          end
        end
        out
      end
      # rubocop:enable Metrics/AbcSize, Metrics/MethodLength, Metrics/ParameterLists
    end
    # rubocop:enable Naming/AccessorMethodName, Naming/PredicatePrefix
  end
end
