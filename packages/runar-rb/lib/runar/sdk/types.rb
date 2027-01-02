# frozen_string_literal: true

# Runar SDK types for deploying and interacting with compiled contracts on BSV.
#
# These structs model the data exchanged between the SDK, the blockchain
# provider, and the signing layer. They mirror the types defined in the Python
# and Go SDKs so all four language implementations are structurally consistent.

module Runar
  module SDK
    # An unspent transaction output.
    Utxo = Struct.new(:txid, :output_index, :satoshis, :script, keyword_init: true)

    # A transaction input.
    TxInput = Struct.new(:txid, :output_index, :script, :sequence, keyword_init: true) do
      def initialize(txid:, output_index:, script:, sequence: 0xFFFFFFFF)
        super
      end
    end

    # A transaction output.
    TxOutput = Struct.new(:script, :satoshis, keyword_init: true)

    # A parsed Bitcoin transaction (data shape for get_transaction return value).
    #
    # Named TransactionData to distinguish from any lower-level transaction class
    # that may be used in the signing layer.
    TransactionData = Struct.new(:txid, :version, :inputs, :outputs, :locktime, :raw, keyword_init: true) do
      def initialize(txid:, version: 1, inputs: [], outputs: [], locktime: 0, raw: '')
        super
      end
    end

    # Backward-compatibility alias — existing code using Transaction continues to work.
    Transaction = TransactionData

    # A single ABI parameter.
    #
    # +fixed_array+ is populated by +RunarArtifact.from_hash+ when the ABI
    # param represents an expanded +FixedArray<T, N>+ that the compiler's
    # iterative re-grouper collapsed.  Callers can pass a plain array of
    # length N and the SDK flattens it into the underlying positional slots.
    #   fixed_array[:element_type] — element type string (may itself be nested FixedArray)
    #   fixed_array[:length]       — outer dimension N
    #   fixed_array[:synthetic_names] — flat leaf names in declaration order
    ABIParam = Struct.new(:name, :type, :fixed_array, keyword_init: true) do
      def initialize(name:, type:, fixed_array: nil)
        super
      end
    end

    # A contract method descriptor.
    # +sig_hash_type+ (issue #123): the BIP-143 sighash type this method's
    # covenant is built under, from a @sighash directive (e.g. 0x43 for
    # SINGLE|FORKID). nil = default ALL|FORKID (0x41); the SDK falls back to
    # 0x41 so older artifacts keep working.
    ABIMethod = Struct.new(:name, :params, :is_public, :is_terminal, :uses_code_part, :sig_hash_type, keyword_init: true) do
      def initialize(name:, params: [], is_public: true, is_terminal: nil, uses_code_part: nil, sig_hash_type: nil)
        super
      end
    end

    # Contract ABI: constructor params and method descriptors.
    ABI = Struct.new(:constructor_params, :methods, keyword_init: true) do
      def initialize(constructor_params: [], methods: [])
        super
      end
    end

    # A state field in a stateful contract.
    #
    # +fixed_array+ mirrors +ABIParam#fixed_array+ — it is set when the field
    # represents an expanded +FixedArray<T, N>+ so the SDK can flatten/unflatten
    # values across the underlying scalar slots during state (de)serialisation.
    #
    # +index+ is the declaration position among ALL (expanded) properties,
    # initialized ones included: ordering only, not a constructor-argument
    # position. +ctor_param_index+ (F-0182) is the position in
    # +abi.constructor_params+ of the argument that seeds the field at deploy;
    # the compiler sets it exactly when +initial_value+ is absent.
    # +invariant+ (#244): no public method can change the field, so every
    # continuation the contract builds carries the value over. false means "may
    # change, or not known". It says nothing about raw or data outputs.
    StateField = Struct.new(:name, :type, :index, :initial_value, :fixed_array, :ctor_param_index, :invariant,
                            keyword_init: true) do
      def initialize(name:, type:, index:, initial_value: nil, fixed_array: nil, ctor_param_index: nil,
                     invariant: false)
        super
      end
    end

    # Where a constructor placeholder resides in the compiled script.
    # +fixed_value_byte_length+, when set, is the exact number of bytes every
    # deployment pushes at the slot (matches_artifact checks it).
    ConstructorSlot = Struct.new(:param_index, :byte_offset, :fixed_value_byte_length, keyword_init: true)

    # Slot recording a push_codesep_index placeholder in the template script.
    CodeSepIndexSlot = Struct.new(:byte_offset, :code_sep_index, keyword_init: true)

    # N-051 -- a verify_code_part_len length field the SDK fills at deploy time.
    # +byte_offset+ is the TEMPLATE offset of the first of the 4 little-endian
    # length bytes (the byte after the 04 push opcode).
    CodePartLenSlot = Struct.new(:byte_offset, keyword_init: true)

    # Compiled output of a Runar compiler.
    #
    # Use RunarArtifact.from_hash to load from a JSON-parsed Hash, or
    # RunarArtifact.from_json to parse a raw JSON string.
    # Lean 4 proof certificate attached by `runarVerify` / `--verify-lean`.
    LeanCertificate = Struct.new(
      :theorem,
      :deployment,
      :fold,
      :compiler_axioms,
      :native_decide_in_tcb,
      :script_sha256,
      keyword_init: true
    ) do
      def self.from_hash(hash)
        return nil unless hash.is_a?(Hash)

        new(
          theorem:              hash['theorem'],
          deployment:           hash['deployment'],
          fold:                 hash['fold'],
          compiler_axioms:      hash['compilerAxioms'],
          native_decide_in_tcb: hash['nativeDecideInTCB'],
          script_sha256:        hash['scriptSha256']
        )
      end
    end

    class RunarArtifact
      attr_reader :version, :compiler_version, :contract_name, :parent_class, :abi,
                  :script, :asm, :state_fields, :constructor_slots,
                  :code_sep_index_slots, :code_part_len_slots,
                  :build_timestamp, :code_separator_index, :code_separator_indices,
                  :anf, :unsound_primitives, :pq_pub_key_params, :script_code_params,
                  :script_code_paths, :lean_certificate

      def initialize(
        version: '',
        compiler_version: '',
        contract_name: '',
        # Base class the source contract extends. Authoritative stateful signal
        # for the issue-#42/#44 terminal sighash subscript trim: a
        # StatefulSmartContract with zero mutable fields still needs the trim
        # even though state_fields is empty. Older artifacts leave it empty.
        parent_class: '',
        abi: ABI.new,
        script: '',
        asm: '',
        state_fields: [],
        constructor_slots: [],
        code_sep_index_slots: [],
        code_part_len_slots: [],
        build_timestamp: '',
        code_separator_index: nil,
        code_separator_indices: nil,
        anf: nil,
        # Builtins this script reaches that the compiler does not claim are
        # sound (R-062). Empty for every ordinary contract.
        unsound_primitives: [],
        # PQ-F1: constructor params passed directly as a post-quantum verifier's
        # public key ({'index','name','scheme','length'} hashes). nil when the
        # artifact predates the field (the SDK then walks +anf+ instead).
        pq_pub_key_params: nil,
        # F-0204: which part of the locking script each Sig and SigHashPreimage
        # param is checked against ({'method','param','separator'} hashes).
        # separator is the position in code_separator_indices of the last
        # OP_CODESEPARATOR executed before the check, -1 = none (the whole
        # script), -2 = more than one part (no single digest covers the param).
        # nil when the artifact predates the field (call and prepare_call then
        # infer it as before).
        script_code_params: nil,
        # F-0204: for a method whose Sig params cover different parts, the Sig
        # params that one path checks together ({'method','params'} hashes; no
        # params: not known).
        script_code_paths: nil,
        lean_certificate: nil
      )
        @version                = version
        @compiler_version       = compiler_version
        @contract_name          = contract_name
        @parent_class           = parent_class
        @abi                    = abi
        @script                 = script
        @asm                    = asm
        @state_fields           = state_fields
        @constructor_slots      = constructor_slots
        @code_sep_index_slots   = code_sep_index_slots
        @code_part_len_slots    = Array(code_part_len_slots)
        @build_timestamp        = build_timestamp
        @code_separator_index   = code_separator_index
        @code_separator_indices = code_separator_indices
        @anf                    = anf
        @unsound_primitives     = Array(unsound_primitives)
        @pq_pub_key_params      = pq_pub_key_params
        @script_code_params     = script_code_params
        @script_code_paths      = script_code_paths
        @lean_certificate       = lean_certificate
      end

      # Parse a camelCase FixedArray metadata hash into SDK-native shape.
      #
      # The compiler emits +{"elementType" => ..., "length" => N, "syntheticNames" => [...]}+
      # under +fixedArray+.  We flatten to symbol keys so the SDK can read
      # +fa[:length]+ without guessing the casing.
      def self._parse_fixed_array(raw)
        return nil if raw.nil?

        {
          element_type: raw['elementType'] || raw[:element_type],
          length: raw['length'] || raw[:length],
          synthetic_names: Array(raw['syntheticNames'] || raw[:synthetic_names])
        }
      end

      # Load an artifact from a JSON-parsed Hash (keys may be camelCase strings).
      def self.from_hash(hash)
        abi_raw = hash.fetch('abi', {})

        ctor_params = Array(abi_raw.dig('constructor', 'params')).map do |p|
          ABIParam.new(
            name: p['name'],
            type: p['type'],
            fixed_array: _parse_fixed_array(p['fixedArray'])
          )
        end

        methods = Array(abi_raw['methods']).map do |m|
          params = Array(m['params']).map do |p|
            ABIParam.new(
              name: p['name'],
              type: p['type'],
              fixed_array: _parse_fixed_array(p['fixedArray'])
            )
          end
          ABIMethod.new(
            name: m['name'],
            params: params,
            is_public: m.fetch('isPublic', true),
            is_terminal: m['isTerminal'],
            uses_code_part: m['usesCodePart'],
            sig_hash_type: m['sigHashType']
          )
        end

        state_fields = Array(hash['stateFields']).map do |sf|
          StateField.new(
            name: sf['name'],
            type: sf['type'],
            index: sf['index'],
            initial_value: sf['initialValue'],
            fixed_array: _parse_fixed_array(sf['fixedArray']),
            ctor_param_index: sf['ctorParamIndex'],
            invariant: sf['invariant'] == true
          )
        end

        constructor_slots = Array(hash['constructorSlots']).map do |cs|
          ConstructorSlot.new(param_index: cs['paramIndex'], byte_offset: cs['byteOffset'],
                              fixed_value_byte_length: cs['fixedValueByteLength'])
        end

        code_sep_index_slots = Array(hash['codeSepIndexSlots']).map do |cs|
          CodeSepIndexSlot.new(byte_offset: cs['byteOffset'], code_sep_index: cs['codeSepIndex'])
        end

        code_part_len_slots = Array(hash['codePartLenSlots']).map do |cs|
          CodePartLenSlot.new(byte_offset: cs['byteOffset'])
        end

        new(
          version:                hash.fetch('version', ''),
          compiler_version:       hash.fetch('compilerVersion', ''),
          contract_name:          hash.fetch('contractName', ''),
          parent_class:           hash.fetch('parentClass', ''),
          abi:                    ABI.new(constructor_params: ctor_params, methods: methods),
          script:                 hash.fetch('script', ''),
          asm:                    hash.fetch('asm', ''),
          state_fields:           state_fields,
          constructor_slots:      constructor_slots,
          code_sep_index_slots:   code_sep_index_slots,
          code_part_len_slots:    code_part_len_slots,
          build_timestamp:        hash.fetch('buildTimestamp', ''),
          code_separator_index:   hash['codeSeparatorIndex'],
          code_separator_indices: hash['codeSeparatorIndices'],
          anf:                    hash['anf'],
          unsound_primitives:     Array(hash['unsoundPrimitives']),
          pq_pub_key_params:      hash['pqPubKeyParams']&.map(&:dup),
          script_code_params:     hash['scriptCodeParams']&.map(&:dup),
          script_code_paths:      hash['scriptCodePaths']&.map(&:dup),
          lean_certificate:       LeanCertificate.from_hash(hash['leanCertificate'])
        )
      end

      # Load an artifact from a raw JSON string.
      def self.from_json(json_string)
        require 'json'
        from_hash(JSON.parse(json_string))
      end
    end

    # Options for deploying a contract.
    DeployOptions = Struct.new(:satoshis, :change_address, :funding_signer, :acknowledge_unsound,
                               keyword_init: true) do
      def initialize(satoshis: 10_000, change_address: '', funding_signer: nil,
                     acknowledge_unsound: [])
        # funding_signer (#134): the signer whose coins fund the deploy. The SDK
        # looks up the funding UTXOs at this signer's address and signs those
        # inputs with it. change_address is then required: the SDK does not guess
        # who gets the change (F-0072). nil → the connected signer.
        super
      end
    end

    # Specification for a single contract continuation output (multi-output methods).
    OutputSpec = Struct.new(:satoshis, :state, keyword_init: true)

    # Specification for an exact output in a terminal method call.
    #
    # Terminal methods verify output structure on-chain via extractOutputHash().
    # The transaction is built with only the contract UTXO as input and no
    # change output — the fee comes from the contract balance.
    TerminalOutput = Struct.new(:script_hex, :satoshis, keyword_init: true)

    # Options for calling a contract method.
    #
    # The +outputs+ field supports multi-output patterns (e.g., token splits).
    # The +terminal_outputs+ field is used when a method verifies an exact
    # output set on-chain — the transaction is built with no change output
    # and no funding inputs beyond the contract UTXO.
    CallOptions = Struct.new(
      :satoshis,
      :change_address,
      :change_pub_key,
      :new_state,
      :outputs,
      :additional_contract_inputs,
      :additional_contract_input_args,
      :terminal_outputs,
      :funding_utxos,
      :data_outputs,
      :locktime,
      :sequence,
      :max_funding_inputs,
      :funding_signer,
      :fee_utxo,
      :allow_high_fee,
      keyword_init: true
    ) do
      def initialize(
        satoshis: 0,
        change_address: '',
        change_pub_key: '',
        new_state: nil,
        outputs: nil,
        additional_contract_inputs: nil,
        additional_contract_input_args: nil,
        terminal_outputs: nil,
        funding_utxos: nil,
        data_outputs: nil,
        # Override the call tx's nLockTime field. nil → SDK uses 0 (legacy
        # behavior). Set for contracts that assert
        # extractLocktime(preimage) >= deadline (e.g. auction close/claim).
        locktime: nil,
        # Override the nSequence written onto EVERY input of the call tx (#131).
        # Defaults are zero-config: when +locktime+ is set and non-zero,
        # sequence defaults to 0xfffffffe (non-final, so consensus actually
        # enforces nLockTime); otherwise it stays 0xffffffff (final, legacy).
        # Set explicitly only for RBF or custom relative-locktime scenarios.
        sequence: nil,
        # Cap the number of P2PKH funding inputs added to a non-terminal call
        # tx (#133). Funding is chosen by smallest-sufficient, largest-first
        # selection (the same select_utxos strategy deploy uses). If covering
        # outputs + fee would need more inputs than this, the call raises rather
        # than silently sweeping the wallet. nil → no cap.
        max_funding_inputs: nil,
        # The signer whose coins fund the call (#134). The SDK looks up the
        # funding UTXOs at this signer's address and signs those inputs (and
        # fee_utxo) with it. change_address is then required, unless
        # terminal_outputs is set: that call has no change output (F-0072). The
        # covenant of a stateful method pays the change to that address too, so
        # change_pub_key is not needed. The method's own Sig args are still
        # signed by the connected signer. nil → the connected signer.
        funding_signer: nil,
        # A single plain P2PKH UTXO added to a terminal call tx purely to pay
        # the miner fee (#118). A true terminal method pays out the full
        # contract balance, so fee would be 0 and ARC rejects; the covenant
        # asserts its exact output set, so no change output can absorb a fee.
        # The fee input is added BEFORE the OP_PUSH_TX preimage is computed (so
        # hashPrevouts covers it) and consumed entirely as fee -- no change
        # output. Signed with funding_signer || signer. nil → no fee input.
        fee_utxo: nil,
        # F-0071: a call with terminal_outputs has no change output, so all
        # input value above the outputs is miner fee. The call is refused when
        # that fee is above max(50,000 sats, 10 * the fee estimate at the
        # provider's rate, or at 100 sat/KB if that is higher). Set this to pay
        # such a fee on purpose.
        allow_high_fee: false
      )
        super
      end
    end

    # Result of +prepare_call+ — contains everything needed for external signing
    # and subsequent +finalize_call+.
    #
    # Public fields (+sighash+, +preimage+, +tx_hex+, +sig_indices+) are for
    # external signer coordination.  All other fields are internal state
    # consumed by +finalize_call+.
    #
    # N-213: there is deliberately NO +op_push_tx_sig+ field. Post-BUG-100 the
    # OP_PUSH_TX signature is derived ON-CHAIN from +preimage+ —
    # +build_stateful_prefix+'s signature parameter is accepted for call-site
    # compatibility but ignored (see its leading <tt>_ = op_sig_hex</tt>
    # discard), so there was nothing for an external signer to produce or push
    # here. Mirrors F-369's TS fix.
    PreparedCall = Struct.new(
      # Public — callers use these to coordinate external signing.
      :sighash,             # 64-char hex — BIP-143 hash external signers sign
      :preimage,            # hex — full BIP-143 preimage
      :tx_hex,              # hex — built TX (P2PKH funding signed, primary input uses placeholder sigs)
      :sig_indices,         # Array<Integer> — user-visible arg positions needing external Sig values

      # Internal — consumed by finalize_call.
      :method_name,
      :resolved_args,
      :method_selector_hex,
      :is_stateful,
      # True when the contract extends StatefulSmartContract (from artifact
      # parent_class), independent of mutable state fields. Gates the
      # issue-#42/#44 terminal sighash subscript trim.
      :parent_stateful,
      :is_terminal,
      :needs_op_push_tx,
      :method_needs_change,
      :method_uses_code_part,
      :change_pkh_hex,
      :change_amount,
      :method_needs_new_amount,
      :new_amount,
      :preimage_index,
      :contract_utxo,
      :new_locking_script,
      :new_satoshis,
      :has_multi_output,
      :contract_outputs,
      :code_sep_idx,
      # Like code_sep_idx, for the script part the user Sigs cover (-1 = the
      # whole script).
      :sig_sep_idx,
      # Pre-resolved intent-intrinsic witness hex (PUSHDATA-encoded
      # `_prevOutScript_*` followed by `_serialisedOutputs`, ABI order).
      # Empty when the method has no auto-injected intent params.
      :intent_witness_hex,
      # The local state before prepare_call advanced it (restored when
      # finalize_call fails) and the post-call state it advanced to (re-applied
      # when a retried finalize_call of the same PreparedCall succeeds).
      :state_before,
      :state_after,
      keyword_init: true
    ) do
      # rubocop:disable Metrics/ParameterLists
      def initialize(
        sighash: '',
        preimage: '',
        tx_hex: '',
        sig_indices: [],
        method_name: '',
        resolved_args: [],
        method_selector_hex: '',
        is_stateful: false,
        parent_stateful: false,
        is_terminal: false,
        needs_op_push_tx: false,
        method_needs_change: false,
        method_uses_code_part: false,
        change_pkh_hex: '',
        change_amount: 0,
        method_needs_new_amount: false,
        new_amount: 0,
        preimage_index: -1,
        intent_witness_hex: '',
        contract_utxo: nil,
        new_locking_script: '',
        new_satoshis: 0,
        has_multi_output: false,
        contract_outputs: [],
        code_sep_idx: -1,
        sig_sep_idx: -1,
        state_before: nil,
        state_after: nil
      )
        super
      end
      # rubocop:enable Metrics/ParameterLists
    end
  end
end
