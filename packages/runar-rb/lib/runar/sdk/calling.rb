# frozen_string_literal: true

# Transaction construction for contract method invocation.
#
# All public methods live at module level under Runar::SDK so they can be
# called as Runar::SDK.build_call_transaction(...) etc.

module Runar
  module SDK
    module_function

    # The nVersion a call to +method_name+ needs. A method with +bindingVariant+
    # "all" derives a signature that nodes accept only above version 1 (F-0901);
    # every other spend stays at version 1.
    def call_tx_version(artifact, method_name)
      method = artifact.abi.methods.find { |m| m.is_public && m.name == method_name }
      method&.binding_variant == 'all' ? 2 : 1
    end

    # Build a raw (partially-signed) transaction that spends a contract UTXO.
    #
    # Input 0 is the contract's current UTXO, carrying the provided
    # +unlocking_script+ (which may be empty when building before signing).
    # Additional contract inputs from +options[:additional_contract_inputs]+ are
    # appended next, each with their own unlocking script.  P2PKH funding inputs
    # from +additional_utxos+ follow with empty scriptSigs.
    #
    # Output 0 is the new contract continuation output.  When
    # +options[:contract_outputs]+ is present it replaces the single
    # continuation output with multiple outputs (token-split pattern).  A P2PKH
    # change output is appended when the remaining balance is positive.
    #
    # @param current_utxo [Utxo] the contract UTXO being spent
    # @param unlocking_script [String] hex-encoded scriptSig for input 0 (may be empty)
    # @param new_locking_script [String] hex-encoded locking script for the continuation output
    # @param new_satoshis [Integer] satoshis for the continuation output (0 = carry forward)
    # @param change_address [String] Base58Check address or 40-char hex pubkey hash for change
    # @param change_script [String] pre-built change script hex (overrides +change_address+)
    # @param additional_utxos [Array<Utxo>, nil] P2PKH UTXOs used to fund fees
    # @param fee_rate [Integer] satoshis per kilobyte (0 is valid, negative raises)
    # @param options [Hash, nil] optional extensions:
    #   - +:contract_outputs+ [Array<Hash>] each +{script:, satoshis:}+ for multi-output
    #   - +:additional_contract_inputs+ [Array<Hash>] each +{utxo:, unlocking_script:}+
    #   - +:data_outputs+ [Array<Hash>] data outputs declared via
    #     +this.addDataOutput(...)+ in the method body. Each +{script:, satoshis:}+.
    #     Emitted between the contract (state) outputs and the change output, in
    #     declaration order — matching the compile-time continuation-hash layout.
    #   - +:locktime+ [Integer, nil] override the call tx's nLockTime. nil →
    #     defaults to 0 (legacy). Set for contracts that assert
    #     +extractLocktime(preimage) >= deadline+ (e.g. auction close/claim).
    #   - +:version+ [Integer, nil] nVersion of the call tx, from
    #     +call_tx_version+. nil → 1.
    # @return [Array(String, Integer, Integer)] [tx_hex, input_count, change_amount]
    def build_call_transaction(
      current_utxo,
      unlocking_script,
      new_locking_script,
      new_satoshis,
      change_address,
      change_script = '',
      additional_utxos = nil,
      fee_rate: 100,
      options: nil
    )
      opts                   = options || {}
      extra_contract_inputs  = opts[:additional_contract_inputs] || []
      data_outputs           = opts[:data_outputs] || []
      additional             = additional_utxos || []

      # Sequence (#131): an all-0xffffffff input set makes nLockTime a
      # consensus no-op. When a non-zero locktime is set, default every input
      # to 0xfffffffe (non-final) so the locktime is actually enforced.
      # Explicit options[:sequence] always wins.
      input_sequence = resolve_input_sequence(opts[:locktime], opts[:sequence])

      all_utxos = [current_utxo] + extra_contract_inputs.map { |ci| ci[:utxo] } + additional
      total_input = all_utxos.sum(&:satoshis)

      # Resolve contract outputs — multi-output takes priority over single.
      resolved_outputs =
        if opts[:contract_outputs] && !opts[:contract_outputs].empty?
          opts[:contract_outputs]
        elsif !new_locking_script.empty?
          sats = new_satoshis.positive? ? new_satoshis : current_utxo.satoshis
          [{ script: new_locking_script, satoshis: sats }]
        else
          []
        end

      contract_output_sats =
        resolved_outputs.sum { |co| co[:satoshis] } +
        data_outputs.sum { |do_| do_[:satoshis] }

      # Estimate transaction size for fee calculation.
      #
      # Input 0: prevTxid(32) + prevIndex(4) + scriptSig varint + scriptSig + sequence(4)
      unlock_byte_len = unlocking_script.length / 2
      input0_size = 32 + 4 + varint_byte_size(unlock_byte_len) + unlock_byte_len + 4

      extra_inputs_size = extra_contract_inputs.sum do |ci|
        ci_len = ci[:unlocking_script].length / 2
        32 + 4 + varint_byte_size(ci_len) + ci_len + 4
      end

      # P2PKH funding inputs are unsigned at construction time (~148 bytes each).
      additional_inputs_size = additional.length * P2PKH_INPUT_SIZE

      inputs_size = input0_size + extra_inputs_size + additional_inputs_size

      outputs_size = resolved_outputs.sum do |co|
        s_len = co[:script].length / 2
        8 + varint_byte_size(s_len) + s_len
      end
      outputs_size += data_outputs.sum do |do_|
        s_len = do_[:script].length / 2
        8 + varint_byte_size(s_len) + s_len
      end

      # Include change output in size estimate only when a recipient is specified.
      has_change_recipient = !change_address.to_s.empty? || !change_script.to_s.empty?
      outputs_size += P2PKH_OUTPUT_SIZE if has_change_recipient

      estimated_size = TX_OVERHEAD + inputs_size + outputs_size
      fee            = fee_for_size(estimated_size, fee_rate)
      change         = total_input - contract_output_sats - fee

      # Fail closed only when the inputs cannot cover the (non-change) contract
      # + data outputs — the tx would spend more than it takes in and can never
      # confirm (finding C3). Do NOT raise merely because change < 0: an
      # exact-cover continuation (issue #116) keeps the full input value and
      # adds no funding, so change == -fee (negative) even though the zero-fee
      # tx is valid and the covenant accepts a no-change spend.
      # contract_output_sats already includes data outputs; the change output
      # is still omitted below whenever change is not positive.
      if total_input < contract_output_sats
        raise ArgumentError,
              "build_call_transaction: insufficient funds. " \
              "Need #{contract_output_sats + fee} sats, have #{total_input}"
      end

      # Build raw transaction bytes as a hex string.
      tx = +''

      # Version
      tx << to_le32(opts[:version] || 1)

      # Input count
      tx << encode_varint(all_utxos.length)

      # Input 0: contract UTXO with (possibly empty) unlocking script.
      tx << reverse_hex(current_utxo.txid)
      tx << to_le32(current_utxo.output_index)
      tx << encode_varint(unlock_byte_len)
      tx << unlocking_script
      tx << to_le32(input_sequence)

      # Additional contract inputs with their own unlocking scripts.
      extra_contract_inputs.each do |ci|
        ci_utxo   = ci[:utxo]
        ci_script = ci[:unlocking_script]
        tx << reverse_hex(ci_utxo.txid)
        tx << to_le32(ci_utxo.output_index)
        tx << encode_varint(ci_script.length / 2)
        tx << ci_script
        tx << to_le32(input_sequence)
      end

      # P2PKH funding inputs — unsigned, empty scriptSig.
      additional.each do |utxo|
        tx << reverse_hex(utxo.txid)
        tx << to_le32(utxo.output_index)
        tx << '00'
        tx << to_le32(input_sequence)
      end

      # Output count
      has_change = change.positive? && has_change_recipient
      output_count = resolved_outputs.length + data_outputs.length + (has_change ? 1 : 0)
      tx << encode_varint(output_count)

      # Contract continuation outputs.
      resolved_outputs.each do |co|
        s = co[:script]
        tx << to_le64(co[:satoshis])
        tx << encode_varint(s.length / 2)
        tx << s
      end

      # Data outputs (from this.addDataOutput in method body). Emitted after
      # state outputs and before change to match the continuation hash.
      data_outputs.each do |do_|
        s = do_[:script]
        tx << to_le64(do_[:satoshis])
        tx << encode_varint(s.length / 2)
        tx << s
      end

      # Change output.
      if has_change
        actual_change_script = change_script.to_s.empty? ? build_p2pkh_script(change_address) : change_script
        tx << to_le64(change)
        tx << encode_varint(actual_change_script.length / 2)
        tx << actual_change_script
      end

      # Locktime: default 0 (legacy); overridable via options[:locktime] for
      # contracts asserting extractLocktime(preimage) >= deadline.
      tx << to_le32(opts[:locktime] || 0)

      [tx, all_utxos.length, has_change ? change : 0]
    end

    # Resolve the nSequence for a call tx's inputs (#131).
    #
    # An all-0xffffffff input set makes nLockTime a consensus no-op, so a
    # locktime-gated method would be script-enforced (via extractLocktime) yet
    # NOT consensus-enforced. When a non-zero locktime is set we therefore
    # default every input to 0xfffffffe (non-final, enforceable). Explicit
    # +sequence+ always wins; with no/zero locktime we keep the legacy
    # 0xffffffff. Shared by the non-terminal and terminal call-tx build sites
    # so both stay byte-consistent.
    #
    # @param locktime [Integer, nil]
    # @param sequence [Integer, nil]
    # @return [Integer]
    def resolve_input_sequence(locktime, sequence)
      return sequence unless sequence.nil?
      return 0xfffffffe if !locktime.nil? && locktime != 0

      0xffffffff
    end

    # Replace the scriptSig of a specific input within a raw transaction.
    #
    # Parses the hex-encoded transaction, locates the scriptSig at
    # +input_index+, substitutes it with +unlock_script+, and returns the
    # modified transaction as hex.  All other fields remain unchanged.
    #
    # @param tx_hex [String] hex-encoded raw transaction
    # @param input_index [Integer] zero-based index of the input to update
    # @param unlock_script [String] hex-encoded replacement scriptSig
    # @return [String] modified transaction hex
    # @raise [ArgumentError] when +input_index+ is out of range
    def insert_unlocking_script(tx_hex, input_index, unlock_script)
      pos = 0

      # Skip version (4 bytes = 8 hex chars).
      pos += 8

      # Read input count varint.
      input_count, ic_hex_len = read_varint_hex(tx_hex, pos)
      pos += ic_hex_len

      if input_index >= input_count
        raise ArgumentError,
              "insert_unlocking_script: input index #{input_index} out of range " \
              "(#{input_count} inputs)"
      end

      input_count.times do |i|
        # prevTxid (32 bytes = 64 hex chars) + prevOutputIndex (4 bytes = 8 hex chars)
        pos += 64 + 8

        # Read scriptSig length varint.
        script_len, sl_hex_len = read_varint_hex(tx_hex, pos)

        if i == input_index
          new_byte_len = unlock_script.length / 2
          new_varint   = encode_varint(new_byte_len)
          before       = tx_hex[0, pos]
          after        = tx_hex[pos + sl_hex_len + script_len * 2..]
          return "#{before}#{new_varint}#{unlock_script}#{after}"
        end

        # Skip scriptSig bytes + sequence (4 bytes = 8 hex chars).
        pos += sl_hex_len + script_len * 2 + 8
      end

      raise ArgumentError,
            "insert_unlocking_script: input index #{input_index} out of range"
    end

    # Estimate the fee for a method call transaction.
    #
    # @param locking_script_byte_len  [Integer] byte length of the contract locking script
    # @param unlocking_script_byte_len [Integer] byte length of the unlocking script
    # @param num_funding_inputs       [Integer] number of P2PKH funding inputs
    # @param fee_rate                 [Integer] satoshis per kilobyte (default: 100)
    # @return [Integer] estimated fee in satoshis
    def estimate_call_fee(locking_script_byte_len, unlocking_script_byte_len, num_funding_inputs, fee_rate = 100)
      contract_input_size = 32 + 4 + varint_byte_size(unlocking_script_byte_len) + unlocking_script_byte_len + 4
      funding_inputs_size = num_funding_inputs * P2PKH_INPUT_SIZE
      contract_output_size = 8 + varint_byte_size(locking_script_byte_len) + locking_script_byte_len
      change_output_size = P2PKH_OUTPUT_SIZE
      tx_size = TX_OVERHEAD + contract_input_size + funding_inputs_size + contract_output_size + change_output_size
      fee_for_size(tx_size, fee_rate)
    end

    # What a terminal call may always burn as fee (F-0071).
    TERMINAL_FEE_FLOOR_SATS = 50_000
    # Above the floor, a terminal call may pay this many times the estimated fee (F-0071).
    TERMINAL_FEE_MULTIPLE = 10

    # The highest fee a terminal call with +terminal_outputs+ may pay without
    # +CallOptions#allow_high_fee+ (F-0071). Identical in all seven SDKs:
    #
    #   max(50_000, 10 * ceil(tx_size_bytes * max(fee_rate, 100) / 1000))
    #
    # The estimate is the one the builders use (size times sat/KB). A provider
    # rate below the 100 sat/KB default does not lower the bound, so a caller who
    # pays the default rate for a large script is never refused.
    #
    # @return [Integer] satoshis
    def terminal_fee_bound(tx_size_bytes, fee_rate)
      estimate = [fee_for_size(tx_size_bytes, fee_rate), fee_for_size(tx_size_bytes, 100)].max
      [TERMINAL_FEE_FLOOR_SATS, TERMINAL_FEE_MULTIPLE * estimate].max
    end

    # ---------------------------------------------------------------------------
    # Private helper
    # ---------------------------------------------------------------------------

    # Read a Bitcoin-style varint from a hex string at position +pos+.
    #
    # @param hex_str [String] hex-encoded data
    # @param pos [Integer] character offset (not byte offset)
    # @return [Array(Integer, Integer)] [value, hex_chars_consumed]
    def read_varint_hex(hex_str, pos)
      first = hex_str[pos, 2].to_i(16)

      case first
      when 0...0xFD
        [first, 2]
      when 0xFD
        lo = hex_str[pos + 2, 2].to_i(16)
        hi = hex_str[pos + 4, 2].to_i(16)
        [lo | (hi << 8), 6]
      when 0xFE
        value = [hex_str[pos + 2, 8]].pack('H*').unpack1('V')
        [value, 10]
      else # 0xFF
        value = [hex_str[pos + 2, 16]].pack('H*').unpack1('Q<')
        [value, 18]
      end
    end
  end
end
