# frozen_string_literal: true

require 'digest'
require 'json'
require 'uri'

# BRC-100 Wallet integration for the Runar Ruby SDK.
#
# Provides a WalletClient abstraction, a WalletProvider (Provider backed by
# a BRC-100 wallet), and a WalletSigner (Signer backed by a BRC-100 wallet).
#
# WalletClient is the abstract base class that wraps the four wallet
# operations required by the BRC-100 standard:
#   - get_public_key   — derive a public key from protocol + key IDs
#   - create_signature — sign a pre-hashed digest
#   - create_action    — create and broadcast a wallet-funded transaction
#   - list_outputs     — enumerate UTXOs in a basket
#
# WalletProvider adapts a WalletClient into the Runar SDK Provider interface
# so existing RunarContract deploy/call flows work seamlessly.
#
# WalletSigner adapts a WalletClient into the Runar SDK Signer interface,
# computing the BIP-143 sighash locally and delegating signing to the wallet.

require 'digest'
require_relative 'types'
require_relative 'provider'
require_relative 'gorillapool_provider'
require_relative 'signer'
require_relative 'deployment'
require_relative 'bip143'
require_relative 'oppushtx'
require_relative 'state'

module Runar
  module SDK
    # Abstract BRC-100 wallet client.
    #
    # Subclasses must implement all four methods. In practice, the concrete
    # implementation talks to a BRC-100 compatible wallet (e.g. via HTTP,
    # browser extension bridge, or in-process SDK).
    #
    # @example
    #   class MyAppWallet < Runar::SDK::WalletClient
    #     def get_public_key(protocol_id:, key_id:)
    #       # call real wallet ...
    #     end
    #     # ...
    #   end
    class WalletClient
      # Derive a compressed public key for the given protocol + key pair.
      #
      # @param protocol_id [Array] BRC-100 protocol ID tuple, e.g. [2, 'my app']
      # @param key_id      [String] key derivation identifier, e.g. '1'
      # @return [String] hex-encoded compressed public key (66 hex chars)
      def get_public_key(protocol_id:, key_id:)
        raise NotImplementedError, "#{self.class}#get_public_key is not implemented"
      end

      # Sign a pre-hashed digest with the wallet's derived key.
      #
      # The wallet signs the hash directly (no additional hashing).
      #
      # @param hash_to_sign [String] hex-encoded hash to sign directly
      # @param protocol_id  [Array]  BRC-100 protocol ID tuple
      # @param key_id       [String] key derivation identifier
      # @return [String] DER-encoded signature as hex
      def create_signature(hash_to_sign:, protocol_id:, key_id:)
        raise NotImplementedError, "#{self.class}#create_signature is not implemented"
      end

      # Create a wallet-funded transaction with the specified outputs.
      #
      # The wallet selects inputs, computes the fee, signs, and broadcasts
      # the transaction internally.
      #
      # @param description [String] human-readable action description
      # @param outputs     [Array<Hash>] output specifications, each with
      #   :locking_script (hex), :satoshis (Integer), and optional
      #   :output_description (String), :basket (String), :tags (Array<String>)
      # @return [Hash] result with :txid (String) and optional :raw_tx (String)
      def create_action(description:, outputs:)
        raise NotImplementedError, "#{self.class}#create_action is not implemented"
      end

      # List spendable outputs in a wallet basket.
      #
      # @param basket [String] basket name
      # @param tags   [Array<String>] filter tags (default: [])
      # @param limit  [Integer] maximum number of outputs to return (default: 100)
      # @return [Array<Hash>] output records, each with :outpoint (String "txid.vout"),
      #   :satoshis (Integer), :locking_script (String hex), :spendable (Boolean)
      def list_outputs(basket:, tags: [], limit: 100)
        raise NotImplementedError, "#{self.class}#list_outputs is not implemented"
      end
    end

    # BRC-100 wallet-backed Provider.
    #
    # Adapts a WalletClient into the Runar SDK Provider interface. UTXOs are
    # fetched from the wallet's basket via +list_outputs+. Broadcast is
    # handled by the wallet's +create_action+ or by submitting raw hex to
    # BSV Broadcaster (or to an ARC endpoint, when +arc_url+ is given).
    #
    # @example
    #   wallet  = MyAppWallet.new
    #   signer  = Runar::SDK::WalletSigner.new(wallet: wallet, protocol_id: [2, 'app'], key_id: '1')
    #   provider = Runar::SDK::WalletProvider.new(
    #     wallet: wallet, signer: signer, basket: 'my-app'
    #   )
    #   contract.connect(provider, signer)
    class WalletProvider < Provider
      # GorillaPool's MAINNET ARC endpoint. No longer the default; pass it as
      # +arc_url+ to keep broadcasting there.
      MAINNET_ARC_URL = 'https://arc.gorillapool.io'

      # The default broadcasters: the BSV Association's public BSV Broadcaster
      # endpoints (called Arcade before 0.19.0, hence the hostnames). One per
      # network, so the default always matches +network+ — see R-179. BSV
      # Broadcaster submits at POST /tx, not ARC's POST /v1/tx.
      BSV_BROADCASTER_URLS = {
        'mainnet' => 'https://arcade-us-1.bsvblockchain.tech',
        'testnet' => 'https://arcade-v2-testnet-us-1.bsvblockchain.tech'
      }.freeze

      DEFAULT_FEE_RATE = 100

      attr_reader :wallet, :basket

      # @param wallet       [WalletClient]   BRC-100 wallet instance
      # @param signer       [Signer]         signer derived from the same wallet
      # @param basket       [String]         wallet basket name for UTXO management
      # @param funding_tag  [String]         tag for funding UTXOs (default: 'funding')
      # @param arc_url      [String, nil]    ARC endpoint (default: BSV Broadcaster for network)
      # @param network      [String]         'mainnet' or 'testnet' (default: 'mainnet')
      # @param fee_rate     [Integer]        satoshis per kilobyte (default: 100)
      def initialize(wallet:, signer:, basket:, funding_tag: 'funding',
                     arc_url: nil, overlay_url: nil,
                     network: 'mainnet', fee_rate: DEFAULT_FEE_RATE)
        @wallet      = wallet
        @signer      = signer
        @basket      = basket
        @funding_tag = funding_tag
        # R-179: arc_url and network used to be defaulted independently, so a
        # provider configured for testnet reported get_network == 'testnet' and
        # broadcast every transaction to the MAINNET ARC. The default is now
        # derived from the network; an explicit arc_url is the caller's choice
        # and is used as given. A network with no default is refused.
        @arc_url = arc_url
        @broadcast_url =
          if arc_url
            "#{arc_url}/v1/tx"
          elsif BSV_BROADCASTER_URLS.key?(network)
            "#{BSV_BROADCASTER_URLS[network]}/tx"
          else
            raise ArgumentError,
                  "WalletProvider: no default broadcaster for network #{network.inspect}. " \
                  'Pass arc_url explicitly.'
          end
        @overlay_url = overlay_url
        @network     = network
        @fee_rate    = fee_rate
        @tx_cache    = {}
      end

      # Cache a raw transaction hex by its txid.
      #
      # @param txid    [String]
      # @param raw_hex [String]
      def cache_tx(txid, raw_hex)
        @tx_cache[txid] = raw_hex
      end

      # -- Provider interface ---------------------------------------------------

      def get_transaction(txid)
        raw = @tx_cache[txid]
        raise "WalletProvider: transaction #{txid} not found in cache" unless raw

        # F-0081: this used to return TransactionData.new(txid:, version: 1, raw:)
        # without parsing the hex, so every tx had no inputs and no outputs.
        # Decode it as the other Ruby providers do, and refuse hex that is not
        # a whole transaction (matches TS WalletProvider.getTransaction).
        unless raw.is_a?(String) && raw.match?(/\A(?:[0-9a-fA-F]{2})+\z/)
          raise "WalletProvider: cached hex for #{txid} is not an even-length hex string"
        end

        # F-0150: the cache is keyed by whatever txid the writer chose (an
        # overlay answer, a wallet's create_action result, a caller's cache_tx).
        # Refuse bytes that are not the requested transaction, so from_txid
        # never adopts another transaction's outputs.
        body_txid = WalletProvider.verify_raw_tx_txid(txid, raw)

        begin
          GorillaPoolProvider.decode_raw_tx(body_txid, [raw].pack('H*'))
        rescue StandardError => e
          raise "WalletProvider: cached hex for #{txid} did not parse as a transaction: #{e.message}"
        end
      end

      def get_raw_transaction(txid)
        if @tx_cache.key?(txid)
          # F-0150: the cache can be filled by a path that did not verify, so a
          # hit is checked too.
          WalletProvider.verify_raw_tx_txid(txid, @tx_cache[txid])
          return @tx_cache[txid]
        end

        # Try overlay service if configured
        if @overlay_url
          raw = nil
          begin
            require 'net/http'
            uri = URI("#{@overlay_url}/api/tx/#{txid}/hex")
            resp = Net::HTTP.get_response(uri)
            raw = resp.body.to_s.strip if resp.is_a?(Net::HTTPSuccess)
          rescue StandardError
            # Overlay unreachable
          end
          if raw
            # F-0150: the overlay is untrusted. Its answer must hash to the
            # requested txid before it is cached or returned. Checked outside
            # the rescue above so a mismatch is reported, not swallowed.
            WalletProvider.verify_raw_tx_txid(txid, raw)
            @tx_cache[txid] = raw
            return raw
          end
        end

        raise "WalletProvider: raw transaction #{txid} not found in cache or overlay"
      end

      # ARC txStatus values it returns with HTTP 200 for a transaction it did
      # not accept. Mirrors @bsv/sdk's ARC broadcaster; any status containing
      # ORPHAN (e.g. SEEN_IN_ORPHAN_MEMPOOL) is also a failure.
      ARC_REJECTED_TX_STATUSES = %w[
        DOUBLE_SPEND_ATTEMPTED REJECTED INVALID MALFORMED MINED_IN_STALE_BLOCK
      ].freeze

      # POST the raw tx to BSV Broadcaster (or ARC, when arc_url is given).
      # Returns the broadcaster's txid only when it accepted the transaction
      # and that txid is this transaction's; raises otherwise (F-042 —
      # never report a transaction the network did not accept).
      def broadcast(raw_tx)
        raw_bytes = [raw_tx].pack('H*')
        local_txid = Digest::SHA256.digest(Digest::SHA256.digest(raw_bytes)).reverse.unpack1('H*')

        service = @arc_url ? 'ARC' : 'BSV Broadcaster'
        require 'net/http'
        uri = URI(@broadcast_url)
        begin
          http = Net::HTTP.new(uri.host, uri.port)
          http.use_ssl = uri.scheme == 'https'
          http.open_timeout = 10
          http.read_timeout = 30
          req = Net::HTTP::Post.new(uri.path)
          req['Content-Type'] = 'application/octet-stream'
          req.body = raw_bytes
          resp = http.request(req)
        rescue StandardError => e
          raise "WalletProvider: #{service} broadcast to #{uri} failed, the transaction was NOT broadcast: " \
                "#{e.class}: #{e.message}"
        end

        unless resp.is_a?(Net::HTTPSuccess)
          raise "WalletProvider: #{service} broadcast failed (HTTP #{resp.code}): #{resp.body}"
        end

        json = begin
          JSON.parse(resp.body.to_s)
        rescue JSON::ParserError
          nil
        end
        raise "WalletProvider: ARC broadcast returned a non-JSON body: #{resp.body}" unless json.is_a?(Hash)

        status = json['status']
        if status.is_a?(Integer) && !(200..299).cover?(status)
          raise "WalletProvider: ARC broadcast failed (status #{status}): #{json['title']} #{json['detail']}".rstrip
        end

        tx_status = json['txStatus'].to_s.upcase
        extra_info = json['extraInfo'].to_s
        if ARC_REJECTED_TX_STATUSES.include?(tx_status) || tx_status.include?('ORPHAN') ||
           extra_info.upcase.include?('ORPHAN')
          raise "WalletProvider: ARC did not accept the transaction (txStatus #{json['txStatus']}): #{extra_info}"
        end

        arc_txid = json['txid']
        unless arc_txid.is_a?(String) && !arc_txid.empty?
          raise "WalletProvider: ARC broadcast response carries no txid: #{resp.body}"
        end
        unless arc_txid.downcase == local_txid
          raise "WalletProvider: ARC reported txid #{arc_txid} but the transaction sent has txid #{local_txid}"
        end

        @tx_cache[local_txid] = raw_tx
        local_txid
      end

      def get_utxos(_address)
        outputs = @wallet.list_outputs(
          basket: @basket,
          tags: [@funding_tag],
          limit: 100
        )

        expected_pub_key = @signer.get_public_key
        expected_script  = SDK.build_p2pkh_script(expected_pub_key)

        utxos = []
        Array(outputs).each do |out|
          next unless out[:spendable] || out['spendable']

          locking_script = out[:locking_script] || out['locking_script'] || ''
          # N-043: an output without a usable script is dropped (fail-closed,
          # matching the TypeScript reference).
          next if locking_script.empty? || locking_script != expected_script

          outpoint = out[:outpoint] || out['outpoint'] || ''
          txid, vout_str = outpoint.split('.')
          next unless txid && vout_str

          satoshis = out[:satoshis] || out['satoshis'] || 0

          utxos << Utxo.new(
            txid: txid,
            output_index: vout_str.to_i,
            satoshis: satoshis,
            script: locking_script
          )
        end

        utxos
      end

      def get_contract_utxo(_script_hash)
        nil
      end

      def get_network
        @network
      end

      def get_fee_rate
        @fee_rate
      end

      # F-0150: require raw_hex to be whole bytes of hex whose double-SHA256,
      # byte-reversed, is txid (the WoC / GorillaPool providers' rule).
      # Returns the computed (lower-case) txid; raises otherwise. Shared by
      # this provider's cache reads and RunarContract#deploy_with_wallet.
      def self.verify_raw_tx_txid(txid, raw_hex)
        unless raw_hex.is_a?(String) && raw_hex.match?(/\A(?:[0-9a-fA-F]{2})+\z/)
          raise "WalletProvider: raw transaction for #{txid} is not a non-empty even-length hex string"
        end

        raw = [raw_hex].pack('H*')
        body_txid = Digest::SHA256.digest(Digest::SHA256.digest(raw)).reverse.unpack1('H*')
        unless body_txid == txid.to_s.downcase
          raise "WalletProvider: txid mismatch: raw transaction for #{txid} hashes to #{body_txid}"
        end

        body_txid
      end
    end

    # BRC-100 wallet-backed Signer.
    #
    # Computes the BIP-143 sighash locally from the raw transaction, then
    # delegates ECDSA signing to the WalletClient's +create_signature+
    # method, which signs the pre-hashed digest directly.
    #
    # @example
    #   signer = Runar::SDK::WalletSigner.new(
    #     wallet: wallet, protocol_id: [2, 'app'], key_id: '1'
    #   )
    #   signer.get_public_key  #=> "03..."
    #   signer.sign(tx_hex, 0, subscript, satoshis)
    class WalletSigner < Signer
      # @param wallet      [WalletClient] BRC-100 wallet instance
      # @param protocol_id [Array]        BRC-100 protocol ID tuple, e.g. [2, 'my app']
      # @param key_id      [String]       key derivation identifier, e.g. '1'
      def initialize(wallet:, protocol_id:, key_id:)
        @wallet      = wallet
        @protocol_id = protocol_id
        @key_id      = key_id
        @cached_pub_key = nil
      end

      def get_public_key
        return @cached_pub_key if @cached_pub_key

        @cached_pub_key = @wallet.get_public_key(
          protocol_id: @protocol_id,
          key_id: @key_id
        )
      end

      def get_address
        pub_key_hex = get_public_key
        # Signer contract: Base58Check P2PKH address, mainnet (0x00) like
        # LocalSigner (F-146; was the raw 40-hex hash160).
        pub_key_bytes = [pub_key_hex].pack('H*')
        sha = Digest::SHA256.digest(pub_key_bytes)
        ripemd = Digest::RMD160.digest(sha)
        BIP143.base58check_encode("\x00".b + ripemd)
      end

      # Sign a transaction input via the BRC-100 wallet.
      #
      # Computes the BIP-143 sighash locally, then sends the double-SHA256
      # digest to the wallet for ECDSA signing via +create_signature+.
      #
      # @param tx_hex       [String]       raw transaction hex
      # @param input_index  [Integer]      index of the input being signed
      # @param subscript    [String]       hex-encoded subscript (locking script)
      # @param satoshis     [Integer]      value of the input UTXO in satoshis
      # @param sighash_type [Integer, nil] sighash type (default: SIGHASH_ALL|FORKID = 0x41)
      # @return [String] DER + sighash byte, hex-encoded
      def sign(tx_hex, input_index, subscript, satoshis, sighash_type = nil)
        # F-040: the subscript is the BIP-143 scriptCode. An empty one yields a
        # signature no OP_CHECKSIG accepts, so refuse it instead of signing.
        if subscript.nil? || subscript.empty?
          raise ArgumentError,
                "WalletSigner: refusing to sign input #{input_index} with an empty subscript (scriptCode); " \
                'pass the locking script of the UTXO being spent'
        end

        sighash_type ||= SIGHASH_ALL_FORKID

        # 1. Compute BIP-143 preimage
        preimage_hex = SDK.compute_preimage(tx_hex, input_index, subscript, satoshis, sighash_type)

        # 2. Double-SHA256 → sighash
        sighash_hex = SDK.double_sha256(preimage_hex)

        # 3. Delegate to wallet for signing (wallet signs the hash directly)
        der_sig_hex = @wallet.create_signature(
          hash_to_sign: sighash_hex,
          protocol_id: @protocol_id,
          key_id: @key_id
        )

        # 4. Append sighash type byte
        der_sig_hex + format('%02x', sighash_type)
      end

      # Sign a pre-computed sighash directly, without computing BIP-143.
      #
      # Useful for multi-signer flows where the sighash has already been
      # computed by +prepare_call+.
      #
      # @param sighash_hex [String] pre-computed sighash as hex
      # @return [String] DER-encoded signature hex (without sighash flag byte)
      def sign_hash(sighash_hex)
        @wallet.create_signature(
          hash_to_sign: sighash_hex,
          protocol_id: @protocol_id,
          key_id: @key_id
        )
      end
    end
  end
end
