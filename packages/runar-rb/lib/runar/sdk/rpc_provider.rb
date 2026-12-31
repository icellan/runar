# frozen_string_literal: true

require 'net/http'
require 'openssl'
require 'json'
require_relative 'provider'
require_relative 'types'
require_relative 'errors'
require_relative 'script_utils'

# RPCProvider — JSON-RPC provider for Bitcoin nodes.
#
# Implements the Provider interface by making JSON-RPC calls to a Bitcoin node
# (BSV or compatible). Uses only Ruby stdlib (net/http, json, base64) — no
# external dependencies required.
#
#   provider = Runar::SDK::RPCProvider.new(
#     host: 'localhost', port: 18332,
#     username: 'bitcoin', password: 'bitcoin',
#     network: 'regtest'
#   )
#
#   # Or use the factory shortcut:
#   provider = Runar::SDK::RPCProvider.regtest

module Runar
  module SDK
    # The node's own JSON-RPC error reply, as opposed to a transport failure.
    # Carries the RPC method, the node's error code and its message; the
    # exception message keeps the historical "RPC error <code>: <message>"
    # text, and it is still a RuntimeError.
    class RPCNodeError < RuntimeError
      attr_reader :rpc_method, :code, :node_message

      def initialize(rpc_method, code, node_message)
        @rpc_method = rpc_method
        @code = code
        @node_message = node_message
        super("RPC error #{code}: #{node_message}")
      end
    end

    class RPCProvider < Provider
      # @param host     [String]  Bitcoin node hostname (default: 'localhost')
      # @param port     [Integer] RPC port (default: 18332 for regtest)
      # @param username [String]  RPC username (default: 'bitcoin')
      # @param password [String]  RPC password (default: 'bitcoin')
      # @param network  [String]  network name returned by #get_network (default: 'regtest')
      # @param use_ssl  [Boolean] connect with https (default: false). Without it
      #   the username and password go to a loopback host only.
      def initialize(host: 'localhost', port: 18_332, username: 'bitcoin', password: 'bitcoin', network: 'regtest',
                     use_ssl: false)
        @host     = host
        @port     = port
        @auth     = ["#{username}:#{password}"].pack('m0')
        @network  = network
        @use_ssl  = use_ssl
        @has_credentials = !username.to_s.empty? || !password.to_s.empty?
      end

      # Factory method that returns an RPCProvider with default regtest settings.
      #
      # @param host     [String]  hostname (default: 'localhost')
      # @param port     [Integer] port (default: 18332)
      # @param username [String]  RPC username (default: 'bitcoin')
      # @param password [String]  RPC password (default: 'bitcoin')
      # @param use_ssl  [Boolean] connect with https (default: false)
      # @return [RPCProvider]
      def self.regtest(host: 'localhost', port: 18_332, username: 'bitcoin', password: 'bitcoin', use_ssl: false)
        new(host: host, port: port, username: username, password: password, network: 'regtest', use_ssl: use_ssl)
      end

      # Fetch a Transaction by txid using getrawtransaction (verbose).
      #
      # @param txid [String] transaction id
      # @return [Transaction]
      def get_transaction(txid)
        raw = rpc_call('getrawtransaction', txid, true)
        raw_hex = raw.fetch('hex', '')

        outputs = Array(raw['vout']).map do |o|
          val_btc = o.fetch('value', 0.0)
          sats    = (val_btc * 1e8).round
          sp      = o.fetch('scriptPubKey', {})
          TxOutput.new(script: sp.fetch('hex', ''), satoshis: sats)
        end

        Transaction.new(txid: txid, version: 1, outputs: outputs, raw: raw_hex)
      end

      # Fetch the raw transaction hex by txid.
      #
      # @param txid [String]
      # @return [String] hex-encoded raw transaction
      def get_raw_transaction(txid)
        result = rpc_call('getrawtransaction', txid, false)
        result.to_s
      end

      # Broadcast a signed raw transaction to the node.
      #
      # @param raw_tx [String] hex-encoded raw transaction
      # @return [String] txid
      def broadcast(raw_tx)
        rpc_call('sendrawtransaction', raw_tx).to_s
      end

      # Return the bare P2PKH outputs of the given address using listunspent.
      # Any other output is left out (F-0198): it can be an ordinal or token,
      # which a fee input would destroy.
      #
      # @param address [String] BSV address
      # @return [Array<Utxo>]
      def get_utxos(address)
        result = Array(rpc_call('listunspent', 0, 9_999_999, [address]))
        utxos = result.map do |u|
          Utxo.new(
            txid: u['txid'],
            output_index: u['vout'].to_i,
            satoshis: (u['amount'].to_f * 1e8).round,
            script: u.fetch('scriptPubKey', '')
          )
        end
        # DoS-bound: reject pathological scripts at the provider boundary.
        utxos.each do |u|
          next if u.script.nil? || u.script.empty?

          SDK.assert_script_hex_under_limit(
            u.script, SDK::MAX_SCRIPT_BYTES,
            "RPCProvider.get_utxos(#{address})"
          )
        end
        utxos.select { |u| ScriptUtils.bare_p2pkh_script?(u.script.to_s) }
      end

      # Script-hash UTXO lookup is not supported over node RPC.
      #
      # F-0152: this used to send scantxoutset ["start", ["raw(<script_hash>)"]].
      # A raw() descriptor takes the full locking-script hex, not a hash of
      # it, so the node scanned for a script equal to those 32 bytes and never
      # found the contract UTXO (and returned a Hash, not a Utxo). A script
      # hash cannot be turned back into a script, so no node RPC can answer
      # this lookup. It refuses without contacting the node, as the Go
      # RPCProvider does. Track the UTXO with RunarContract#from_txid after
      # deployment, or use an indexer-backed provider.
      #
      # @param _script_hash [String] hex-encoded script hash
      # @raise [NotImplementedError] always
      def get_contract_utxo(_script_hash)
        raise NotImplementedError,
              'RPCProvider#get_contract_utxo: lookup by script hash is not ' \
              'supported over node RPC (scantxoutset needs the full script, ' \
              'not its hash). Track the UTXO with RunarContract#from_txid ' \
              'after deployment, or use an indexer-backed provider.'
      end

      # Return the network name this provider is connected to.
      #
      # @return [String] e.g. 'regtest', 'testnet', 'mainnet'
      def get_network
        @network
      end

      # Return fee rate in satoshis per kilobyte.
      #
      # Returns 100 sat/KB, the standard BSV relay fee and the value every
      # other tier's RPC provider returns (F-0153: it used to return 1, which
      # under-paid the relay minimum on every transaction built through it).
      #
      # @return [Integer]
      def get_fee_rate
        100
      end

      # Generate +n_blocks+ blocks (regtest only).
      #
      # Uses generatetoaddress with a dummy bech32 address. This will advance
      # the chain and confirm any transactions in the mempool.
      #
      # @param n_blocks [Integer] number of blocks to mine (default: 1)
      # @return [Array<String>] block hashes
      def mine(n_blocks = 1)
        # A standard regtest coinbase address for the dummy recipient.
        dummy_address = 'bcrt1qjrdns4f5zwkv29ln86plqzs092yd5fg6nsz8re'
        rpc_call('generatetoaddress', n_blocks, dummy_address)
      end

      # Low-level JSON-RPC call.
      #
      # @param method [String]  RPC method name
      # @param params [Array]   RPC parameters (splat)
      # @return [Object] the +result+ field of the JSON-RPC response
      # @raise [RuntimeError] on RPC error or HTTP failure
      # @raise [ArgumentError] when the credentials would go over plain http to
      #   a host that is not loopback
      def rpc_call(method, *params)
        refuse_plaintext_credentials
        body = JSON.generate(
          jsonrpc: '1.0',
          id: 'runar',
          method: method,
          params: params
        )

        uri = (@use_ssl ? URI::HTTPS : URI::HTTP).build(host: @host, port: @port, path: '/')
        request = Net::HTTP::Post.new(uri)
        request['Content-Type']  = 'application/json'
        request['Authorization'] = "Basic #{@auth}"
        request.body = body

        response = Net::HTTP.start(uri.hostname, @port, read_timeout: 600, use_ssl: @use_ssl,
                                                          verify_mode: OpenSSL::SSL::VERIFY_PEER) do |http|
          http.request(request)
        end

        parse_rpc_response(response, method)
      end

      # localhost, 127.0.0.0/8 or [::1].
      LOOPBACK_HOST = /\A(?:localhost|127(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}
                        |\[(?:::1|(?:0{1,4}:){7}0{0,3}1)\])\z/ix
      private_constant :LOOPBACK_HOST

      private

      # F-0073: HTTP Basic is not encrypted, so the credentials go over plain
      # http to a loopback host only.
      def refuse_plaintext_credentials
        host = @host.to_s
        # ascii_only?: /i also folds U+017F (long s) to "s".
        return if @use_ssl || !@has_credentials || (host.ascii_only? && LOOPBACK_HOST.match?(host))

        raise ArgumentError,
              'RPCProvider: refusing to send RPC credentials over plaintext http to non-loopback host ' \
              "'#{@host}'; use use_ssl: true or tunnel the node to localhost"
      end

      def parse_rpc_response(response, method)
        data = begin
          JSON.parse(response.body)
        rescue JSON::ParserError
          raise "RPC #{method}: HTTP #{response.code} — non-JSON response"
        end

        if data['error']
          err = data['error']
          msg = err.is_a?(Hash) ? err.fetch('message', err.to_s) : err.to_s
          code = err.is_a?(Hash) ? err['code'] : nil
          raise RPCNodeError.new(method, code, msg)
        end

        data['result']
      end
    end
  end
end
