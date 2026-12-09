# frozen_string_literal: true

# RFC 8391 WOTS+ hybrid wallet helper.
#
# Port of the TypeScript SDK's packages/runar-sdk/src/wots-plus-wallet.ts.
# Builds and spends outputs of the hybrid ECDSA + WOTS+ wallet template
# (lib/runar/templates/post-quantum-wots-plus-wallet.json, a byte-identical
# copy of the canonical template). No compiler needed: the compiled artifact
# ships in the template. Cross-SDK fixture: conformance/sdk-wots-plus-wallet/.
#
# ONE-TIME KEYS. Each WOTS+ key (one leaf index) must sign exactly one digest,
# ever. This helper is stateless and does NOT track used indices: re-signing a
# spend of the same output after any change (a fee bump, a different change
# output, a different funding input) produces a new ECDSA signature, so a new
# digest, and a second WOTS+ signature under the same key. Use a fresh index
# for every output, record each index once it has signed, and never re-sign a
# changed transaction with it.

require 'digest'
require 'json'
require_relative '../wots_plus'

module Runar
  module SDK
    # One WOTS+ key: the leaf +index+ of the XMSS tree (sk_seed, pub_seed).
    # All byte values are lowercase hex. +public_key+ is the 104-byte
    # verifyWOTSPlus key pushed when spending; +public_key_hash+ is
    # sha256(public_key), what the output's locking script commits to.
    WotsPlusWalletKey = Struct.new(
      :index, :sk_seed, :pub_seed, :ots_address, :ltree_address, :public_key, :public_key_hash,
      keyword_init: true
    )

    # Helpers behind the module functions below.
    module WotsPlusWallet
      SIGHASH_ALL_FORKID = 0x41
      TEMPLATE_PATH = File.expand_path('../templates/post-quantum-wots-plus-wallet.json', __dir__)

      # The embedded wallet template (parsed JSON, frozen).
      def self.template
        @template ||= JSON.parse(File.read(TEMPLATE_PATH)).freeze
      end

      def self.to_bytes(value, length, what)
        unless value.is_a?(String) && value.match?(/\A(?:[0-9a-fA-F]{2})*\z/) && value.length == 2 * length
          got = value.is_a?(String) ? value.length / 2 : value.class
          raise ArgumentError, "#{what} must be #{length} bytes of hex, got #{got}"
        end

        [value].pack('H*')
      end
    end

    module_function

    # The embedded wallet template (parsed JSON; do not mutate).
    def wots_plus_wallet_template
      WotsPlusWallet.template
    end

    # Derive the WOTS+ key at leaf +index+ of the XMSS tree (sk_seed,
    # pub_seed): OTS address type 0 and L-tree address type 1 with that index
    # (and the given layer / tree, default 0). sk_seed is SECRET; pub_seed is
    # public.
    #
    # @return [WotsPlusWalletKey]
    def wots_plus_wallet_key(sk_seed:, pub_seed:, index:, layer: 0, tree: 0)
      WotsPlusWallet.to_bytes(sk_seed, 32, 'WOTS+ sk_seed')
      WotsPlusWallet.to_bytes(pub_seed, 32, 'WOTS+ pub_seed')
      ots, lt = Runar::WOTSPlus.addresses(index, layer: layer, tree: tree)
      sk = sk_seed.downcase
      ps = pub_seed.downcase
      pk = Runar::WOTSPlus.keygen(sk_seed_hex: sk, pub_seed_hex: ps, ots_address_hex: ots,
                                  ltree_address_hex: lt)[:pub_key]
      WotsPlusWalletKey.new(
        index: index, sk_seed: sk, pub_seed: ps, ots_address: ots, ltree_address: lt,
        public_key: pk, public_key_hash: Digest::SHA256.hexdigest([pk].pack('H*'))
      )
    end

    # A RunarContract for a new wallet output: the template filled with
    # hash160(ECDSA pubkey) and sha256(WOTS+ public key). Connect a provider
    # and signer, then deploy it as usual.
    #
    # @return [RunarContract]
    def wots_plus_wallet_contract(ecdsa_pub_key_hash, key)
      WotsPlusWallet.to_bytes(ecdsa_pub_key_hash, 20, 'ecdsa_pub_key_hash')
      WotsPlusWallet.to_bytes(key.public_key_hash, 32, 'WOTS+ public_key_hash')
      artifact = RunarArtifact.from_hash(WotsPlusWallet.template['artifact'])
      RunarContract.new(artifact, [ecdsa_pub_key_hash.downcase, key.public_key_hash.downcase])
    end

    # Spend a wallet output. +signer+ holds the ECDSA key the output commits
    # to (hash160 of its public key); the contract must be connected to a
    # provider and a funding signer (+connect+). ECDSA-signs the input with
    # SIGHASH_ALL|FORKID, WOTS+-signs sha256(ecdsa_sig) with +key+, and
    # broadcasts. Spends the key: see ONE-TIME KEYS at the top of this file.
    #
    # @return [Array(String, TransactionData)] [txid, transaction]
    # rubocop:disable Metrics/AbcSize, Metrics/MethodLength
    def spend_wots_plus_wallet(contract, key, signer, options = nil)
      WotsPlusWallet.to_bytes(key.sk_seed, 32, 'WOTS+ sk_seed')
      WotsPlusWallet.to_bytes(key.pub_seed, 32, 'WOTS+ pub_seed')
      WotsPlusWallet.to_bytes(key.ots_address, 20, 'WOTS+ ots_address')
      WotsPlusWallet.to_bytes(key.public_key, 104, 'WOTS+ public_key')

      # spend(wotsSig, wotsPubKey, sig, pubKey): the WOTS+ signature is only
      # known after the ECDSA one, so it goes in as a same-length placeholder
      # and is supplied to finalize_call as a late argument.
      prepared = contract.prepare_call(
        'spend', ['00' * Runar::WOTSPlus::SIG_BYTES, key.public_key, nil, signer.get_public_key],
        nil, nil, options
      )
      # Stateless contract (no OP_CODESEPARATOR): the scriptCode is the whole
      # locking script of the output being spent.
      utxo = prepared.contract_utxo
      ecdsa_sig = signer.sign(prepared.tx_hex, 0, utxo.script, utxo.satoshis, WotsPlusWallet::SIGHASH_ALL_FORKID)
      unless ecdsa_sig.is_a?(String) && ecdsa_sig.length >= 2 && ecdsa_sig.match?(/\A(?:[0-9a-fA-F]{2})+\z/)
        raise ArgumentError, 'spend_wots_plus_wallet: the signer returned a non-hex signature'
      end
      unless ecdsa_sig[-2, 2].to_i(16) == WotsPlusWallet::SIGHASH_ALL_FORKID
        raise ArgumentError,
              "spend_wots_plus_wallet: the signer returned sighash type 0x#{ecdsa_sig[-2, 2]}, not " \
              'SIGHASH_ALL|FORKID (0x41). Any other type leaves outputs or inputs unbound by the ' \
              'ECDSA signature the WOTS+ key signs.'
      end

      digest = Digest::SHA256.hexdigest([ecdsa_sig].pack('H*'))
      wots_sig = Runar::WOTSPlus.sign(
        digest, { sk_seed: key.sk_seed, pub_seed: key.pub_seed, ots_address: key.ots_address }
      )
      contract.finalize_call(prepared, { 2 => ecdsa_sig }, nil, late_args: { 0 => wots_sig })
    end
    # rubocop:enable Metrics/AbcSize, Metrics/MethodLength
  end
end
