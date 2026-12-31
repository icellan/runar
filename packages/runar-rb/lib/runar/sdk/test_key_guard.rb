# frozen_string_literal: true

module Runar
  module SDK
    # The Rúnar SDKs ship these keys for tests, so anyone can spend coins paid to
    # their public key hashes (F-1693). Every SDK holds the union of the seven key lists; the
    # Go list has another CHARLIE.
    PUBLISHED_TEST_KEY_HASHES = [
      '9a1c78a507689f6f54b847ad1cef1e614ee23f1e', # ALICE
      '89b460e4e984ef496ff0b135712f3d9b9fc80482', # BOB
      '66c1d8577d77be82e3e0e6ac0e14402e3fc67ff3', # CHARLIE
      'd88306005f88e2f485f0b36cbbbc19a4690a6937', # DAVE
      '9fe66d04519c5bb39a5e458d817206e7e0eb80ec', # EVE
      'fc7250a211deddc70ee5a2738de5f07817351cef', # FRANK
      '531260aa2a199e228c537dfa42c82bea2c7c1f4d', # GRACE
      '3bc28d6d92d9073fb5e3adf481795eaf446bceed', # HEIDI
      'cc1b07838e387deacd0e5232e1e8b49f4c29e484', # IVAN
      'e1fae3324e28a4ef5ee01f14dd337ac6c85d1d90', # JUDY
      'ba7206de89300d9a565304c45154f567d96b3184', # CHARLIE (Go)
    ].freeze

    # Refuse a deploy that pays from, or sends its change to, a published test key,
    # unless the provider reports a test network. Any other name may be mainnet. The
    # key hash is compared, because the same key also has a testnet address. Only a
    # deploy: a call is how coins get out of a contract.
    def self.assert_no_published_test_key(network, funding, change, context)
      return if %w[testnet regtest].include?(network)

      { 'funding' => funding, 'change' => change }.each do |role, address|
        begin
          key_hash = build_p2pkh_script(address)[6, 40].downcase
        rescue ArgumentError
          next # Not an address. The deploy itself reports that for the change.
        end
        next unless PUBLISHED_TEST_KEY_HASHES.include?(key_hash)

        raise ArgumentError, "#{context}: the #{role} address #{address} belongs to a test key that the SDKs " \
                             'publish, so anyone can spend its coins. Use a key of your own ' \
                             "(provider network: #{network.inspect})."
      end
    end
  end
end
