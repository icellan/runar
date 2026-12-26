# frozen_string_literal: true

# Shared helpers for Ruby integration tests.
#
# Run with:
#   bundle exec rspec
#
# Requires:
#   - A BSV regtest node at localhost:18332 (user=bitcoin, pass=bitcoin)
#   - bsv-sdk gem for real ECDSA signing

require 'base64'
require 'digest'
require 'json'
require 'net/http'
require 'open3'
require 'openssl'
require 'securerandom'
require 'tmpdir'
require 'uri'

require 'runar/sdk'
require 'runar/sdk/local_signer'
require_relative 'node_rejection'

PROJECT_ROOT = File.expand_path('../../..', __dir__).freeze

# ---------------------------------------------------------------------------
# Integration helpers
# ---------------------------------------------------------------------------

module IntegrationHelpers
  module_function

  # ---------------------------------------------------------------------------
  # RPC config
  # ---------------------------------------------------------------------------

  RPC_URL  = ENV.fetch('RPC_URL',  'http://localhost:18332').freeze
  RPC_USER = ENV.fetch('RPC_USER', 'bitcoin').freeze
  RPC_PASS = ENV.fetch('RPC_PASS', 'bitcoin').freeze

  # ---------------------------------------------------------------------------
  # RPC helpers
  # ---------------------------------------------------------------------------

  # Make a JSON-RPC call to the regtest node.
  #
  # @param method [String]  RPC method name
  # @param params [Array]   splat parameters
  # @return [Object] the +result+ field of the JSON-RPC response
  # @raise [RuntimeError] on RPC error or HTTP failure
  def rpc_call(method, *params)
    body = JSON.generate(
      jsonrpc: '1.0',
      id: 'runar-rb',
      method: method,
      params: params
    )

    uri  = URI.parse(RPC_URL)
    auth = Base64.strict_encode64("#{RPC_USER}:#{RPC_PASS}")

    request = Net::HTTP::Post.new(uri)
    request['Content-Type']  = 'application/json'
    request['Authorization'] = "Basic #{auth}"
    request.body = body

    response = Net::HTTP.start(uri.host, uri.port, read_timeout: 600) do |http|
      http.request(request)
    end

    data = begin
      JSON.parse(response.body)
    rescue JSON::ParserError
      raise "RPC #{method}: HTTP #{response.code} — non-JSON response"
    end

    if data['error']
      err = data['error']
      msg = err.is_a?(Hash) ? err.fetch('message', err.to_s) : err.to_s
      raise "RPC #{method}: #{msg}"
    end

    data['result']
  end

  # Check whether the regtest node is reachable.
  #
  # @return [Boolean]
  def node_available?
    rpc_call('getblockcount')
    true
  rescue StandardError
    false
  end

  # Mine blocks on regtest.
  #
  # @param blocks [Integer] number of blocks to mine
  def mine(blocks)
    rpc_call('generate', blocks)
  rescue
    addr = rpc_call('getnewaddress')
    rpc_call('generatetoaddress', blocks, addr)
  end

  # Raise unless the node reports regtest. Called before every send.
  def assert_regtest!
    chain = rpc_call('getblockchaininfo')['chain']
    raise "SAFETY: Connected to #{chain.inspect}, not regtest! Refusing to send." unless chain == 'regtest'
  end

  # Import an address and send coins to it, then mine a block.
  #
  # @param address    [String]  BSV address
  # @param btc_amount [Float]   amount in BTC (default: 1.0)
  def fund_address(address, btc_amount = 1.0)
    rpc_call('importaddress', address, '', false)
    assert_regtest!
    rpc_call('sendtoaddress', address, btc_amount)
    mine(1)
  end

  # ---------------------------------------------------------------------------
  # Base58Check encoding
  # ---------------------------------------------------------------------------

  BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'.freeze

  # Encode raw bytes as a Base58 string (no checksum — callers add their own).
  #
  # @param data_bytes [String] binary string
  # @return [String] Base58-encoded string
  def base58_encode(data_bytes)
    num = data_bytes.unpack1('H*').to_i(16)
    result = +''
    while num > 0
      num, remainder = num.divmod(58)
      result.prepend(BASE58_ALPHABET[remainder])
    end
    # Leading zero bytes become '1' characters.
    data_bytes.each_byte do |byte|
      break unless byte == 0

      result.prepend('1')
    end
    result
  end

  # Derive a regtest P2PKH address from a hex pubKeyHash (version byte 0x6f).
  #
  # @param pub_key_hash_hex [String] 20-byte public key hash, hex-encoded
  # @return [String] Base58Check address
  def regtest_address(pub_key_hash_hex)
    version_byte = "\x6f".b
    payload  = version_byte + [pub_key_hash_hex].pack('H*')
    checksum = Digest::SHA256.digest(Digest::SHA256.digest(payload))[0, 4]
    base58_encode(payload + checksum)
  end

  # RIPEMD160(SHA256(data)), returned as hex.
  #
  # @param data_bytes [String] binary string
  # @return [String] 40-character hex string
  def hash160(data_bytes)
    sha  = Digest::SHA256.digest(data_bytes)
    ripe = OpenSSL::Digest::RIPEMD160.digest(sha)
    ripe.unpack1('H*')
  end

  # ---------------------------------------------------------------------------
  # Wallet / Signer creation
  # ---------------------------------------------------------------------------

  # Create a deterministic wallet hash with priv_key_hex, pub_key_hex, pub_key_hash.
  #
  # @return [Hash] with keys :priv_key_hex, :pub_key_hex, :pub_key_hash
  def create_wallet
    @@wallet_counter ||= (Process.pid || 1) * 1000
    @@wallet_counter += 1
    priv_hex = @@wallet_counter.to_s(16).rjust(64, '0')
    local    = Runar::SDK::LocalSigner.new(priv_hex)
    pub_hex  = local.get_public_key
    pkh      = hash160([pub_hex].pack('H*'))

    { priv_key_hex: priv_hex, pub_key_hex: pub_hex, pub_key_hash: pkh }
  end

  # Create a funded wallet with an ExternalSigner suitable for the SDK.
  #
  # @param provider  [Runar::SDK::RPCProvider]
  # @param btc_amount [Float] amount in BTC (default: 1.0)
  # @return [Hash] with keys :priv_key_hex, :pub_key_hex, :pub_key_hash,
  #                :address, :signer
  def create_funded_wallet(provider, btc_amount = 1.0) # rubocop:disable Lint/UnusedMethodArgument
    wallet  = create_wallet
    address = regtest_address(wallet[:pub_key_hash])

    rpc_call('importaddress', address, '', false)
    assert_regtest!
    rpc_call('sendtoaddress', address, btc_amount)
    mine(1)

    local = Runar::SDK::LocalSigner.new(wallet[:priv_key_hex])

    sign_fn = lambda do |tx_hex, input_index, subscript, satoshis, sighash_type|
      local.sign(tx_hex, input_index, subscript, satoshis, sighash_type || 0x41)
    end

    signer = Runar::SDK::ExternalSigner.new(
      pub_key_hex: wallet[:pub_key_hex],
      address: address,
      sign_fn: sign_fn
    )

    wallet.merge(address: address, signer: signer)
  end

  # ---------------------------------------------------------------------------
  # Compilation helper
  # ---------------------------------------------------------------------------

  # Compile a contract from a path relative to the project root with the
  # native Ruby compiler (compilers/ruby), regardless of the source's
  # format extension — `runar-compiler-ruby` dispatches its parser by
  # filename extension the same way every other tier's frontend does, so
  # a `.runar.ts` source is parsed by the Ruby compiler's own TS-surface
  # parser, not shelled out to Node.
  #
  # F-276: this used to fall back to the TypeScript reference compiler
  # (via Node.js) for every non-`.runar.rb` source, on the belief that the
  # Ruby compiler's TS parser had codegen divergences for complex contracts
  # (e.g. TicTacToe) serious enough to need a different gold standard. An
  # offline proof (tests/f276-integration-source-parity.test.ts) compiled
  # all 29 distinct source paths this integration suite references with
  # both compilers and diffed the resulting `script` hex: all 29 —
  # including TicTacToe and StateCovenant — match byte-for-byte. The
  # claimed divergence did not reproduce; the fallback was retired rather
  # than carried forward unverified.
  #
  # @param rel_path [String] path relative to PROJECT_ROOT
  # @return [Runar::SDK::RunarArtifact]
  # @raise [RuntimeError] if compilation fails
  def compile_contract(rel_path)
    abs_path = File.join(PROJECT_ROOT, rel_path)
    compiler_bin = File.join(PROJECT_ROOT, 'compilers', 'ruby', 'bin', 'runar-compiler-ruby')
    # Capture stdout and stderr separately: stdout is machine-readable
    # artifact JSON, which a merged `2>&1` capture corrupts if the child
    # `ruby` process (spawned from inside `bundle exec rspec`, which sets
    # RUBYOPT / BUNDLE_GEMFILE) prints anything to stderr — e.g. the
    # "already initialized constant Gem::Platform::*" warnings a nested
    # Bundler re-activation emits on some Ruby/Bundler version pairings.
    stdout, stderr, status = Open3.capture3('ruby', compiler_bin, '--source', abs_path)
    raise "Compilation failed for #{rel_path}:\n#{stderr}" unless status.success?

    Runar::SDK::RunarArtifact.from_json(stdout)
  end

  # Compile an inline contract source string with the native Ruby compiler.
  #
  # F-0107: specs that test a builtin in isolation (BLAKE3, SHA-256, WOTS+,
  # SLH-DSA, EC, BabyBear, Merkle, ...) compile a small inline contract. Each
  # used to carry its own helper that shelled out to the TypeScript reference
  # compiler via Node.js, so Ruby-compiled bytes for those primitives never
  # reached a node. The source is written to a temp directory under
  # +file_name+ (its extension selects the parser, as in compile_contract) and
  # compiled through the same `runar-compiler-ruby --source` path.
  # tests/f0107-integration-native-compile.test.ts proves, offline, that the
  # Ruby and TS compilers agree on every inline source these specs compile.
  #
  # @param source    [String] contract source
  # @param file_name [String] e.g. "MyContract.runar.ts"
  # @return [Runar::SDK::RunarArtifact]
  # @raise [RuntimeError] if compilation fails
  def compile_inline_source(source, file_name)
    compiler_bin = File.join(PROJECT_ROOT, 'compilers', 'ruby', 'bin', 'runar-compiler-ruby')
    Dir.mktmpdir('runar-inline-') do |dir|
      path = File.join(dir, file_name)
      File.write(path, source)
      # stdout and stderr captured separately for the reason given in
      # compile_contract.
      stdout, stderr, status = Open3.capture3('ruby', compiler_bin, '--source', path)
      raise "Compilation failed for #{file_name}:\n#{stderr}" unless status.success?

      Runar::SDK::RunarArtifact.from_json(stdout)
    end
  end

  # ---------------------------------------------------------------------------
  # Hybrid-wallet spend helper
  # ---------------------------------------------------------------------------

  # Deploy a hybrid wallet and build the ECDSA-signed transaction that spends it.
  #
  # The hybrid wallets (P256Wallet, P384Wallet, PostQuantumWallet,
  # SPHINCSWallet) lock to (hash160(ecdsaPubKey), hash160(second_pk)) and need a
  # second signature over the ECDSA signature bytes. contract.call cannot drive
  # that: it only produces the ECDSA signature after the other arguments are
  # fixed. So the spend is built by hand: one input (the contract UTXO), one
  # P2PKH output. The unlocking script is not part of the BIP-143 preimage, so
  # the ECDSA signature stays valid whatever +unlock+ attaches.
  #
  # @param source        [String] contract path relative to PROJECT_ROOT
  # @param second_pk_hex [String] the second scheme's public key
  # @return [Array(String, Proc)] the ECDSA signature hex, and unlock.call(sig_hex)
  #   giving the transaction hex that carries
  #   <secondSig> <second_pk> <ecdsaSig> <ecdsaPubKey>
  def deploy_hybrid_and_sign(provider, wallet, source, second_pk_hex, satoshis: 50_000)
    contract = Runar::SDK::RunarContract.new(
      compile_contract(source), [wallet[:pub_key_hash], hash160([second_pk_hex].pack('H*'))]
    )
    contract.deploy(provider, wallet[:signer], Runar::SDK::DeployOptions.new(satoshis: satoshis))
    utxo = contract.get_utxo

    receiver = "76a914#{wallet[:pub_key_hash]}88ac"
    unsigned = [
      '01000000', '01',
      [utxo.txid].pack('H*').reverse.unpack1('H*'), [utxo.output_index].pack('V').unpack1('H*'),
      '00', 'ffffffff',
      '01', [satoshis - 1_000].pack('Q<').unpack1('H*'), '19', receiver,
      '00000000'
    ].join
    ecdsa_sig = wallet[:signer].sign(unsigned, 0, utxo.script, utxo.satoshis)

    unlock = lambda do |second_sig_hex|
      pushes = [second_sig_hex, second_pk_hex, ecdsa_sig, wallet[:pub_key_hex]]
      Runar::SDK.insert_unlocking_script(
        unsigned, 0, pushes.map { |h| Runar::SDK::State.encode_push_data(h) }.join
      )
    end
    [ecdsa_sig, unlock]
  end

  # +hex+ with the lowest bit of byte +index+ flipped.
  def flip_bit(hex, index = 0)
    bytes = [hex].pack('H*').bytes
    bytes[index] ^= 0x01
    bytes.pack('C*').unpack1('H*')
  end

  # ---------------------------------------------------------------------------
  # Provider helper
  # ---------------------------------------------------------------------------

  # Patch ``provider#broadcast`` so each call logs the raw tx size in bytes
  # to STDERR before delegating to the SDK implementation. The SDK gem
  # itself is left untouched — this wrapper lives only in the integration
  # suite to give CI logs a uniform per-broadcast tx-size line.
  #
  # @param provider [Runar::SDK::RPCProvider]
  # @return [Runar::SDK::RPCProvider] same instance, with broadcast patched
  def instrument_broadcast(provider)
    provider.instance_variable_set(:@broadcast_attempts, 0)
    provider.singleton_class.class_eval do
      # Transactions handed to the node. Negative specs assert on the DELTA
      # around the attacking call: an error with no new attempt is an SDK-side
      # failure, not a consensus rejection.
      attr_reader :broadcast_attempts

      alias_method :__runar_broadcast_orig, :broadcast unless method_defined?(:__runar_broadcast_orig)
      define_method(:broadcast) do |tx, *rest, **kw|
        @broadcast_attempts += 1
        tx_hex = if tx.respond_to?(:to_hex)
                   tx.to_hex
                 elsif tx.is_a?(String)
                   tx
                 else
                   ''
                 end
        size_bytes = tx_hex.length / 2
        warn "[runar-integration] tx broadcast: #{size_bytes} bytes"
        __runar_broadcast_orig(tx, *rest, **kw)
      end
    end
    provider
  end

  # Create an RPCProvider configured for regtest.
  #
  # Uses the RPC_URL, RPC_USER, and RPC_PASS environment variables (with
  # localhost:18332/bitcoin/bitcoin defaults).
  #
  # @return [Runar::SDK::RPCProvider]
  def create_provider
    uri = URI.parse(RPC_URL)
    provider = Runar::SDK::RPCProvider.regtest(
      host: uri.host,
      port: uri.port,
      username: RPC_USER,
      password: RPC_PASS
    )
    NodeRejection.instrument(instrument_broadcast(provider))
  end

  # ---------------------------------------------------------------------------
  # EC scalar helpers (secp256k1) — for EC contract tests
  # ---------------------------------------------------------------------------

  EC_P  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
  EC_N  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
  EC_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
  EC_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

  # Modular inverse via Fermat's little theorem (p is prime).
  def mod_inverse(a, m)
    a_mod = ((a % m) + m) % m
    a_mod.pow(m - 2, m)
  end
  private_class_method :mod_inverse

  # Double a point on secp256k1.
  #
  # @param px [Integer] x coordinate
  # @param py [Integer] y coordinate
  # @return [Array<Integer>] [rx, ry]
  def ec_double(px, py)
    s  = (3 * px * px * mod_inverse(2 * py, EC_P)) % EC_P
    rx = ((s * s - 2 * px) % EC_P + EC_P) % EC_P
    ry = ((s * (px - rx) - py) % EC_P + EC_P) % EC_P
    [rx, ry]
  end

  # Add two distinct points on secp256k1.
  #
  # Falls through to ec_double when the two points are equal.
  #
  # @return [Array<Integer>] [rx, ry]
  def ec_add(p1x, p1y, p2x, p2y)
    return ec_double(p1x, p1y) if p1x == p2x && p1y == p2y

    s  = ((p2y - p1y) * mod_inverse(p2x - p1x, EC_P) % EC_P + EC_P) % EC_P
    rx = ((s * s - p1x - p2x) % EC_P + EC_P) % EC_P
    ry = ((s * (p1x - rx) - p1y) % EC_P + EC_P) % EC_P
    [rx, ry]
  end

  # Scalar multiply a point on secp256k1 using double-and-add.
  #
  # @param px [Integer] x coordinate of base point
  # @param py [Integer] y coordinate of base point
  # @param k  [Integer] scalar
  # @return [Array<Integer>] [rx, ry]
  def ec_mul(px, py, k)
    k = ((k % EC_N) + EC_N) % EC_N
    rx = ry = nil
    qx, qy = px, py
    while k > 0
      if k & 1 == 1
        if rx.nil?
          rx, ry = qx, qy
        else
          rx, ry = ec_add(rx, ry, qx, qy)
        end
      end
      qx, qy = ec_double(qx, qy)
      k >>= 1
    end
    [rx, ry]
  end

  # Scalar multiply the secp256k1 generator point.
  #
  # @param k [Integer] scalar
  # @return [Array<Integer>] [rx, ry]
  def ec_mul_gen(k)
    ec_mul(EC_GX, EC_GY, k)
  end

  # Encode a curve point as a 128-character hex string (x || y, 32 bytes each).
  #
  # Matches the Runar +Point+ type: "%064x%064x" % [x, y].
  #
  # @param x [Integer]
  # @param y [Integer]
  # @return [String] 128-character hex string
  def encode_point(x, y)
    format('%064x%064x', x, y)
  end

  # ---------------------------------------------------------------------------
  # WOTS+ helpers
  # ---------------------------------------------------------------------------

  WOTS_W    = 16
  WOTS_N    = 32
  WOTS_LEN1 = 64
  WOTS_LEN2 = 3
  WOTS_LEN  = WOTS_LEN1 + WOTS_LEN2

  # One step of the WOTS+ chain function.
  #
  # F(pubSeed || chainIdx_byte || stepIdx_byte || msg) — matches the on-chain
  # script which uses 1-byte indices in a single 66-byte hash.
  def wots_chain(x, start, steps, pub_seed, chain_idx)
    tmp = x.dup
    (start...(start + steps)).each do |i|
      tmp = Digest::SHA256.digest(pub_seed + chain_idx.chr + i.chr + tmp)
    end
    tmp
  end
  private_class_method :wots_chain

  # Generate a WOTS+ keypair.
  #
  # @param seed     [String] binary seed (any length)
  # @param pub_seed [String] binary public seed (any length)
  # @return [Hash] with keys :sk (Array of binary strings), :pk (hex String),
  #                :pub_seed (binary String)
  def wots_keygen(seed, pub_seed)
    sk = Array.new(WOTS_LEN) do |i|
      Digest::SHA256.digest(seed + [i].pack('N'))
    end

    pk_parts = sk.each_with_index.map do |ski, i|
      wots_chain(ski, 0, WOTS_W - 1, pub_seed, i)
    end

    all_pk   = pk_parts.join
    pk_root  = Digest::SHA256.digest(all_pk)
    pk_bytes = pub_seed + pk_root

    { sk: sk, pk: pk_bytes.unpack1('H*'), pub_seed: pub_seed }
  end

  # Sign a message with WOTS+.
  #
  # @param msg      [String] binary message
  # @param sk       [Array<String>] secret key (array of 32-byte binary strings)
  # @param pub_seed [String] binary public seed
  # @return [String] hex-encoded signature (WOTS_LEN × WOTS_N bytes)
  def wots_sign(msg, sk, pub_seed)
    msg_hash    = Digest::SHA256.digest(msg)
    msg_digits  = wots_extract_digits(msg_hash)
    csum_digits = wots_checksum_digits(msg_digits)
    all_digits  = msg_digits + csum_digits

    sig_parts = sk.each_with_index.map do |ski, i|
      wots_chain(ski, 0, all_digits[i], pub_seed, i)
    end

    sig_parts.join.unpack1('H*')
  end

  def wots_extract_digits(msg_hash)
    digits = []
    msg_hash.each_byte do |byte|
      digits << (byte >> 4)
      digits << (byte & 0x0F)
    end
    digits
  end
  private_class_method :wots_extract_digits

  def wots_checksum_digits(msg_digits)
    csum = msg_digits.sum { |d| WOTS_W - 1 - d }
    digits = Array.new(WOTS_LEN2, 0)
    c = csum
    (WOTS_LEN2 - 1).downto(0) do |i|
      digits[i] = c % WOTS_W
      c /= WOTS_W
    end
    digits
  end
  private_class_method :wots_checksum_digits

  # ---------------------------------------------------------------------------
  # Rabin helpers
  # ---------------------------------------------------------------------------

  # Generate a deterministic Rabin keypair for testing.
  #
  # Uses 130-bit primes matching the TypeScript helper.
  # n must be > 2^256 so (sig² + padding) % n has the same byte width as
  # SHA-256 output — otherwise OP_EQUALVERIFY fails.
  #
  # @return [Hash] with keys :p, :q, :n (integers)
  def generate_rabin_key_pair
    p_val = 1361129467683753853853498429727072846227
    q_val = 1361129467683753853853498429727082846007
    { p: p_val, q: q_val, n: p_val * q_val }
  end

  # Rabin-sign a message.
  #
  # On-chain verification: (sig² + padding) mod n === hash mod n
  #
  # @param msg_bytes [String] binary message
  # @param kp        [Hash]   key pair with :p, :q, :n
  # @return [Hash] with keys :sig (Integer) and :padding (Integer)
  # @raise [RuntimeError] if no valid padding is found within 1000 attempts
  def rabin_sign(msg_bytes, kp)
    p_val, q_val, n = kp[:p], kp[:q], kp[:n]
    h        = Digest::SHA256.digest(msg_bytes)
    hash_bn  = buffer_to_unsigned_le(h)

    1000.times do |padding|
      target = (hash_bn - padding) % n
      target += n if target < 0
      next unless quadratic_residue?(target, p_val) && quadratic_residue?(target, q_val)

      sp  = target.pow((p_val + 1) / 4, p_val)
      sq  = target.pow((q_val + 1) / 4, q_val)
      sig = chinese_remainder(sp, p_val, sq, q_val)

      return { sig: sig, padding: padding } if (sig * sig + padding) % n == hash_bn % n

      sig_alt = n - sig
      return { sig: sig_alt, padding: padding } if (sig_alt * sig_alt + padding) % n == hash_bn % n
    end

    raise 'Rabin sign: no valid padding found within 1000 attempts'
  end

  # Interpret bytes as an unsigned little-endian integer (matches Bitcoin Script).
  def buffer_to_unsigned_le(buf)
    result = 0
    buf.each_byte.with_index { |byte, i| result += byte << (i * 8) }
    result
  end
  private_class_method :buffer_to_unsigned_le

  # Euler criterion: check if a is a quadratic residue mod p.
  def quadratic_residue?(a, p_val)
    return true if a % p_val == 0

    a.pow((p_val - 1) / 2, p_val) == 1
  end
  private_class_method :quadratic_residue?

  # Chinese Remainder Theorem: find x s.t. x ≡ a1 (mod m1) and x ≡ a2 (mod m2).
  def chinese_remainder(a1, m1, a2, m2)
    m  = m1 * m2
    p1 = m2.pow(m1 - 2, m1)
    p2 = m1.pow(m2 - 2, m2)
    (a1 * m2 * p1 + a2 * m1 * p2) % m
  end
  private_class_method :chinese_remainder
end

# ---------------------------------------------------------------------------
# RSpec configuration
# ---------------------------------------------------------------------------

RSpec.configure do |config|
  config.include IntegrationHelpers
  config.include NodeRejection

  config.before(:suite) do
    unless IntegrationHelpers.node_available?
      raise 'BSV regtest node not available. Integration tests require a live node. ' \
            'Start with: cd integration && ./regtest.sh start'
    end
    info = IntegrationHelpers.rpc_call('getblockchaininfo')
    raise "SAFETY: Connected to #{info['chain']}, not regtest!" unless info['chain'] == 'regtest'
    # Ensure at least 101 blocks exist for coinbase maturity
    count = IntegrationHelpers.rpc_call('getblockcount') rescue 0
    IntegrationHelpers.mine(101 - count) if count < 101
  end
end
