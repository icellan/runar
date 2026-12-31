# frozen_string_literal: true

# PriceBet unit tests.
#
# Tests the PriceBet contract business logic directly (no on-chain deployment).
# Rabin signing and verification use the same deterministic test keypair as
# the TypeScript and Go test suites. ECDSA check_sig uses real signatures from
# Runar::TestKeys.

require 'spec_helper'
require 'digest'
require 'json'
require 'open3'
require 'rbconfig'
require 'tmpdir'
require_relative 'compiler_runner'
require_relative 'price_input'
require_relative 'PriceBet.runar.rb'

# ---------------------------------------------------------------------------
# Rabin helpers (mirrors integration/ruby/spec/spec_helper.rb)
# ---------------------------------------------------------------------------

def buffer_to_unsigned_le(buf)
  result = 0
  buf.each_byte.with_index { |byte, i| result += byte << (i * 8) }
  result
end

def quadratic_residue?(a, p_val)
  return true if a % p_val == 0

  a.pow((p_val - 1) / 2, p_val) == 1
end

def chinese_remainder(a1, m1, a2, m2)
  m  = m1 * m2
  p1 = m2.pow(m1 - 2, m1)
  p2 = m1.pow(m2 - 2, m2)
  (a1 * m2 * p1 + a2 * m1 * p2) % m
end

# DEMO ONLY -- DO NOT USE IN PRODUCTION.
# These are 130-bit test primes (~65-bit security). For production, use
# OpenSSL::BN.generate_prime(512, true) for each prime (512-bit primes give
# roughly 128-bit security against factoring attacks).
#
# Generate the deterministic Rabin test keypair.
# Uses 130-bit primes matching the TypeScript and Go helpers.
def generate_demo_rabin_key_pair
  p_val = 1361129467683753853853498429727072846227
  q_val = 1361129467683753853853498429727082846007
  { p: p_val, q: q_val, n: p_val * q_val }
end

# Sign a binary message with a Rabin keypair.
# Returns { sig: Integer, padding: Integer }.
def rabin_sign(msg_bytes, kp)
  p_val = kp[:p]
  q_val = kp[:q]
  n     = kp[:n]
  h        = Digest::SHA256.digest(msg_bytes)
  hash_bn  = buffer_to_unsigned_le(h)

  1000.times do |padding|
    target = (hash_bn - padding) % n
    # Ruby % is always non-negative for positive modulus -- no adjustment needed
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

# Convert a non-negative integer to an unsigned little-endian hex string.
# This matches Bitcoin Script's LE byte representation used throughout Runar.
def int_to_unsigned_le_hex(n)
  return '00' if n.zero?

  bytes = []
  v = n
  while v > 0
    bytes << (v & 0xFF)
    v >>= 8
  end
  bytes.map { |b| format('%02x', b) }.join
end

# Encode a price as 8-byte little-endian binary — matches num2bin(price, 8).
# Used to produce the message bytes that the Rabin oracle signs.
def price_to_msg_bytes(price)
  result = Array.new(8, 0)
  v = price
  8.times do |i|
    result[i] = v & 0xFF
    v >>= 8
  end
  result.pack('C*')
end

# Sign a price with the Rabin keypair and return { rabin_sig_hex:, padding_hex: }.
def sign_price(price, kp)
  msg_bytes = price_to_msg_bytes(price)
  result    = rabin_sign(msg_bytes, kp)
  {
    rabin_sig_hex: int_to_unsigned_le_hex(result[:sig]),
    padding_hex:   int_to_unsigned_le_hex(result[:padding])
  }
end

# ---------------------------------------------------------------------------
# Shared test fixtures
# ---------------------------------------------------------------------------

RABIN_KP      = generate_demo_rabin_key_pair.freeze
ORACLE_PUB_HEX = int_to_unsigned_le_hex(RABIN_KP[:n]).freeze
STRIKE_PRICE  = 50_000

ALICE_PUB = Runar::TestKeys::ALICE.pub_key.freeze
BOB_PUB   = Runar::TestKeys::BOB.pub_key.freeze
ALICE_SIG = Runar::TestKeys::ALICE.test_sig.freeze
BOB_SIG   = Runar::TestKeys::BOB.test_sig.freeze

def make_bet
  PriceBet.new(ALICE_PUB, BOB_PUB, ORACLE_PUB_HEX, STRIKE_PRICE)
end

# ---------------------------------------------------------------------------
# Specs
# ---------------------------------------------------------------------------

RSpec.describe PriceBet do
  describe '#settle' do
    it 'succeeds when price exceeds strike (Alice wins)' do
      signed = sign_price(60_000, RABIN_KP)

      expect do
        make_bet.settle(60_000, signed[:rabin_sig_hex], signed[:padding_hex], ALICE_SIG, BOB_SIG)
      end.not_to raise_error
    end

    it 'succeeds when price is below strike (Bob wins)' do
      signed = sign_price(30_000, RABIN_KP)

      expect do
        make_bet.settle(30_000, signed[:rabin_sig_hex], signed[:padding_hex], ALICE_SIG, BOB_SIG)
      end.not_to raise_error
    end

    it 'fails when the oracle public key is wrong' do
      # Sign with the correct key but construct the contract with a different modulus.
      # Adding 1 to n produces a value that is not the actual Rabin modulus, so the
      # verify_rabin_sig check fails even though the signature itself is valid.
      wrong_n_hex = int_to_unsigned_le_hex(RABIN_KP[:n] + 1)

      bet    = PriceBet.new(ALICE_PUB, BOB_PUB, wrong_n_hex, STRIKE_PRICE)
      signed = sign_price(60_000, RABIN_KP)

      expect do
        bet.settle(60_000, signed[:rabin_sig_hex], signed[:padding_hex], ALICE_SIG, BOB_SIG)
      end.to raise_error(RuntimeError, 'runar: assertion failed')
    end

    # L1: Oracle signatures are replayable across contracts with the same oracle key.
    # This is a documented limitation of Rabin signatures — the oracle signs a price
    # value, not a contract-specific commitment.
    it 'oracle sig is replayable on another contract with same oracle key (documented limitation)' do
      signed = sign_price(60_000, RABIN_KP)
      # Same oracle key, different strike price — the same oracle signature still satisfies
      # the on-chain verification because verify_rabin_sig only checks sig² + pad ≡ hash(msg).
      bet2 = PriceBet.new(ALICE_PUB, BOB_PUB, ORACLE_PUB_HEX, 30_000)

      expect do
        bet2.settle(60_000, signed[:rabin_sig_hex], signed[:padding_hex], ALICE_SIG, BOB_SIG)
      end.not_to raise_error
    end

    # L2: The losing party's signature is not verified by the contract.
    it 'settle: alice wins even when bob_sig is invalid' do
      # When price > strike Alice wins; bob_sig is present for stack alignment but
      # the contract does not call checkSig on it.
      signed    = sign_price(60_000, RABIN_KP)
      dummy_sig = int_to_unsigned_le_hex(0)

      expect do
        make_bet.settle(60_000, signed[:rabin_sig_hex], signed[:padding_hex], ALICE_SIG, dummy_sig)
      end.not_to raise_error
    end

    it 'settle: bob wins even when alice_sig is invalid' do
      # When price <= strike Bob wins; alice_sig is present for stack alignment but
      # the contract does not call checkSig on it.
      signed    = sign_price(30_000, RABIN_KP)
      dummy_sig = int_to_unsigned_le_hex(0)

      expect do
        make_bet.settle(30_000, signed[:rabin_sig_hex], signed[:padding_hex], dummy_sig, BOB_SIG)
      end.not_to raise_error
    end

    # F-1128: each case below breaks one guard and keeps every other input
    # valid. CHARLIE's signature is well formed but by the wrong key.
    [[60_000, :alice], [30_000, :bob], [STRIKE_PRICE, :bob]].each do |price, winner|
      it "rejects a settlement at #{price} without a valid #{winner} signature" do
        signed = sign_price(price, RABIN_KP)
        wrong  = Runar::TestKeys::CHARLIE.test_sig
        sigs   = winner == :alice ? [wrong, BOB_SIG] : [ALICE_SIG, wrong]

        expect do
          make_bet.settle(price, signed[:rabin_sig_hex], signed[:padding_hex], *sigs)
        end.to raise_error(RuntimeError, 'runar: assertion failed')
      end
    end

    it 'rejects a zero price that the oracle attested' do
      signed = sign_price(0, RABIN_KP)

      expect do
        make_bet.settle(0, signed[:rabin_sig_hex], signed[:padding_hex], ALICE_SIG, BOB_SIG)
      end.to raise_error(RuntimeError, 'runar: assertion failed')
    end

    it 'rejects an attestation of a different price' do
      signed = sign_price(70_000, RABIN_KP)

      expect do
        make_bet.settle(60_000, signed[:rabin_sig_hex], signed[:padding_hex], ALICE_SIG, BOB_SIG)
      end.to raise_error(RuntimeError, 'runar: assertion failed')
    end
  end

  describe 'compile check' do
    it 'compiles PriceBet.runar.rb through the Runar compiler pipeline' do
      json = compile_contract('PriceBet.runar.rb')
      artifact = JSON.parse(json)

      expect(artifact['contractName']).to eq('PriceBet')
      expect(artifact['script']).to be_a(String)
      expect(artifact['script'].length).to be > 0
    end
  end

  describe '#cancel' do
    it 'succeeds when both signatures are valid' do
      expect do
        make_bet.cancel(ALICE_SIG, BOB_SIG)
      end.not_to raise_error
    end

    it 'fails when the alice signature is wrong' do
      wrong_sig = Runar::TestKeys::CHARLIE.test_sig

      expect do
        make_bet.cancel(wrong_sig, BOB_SIG)
      end.to raise_error(RuntimeError, 'runar: assertion failed')
    end

    it 'fails when the bob signature is wrong' do
      wrong_sig = Runar::TestKeys::CHARLIE.test_sig

      expect do
        make_bet.cancel(ALICE_SIG, wrong_sig)
      end.to raise_error(RuntimeError, 'runar: assertion failed')
    end
  end
end

# ---------------------------------------------------------------------------
# F-0325: the compiler subprocess wrapper shared by spec_helper.rb and
# regtest_demo.rb must return stdout alone. A compiler that exits 0, prints
# valid artifact JSON and ALSO writes a warning to stderr (RubyGems/bundler
# do exactly that) used to yield a merged stream that JSON.parse rejected.
#
# Proves: stdout is returned unpolluted by stderr on success, and a failing
# compiler's stderr and stdout are both in the raised message. Does not
# prove: anything about the real compiler binary (compile_contract above
# covers that).
# ---------------------------------------------------------------------------
RSpec.describe 'compiler runner (F-0325)' do
  def stub_compiler(dir, body)
    path = File.join(dir, 'stub-compiler.rb')
    File.write(path, body)
    path
  end

  it 'returns only stdout when the compiler also warns on stderr' do
    Dir.mktmpdir do |dir|
      stub = stub_compiler(dir, <<~RUBY)
        warn 'warning: bundler: something noisy on stderr'
        puts '{"contractName":"Stub","script":"51"}'
      RUBY
      out = run_ruby_compiler('ignored.runar.rb', compiler_bin: stub)
      expect(JSON.parse(out)).to eq('contractName' => 'Stub', 'script' => '51')
    end
  end

  it 'includes stdout and stderr in the error when the compiler fails' do
    Dir.mktmpdir do |dir|
      stub = stub_compiler(dir, <<~RUBY)
        puts 'partial-stdout'
        warn 'the-real-diagnostic'
        exit 1
      RUBY
      expect { run_ruby_compiler('Foo.runar.rb', compiler_bin: stub) }
        .to raise_error(RuntimeError, /Compilation failed.*partial-stdout.*the-real-diagnostic/m)
    end
  end
end

# ---------------------------------------------------------------------------
# F-0337: the regtest demo prompt and oracle signer.
#
# Proves: parse_price_answer accepts -1 and whole prices 1..100000 and rejects
# blank, 0, fractions, signs other than -1 and out-of-range values (the
# demo's CLI argument goes through the same parser); sign_exact_price signs
# the entered price once and turns a signing failure into an error that names
# the price instead of trying a nearby one. Does not prove: that
# regtest_demo.rb wires them in (the demo needs a live regtest node; a static
# check in examples/end2end-example/ts/regtest-demo-exact-price.test.ts
# covers the removal of the digest filter).
# ---------------------------------------------------------------------------
RSpec.describe 'regtest demo price input (F-0337)' do
  it 'accepts the cancel sentinel and whole prices in range' do
    expect(parse_price_answer('-1')).to eq(-1)
    expect(parse_price_answer(' 1 ')).to eq(1)
    expect(parse_price_answer('50000')).to eq(50_000)
    expect(parse_price_answer('100000')).to eq(100_000)
  end

  it 'rejects blank, nil, zero, fractions, other signs, hex and out-of-range input' do
    ['', '   ', nil, '0', '00', '-0', '-2', '+5', '1.5', '1e3', '0x10', '100001', 'abc'].each do |bad|
      expect(parse_price_answer(bad)).to be_nil, "expected #{bad.inspect} to be rejected"
    end
  end

  it 'signs exactly the entered price once' do
    seen = []
    out = sign_exact_price(60_002) { |p| seen << p; "sig:#{p}" }
    expect(seen).to eq([60_002])
    expect(out).to eq(price: 60_002, signature: 'sig:60002')
  end

  it 'turns a signing failure into an error naming the price, never a nearby price' do
    seen = []
    expect do
      sign_exact_price(50_000) { |p| seen << p; raise 'no QR within 1000 padding values' }
    end.to raise_error(RuntimeError, /50000.*no QR within 1000 padding values/m)
    expect(seen).to eq([50_000])
  end
end

# ---------------------------------------------------------------------------
# F-0507: loading the regtest demo runner must be inert.
#
# regtest_demo.rb used to call `main` when loaded, which queried the configured
# RPC endpoint at once, and defined top-level PROJECT_ROOT and compile_contract
# with other conventions than spec_helper.rb's (artifact vs JSON string), so
# loading both replaced the helper the compile spec uses. It runs in a child
# process so the check does not depend on what this process already loaded.
#
# Proves: with spec_helper loaded, requiring the runner prints nothing, makes no
# RPC connection, leaves spec_helper's compile_contract and PROJECT_ROOT
# alone, and exposes the runner's helpers only under RegtestDemo. Does not
# prove anything about the demo's behaviour once its entry point is called.
# ---------------------------------------------------------------------------
RSpec.describe 'regtest demo runner load (F-0507)' do
  it 'is inert and leaves the spec helper compile_contract in place' do
    script = <<~RUBY
      require 'spec_helper'
      helper_loc  = method(:compile_contract).source_location
      helper_root = PROJECT_ROOT
      require File.expand_path('regtest_demo', #{__dir__.inspect})
      abort 'compile_contract was replaced' unless method(:compile_contract).source_location == helper_loc
      abort 'PROJECT_ROOT was replaced' unless PROJECT_ROOT.equal?(helper_root)
      abort 'RegtestDemo is missing' unless defined?(RegtestDemo)
      abort 'runner helper leaked to top level' if Object.private_method_defined?(:rpc) || Object.method_defined?(:rpc)
      puts 'loaded inert'
    RUBY
    env = { 'RPC_URL' => 'http://127.0.0.1:1' } # nothing listens here; any RPC attempt fails loudly
    out, err, status = Open3.capture3(env, RbConfig.ruby, '-I', __dir__, '-e', script, chdir: __dir__)
    expect(status).to be_success, "stdout:\n#{out}\nstderr:\n#{err}"
    expect(out.strip).to eq('loaded inert')
  end
end

# ---------------------------------------------------------------------------
# Runner ordering (F-0504, F-0506): drive RegtestDemo.main against a recording
# fake RPC so the order of side effects can be asserted without a node.
#
# Proves: which RPC methods the demo calls, and in what order relative to
# compiling the contract and collecting the price. Does not prove that the
# real node accepts any transaction; the fake RPC only answers enough for the
# demo to progress.
# ---------------------------------------------------------------------------
RSpec.describe 'regtest demo ordering' do
  before(:all) { require_relative 'regtest_demo' }

  let(:rpc_calls) { [] }

  # Stands in for Runar::SDK::LocalSigner so these specs do not depend on real
  # keys.
  # Signatures are placeholders; the fake RPC never verifies them.
  let(:fake_signer_class) do
    Class.new do
      def initialize(pub_key) = @pub_key = pub_key
      def get_public_key = @pub_key
      def sign(*) = "30#{'44' * 70}41"
    end
  end

  before do
    keys = [Runar::TestKeys::ALICE.pub_key, Runar::TestKeys::BOB.pub_key]
    signer_class = fake_signer_class
    allow(Runar::SDK::LocalSigner).to receive(:new) { signer_class.new(keys.shift) }
    calls = rpc_calls
    allow(RegtestDemo).to receive(:rpc) do |method, *params|
      calls << method
      case method
      when 'getblockchaininfo' then { 'chain' => 'regtest', 'blocks' => 1 }
      else raise "unexpected RPC #{method} #{params.inspect}"
      end
    end
    @stdout, $stdout = $stdout, StringIO.new
  end

  after { $stdout = @stdout }

  # F-0504: the demo funded two temporary addresses and only then compiled the
  # contract and built its locking script, so a compiler or artifact failure
  # stranded freshly generated keys that exist only in that process.
  it 'compiles the contract before any wallet transfer' do
    allow(RegtestDemo).to receive(:run_ruby_compiler).and_raise(RuntimeError, 'forced compiler failure')

    expect { RegtestDemo.main(['60000']) }.to raise_error(RuntimeError, /forced compiler failure/)

    expect(rpc_calls).to eq(['getblockchaininfo'])
  end

  it 'builds the locking script before any wallet transfer' do
    allow(Runar::SDK::RunarContract).to receive(:new).and_raise(RuntimeError, 'forced artifact failure')

    expect { RegtestDemo.main(['60000']) }.to raise_error(RuntimeError, /forced artifact failure/)

    expect(rpc_calls).to eq(['getblockchaininfo'])
  end

  # F-0506: the price prompt used to run after the funding transaction was
  # broadcast, so closed input left a funded contract and a demo with nothing to
  # spend it with. The price (or the cancel choice) is now collected first.
  it 'exits on closed stdin before any wallet transfer or broadcast' do
    $stdin = StringIO.new('')
    begin
      expect { RegtestDemo.main([]) }.to raise_error(SystemExit) { |e| expect(e.status).not_to eq(0) }
    ensure
      $stdin = STDIN
    end

    expect(rpc_calls).to eq(['getblockchaininfo'])
  end

  it 'asks for the price before the first wallet transfer' do
    $stdin = StringIO.new("\n" * 3 + "60000\n")
    prompted_before_transfer = nil
    allow(RegtestDemo).to receive(:rpc) do |method, *_params|
      case method
      when 'getblockchaininfo' then { 'chain' => 'regtest', 'blocks' => 1 }
      when 'sendtoaddress'
        prompted_before_transfer = $stdout.string.include?('Enter the price')
        raise 'stop here: transfer reached'
      else raise "unexpected RPC #{method}"
      end
    end

    begin
      expect { RegtestDemo.main([]) }.to raise_error(RuntimeError, /transfer reached/)
    ensure
      $stdin = STDIN
    end

    expect(prompted_before_transfer).to be(true)
  end

  # F-0508 -----------------------------------------------------------------
  # The demo announced "confirmed" after a mining call without looking at the
  # node's answer, and printed "Demo complete!" after listing the spend's
  # outputs without comparing them with what it meant to pay. FakeNode below is
  # a coherent in-memory node (it decodes the raw transactions the demo
  # broadcasts and serves them back) whose confirmations and recorded outputs
  # the examples can corrupt.
  def node_rpc(node)
    allow(RegtestDemo).to receive(:rpc) { |method, *params| node.call(method, *params) }
  end

  it 'completes against a coherent node (guard for the failure cases below)' do
    node = RegtestDemoSpec::FakeNode.new
    node_rpc(node)

    RegtestDemo.main(['60000'])

    expect($stdout.string).to include('Demo complete!')
  end

  it 'completes the cancel path, checking both refund outputs' do
    node = RegtestDemoSpec::FakeNode.new
    node_rpc(node)

    RegtestDemo.main(['-1'])

    expect($stdout.string).to include('Demo complete!')
  end

  it 'cannot print Demo complete when the spend has zero confirmations' do
    node = RegtestDemoSpec::FakeNode.new(spend_confirmations: 0)
    node_rpc(node)

    expect { RegtestDemo.main(['60000']) }.to raise_error(RuntimeError, /confirmation/i)

    expect($stdout.string).not_to include('Demo complete')
  end

  it 'refuses to continue when the funding transaction has zero confirmations' do
    node = RegtestDemoSpec::FakeNode.new(funding_confirmations: 0)
    node_rpc(node)

    expect { RegtestDemo.main(['60000']) }.to raise_error(RuntimeError, /confirmation/i)

    expect(node.calls.count('sendrawtransaction')).to eq(1), 'the spend must not be broadcast'
    expect($stdout.string).not_to include('Demo complete')
  end

  it 'cannot print Demo complete when the spend pays a different amount than intended' do
    node = RegtestDemoSpec::FakeNode.new(spend_sats_delta: -1)
    node_rpc(node)

    expect { RegtestDemo.main(['60000']) }.to raise_error(RuntimeError, /outputs/i)

    expect($stdout.string).not_to include('Demo complete')
  end

  it 'cannot print Demo complete when the spend pays an unknown recipient' do
    node = RegtestDemoSpec::FakeNode.new(spend_script_override: "76a914#{'ab' * 20}88ac")
    node_rpc(node)

    expect { RegtestDemo.main(['60000']) }.to raise_error(RuntimeError, /outputs/i)

    expect($stdout.string).not_to include('Demo complete')
  end

  it 'stops before any transfer when the offline Rabin check does not match' do
    allow(RegtestDemo).to receive(:rabin_sign).and_return(sig: 1, padding: 0)

    expect { RegtestDemo.main(['60000']) }.to raise_error(RuntimeError, /Rabin/)

    expect(rpc_calls).to eq(['getblockchaininfo'])
  end
end

module RegtestDemoSpec
  # Minimal in-memory regtest node for driving RegtestDemo.main.
  class FakeNode
    BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

    attr_reader :calls

    def initialize(funding_confirmations: 1, spend_confirmations: 1, spend_sats_delta: 0, spend_script_override: nil)
      @funding_confirmations = funding_confirmations
      @spend_confirmations = spend_confirmations
      @spend_sats_delta = spend_sats_delta
      @spend_script_override = spend_script_override
      @calls = []
      @txs = {}
      @broadcast = []
      @counter = 0
    end

    def call(method, *params)
      @calls << method
      case method
      when 'getblockchaininfo' then { 'chain' => 'regtest', 'blocks' => 1 }
      when 'sendtoaddress' then wallet_transfer(*params)
      when 'sendrawtransaction' then broadcast(params[0])
      when 'generate' then mine
      when 'getrawtransaction' then fetch(params[0])
      else raise "unexpected RPC #{method} #{params.inspect}"
      end
    end

    private

    def next_txid
      @counter += 1
      format('%064x', @counter)
    end

    def vout(index, sats, script)
      { 'n' => index, 'value' => sats / 1e8, 'scriptPubKey' => { 'hex' => script } }
    end

    def wallet_transfer(address, amount)
      txid = next_txid
      @txs[txid] = { 'confirmations' => 0, 'vout' => [vout(0, (amount * 1e8).round, p2pkh_for(address))] }
      txid
    end

    def p2pkh_for(address)
      n = address.each_char.inject(0) { |acc, ch| acc * 58 + BASE58.index(ch) }
      bytes = [format('%050x', n)].pack('H*') # version + 20-byte hash + 4-byte checksum
      "76a914#{bytes[1, 20].unpack1('H*')}88ac"
    end

    def broadcast(raw_hex)
      txid = next_txid
      @broadcast << txid
      @txs[txid] = { 'confirmations' => 0, 'vout' => decode_outputs(raw_hex) }
      txid
    end

    def mine
      @txs.each do |txid, tx|
        tx['confirmations'] =
          case @broadcast.index(txid)
          when 0 then @funding_confirmations
          when 1 then @spend_confirmations
          else 1
          end
      end
      []
    end

    def fetch(txid)
      tx = Marshal.load(Marshal.dump(@txs.fetch(txid)))
      if txid == @broadcast[1]
        tx['vout'].each do |v|
          v['value'] = ((v['value'] * 1e8).round + @spend_sats_delta) / 1e8
          v['scriptPubKey']['hex'] = @spend_script_override if @spend_script_override
        end
      end
      tx
    end

    # Outputs of a transaction in the demo's own wire format (see build_raw_tx).
    def decode_outputs(raw_hex)
      b = [raw_hex].pack('H*')
      pos = 4
      read_varint = lambda do
        first = b.getbyte(pos)
        pos += 1
        next first if first < 0xFD

        width = { 0xFD => 2, 0xFE => 4, 0xFF => 8 }.fetch(first)
        value = b[pos, width].unpack1({ 2 => 'v', 4 => 'V', 8 => 'Q<' }.fetch(width))
        pos += width
        value
      end
      read_varint.call.times do
        pos += 36
        script_len = read_varint.call
        pos += script_len + 4
      end
      read_varint.call.times.map do |i|
        sats = b[pos, 8].unpack1('Q<')
        pos += 8
        len = read_varint.call
        script = b[pos, len].unpack1('H*')
        pos += len
        vout(i, sats, script)
      end
    end
  end
end

# ---------------------------------------------------------------------------
# F-0697: the runner's RPC_URL scheme decides the transport.
#
# RegtestDemo.rpc parsed RPC_URL and applied Basic authentication, but opened
# its Net::HTTP connection with only the host and port, so an https:// endpoint
# was dialled in plain HTTP. A URL that is not http(s) at all was dialled too.
#
# Proves: with a recording Net::HTTP.start, an https:// RPC_URL opens the
# connection with TLS enabled, an http:// one without it, and a URL with an
# unsupported scheme or no scheme is refused with an error naming RPC_URL
# before any connection is opened. Does not prove: certificate verification
# against a real server, or anything about a live node (Net::HTTP is stubbed).
# ---------------------------------------------------------------------------
RSpec.describe 'regtest demo RPC transport (F-0697)' do
  before(:all) { require_relative 'regtest_demo' }

  let(:started) { [] }

  before do
    recorded = started
    fake_http = Object.new
    fake_http.define_singleton_method(:request) do |_req|
      Struct.new(:body).new('{"result":42,"error":null,"id":2}')
    end
    allow(Net::HTTP).to receive(:start) do |host, port, **opts, &blk|
      recorded << { host: host, port: port, opts: opts }
      blk.call(fake_http)
    end
  end

  it 'enables TLS for an https:// endpoint' do
    stub_const('RegtestDemo::RPC_URL', 'https://node.example.test:8443')

    expect(RegtestDemo.rpc('getblockcount')).to eq(42)

    expect(started.length).to eq(1)
    expect(started.first).to include(host: 'node.example.test', port: 8443)
    expect(started.first[:opts][:use_ssl]).to be(true)
  end

  it 'keeps plain HTTP for an http:// endpoint' do
    stub_const('RegtestDemo::RPC_URL', 'http://127.0.0.1:18332')

    expect(RegtestDemo.rpc('getblockcount')).to eq(42)

    expect(started.first[:opts][:use_ssl]).to be_falsey
  end

  ['ftp://node.example.test:18332', 'localhost:18332', 'node.example.test', 'http://', '://bad'].each do |bad|
    it "refuses #{bad.inspect} before opening a connection" do
      stub_const('RegtestDemo::RPC_URL', bad)

      expect { RegtestDemo.rpc('getblockcount') }.to raise_error(RuntimeError, /RPC_URL/)

      expect(started).to be_empty
    end
  end
end

# F-0542: the demo deployed PriceBet with a 260-bit modulus whose primes are
# committed in this repository, so anyone could attest any price. Proves the
# size and freshness of the key the runner generates, nothing about the node.
RSpec.describe 'regtest demo oracle key (F-0542)' do
  before(:all) { require_relative 'regtest_demo' }

  it 'is a fresh 2048-bit key from two Blum primes' do
    first  = RegtestDemo.generate_demo_rabin_key_pair
    second = RegtestDemo.generate_demo_rabin_key_pair

    expect(first[:n].bit_length).to be >= 2047
    expect([first[:p] % 4, first[:q] % 4]).to eq([3, 3])
    expect(first[:n]).to eq(first[:p] * first[:q])
    expect(second[:n]).not_to eq(first[:n])
  end
end
