# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'
require 'runar/ecdsa'
require 'digest'
require 'tmpdir'

# F-0083 -- prepare_call returned an EMPTY sighash for a stateless method with
# Sig params and no checkPreimage (P2PKH unlock, multisig), so an external
# signer driving prepare_call / finalize_call had nothing to sign.
#
# Proves: PreparedCall#sighash is hash256 of the BIP-143 ALL|FORKID preimage
# of input 0 over the FULL locking script (built with SDK.compute_op_push_tx_preimage,
# the hand-written BIP-143 pinned against @bsv/sdk vectors by the bip143 interop
# spec); a sign_hash wallet's signature over it verifies against that digest;
# finalize_call with it yields the same bytes call() broadcasts with the same
# key (RFC 6979); both Sigs of a two-key method sign the one digest; and the
# Sig-only method of a contract whose OTHER method uses checkPreimage (so it
# carries an OP_CODESEPARATOR) signs the full script.
# The P2PKH, terminal P2PKH and Mixed txs are also byte-compared with call().
# The two-Sig case has no independent check: its expected digest comes from
# the same helper the fix uses, and call() cannot sign with two keys.
# Does not prove script execution: Ruby ships no interpreter. Nor the
# stateless WITH-checkPreimage digest (unchanged).
# rubocop:disable RSpec/DescribeClass
RSpec.describe 'F-0083 -- prepare_call sighash for stateless Sig methods without checkPreimage' do
  # rubocop:enable RSpec/DescribeClass
  key_a = "#{'00' * 31}07"
  key_b = "#{'00' * 31}09"

  p2pkh_src = <<~TS
    class P2PKH extends SmartContract {
      readonly pubKeyHash: Addr;
      constructor(pubKeyHash: Addr) { super(pubKeyHash); this.pubKeyHash = pubKeyHash; }
      public unlock(sig: Sig, pubKey: PubKey): void {
        assert(hash160(pubKey) === this.pubKeyHash);
        assert(checkSig(sig, pubKey));
      }
    }
  TS

  two_sig_src = <<~TS
    class TwoSig extends SmartContract {
      readonly a: PubKey;
      readonly b: PubKey;
      constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }
      public unlock(sigA: Sig, sigB: Sig): void {
        assert(checkSig(sigA, this.a));
        assert(checkSig(sigB, this.b));
      }
    }
  TS

  mixed_src = <<~TS
    class Mixed extends SmartContract {
      readonly owner: PubKey;
      constructor(owner: PubKey) { super(owner); this.owner = owner; }
      public cov(txPreimage: SigHashPreimage): void {
        assert(checkPreimage(txPreimage));
      }
      public a(sig: Sig): void {
        assert(checkSig(sig, this.owner));
      }
    }
  TS

  def f0083_artifact(name, src)
    compiler_lib = File.expand_path('../../../../compilers/ruby/lib', __dir__)
    $LOAD_PATH.unshift(compiler_lib) unless $LOAD_PATH.include?(compiler_lib)
    require 'runar_compiler'
    Dir.mktmpdir do |dir|
      path = File.join(dir, "#{name}.runar.ts")
      File.write(path, src)
      Runar::SDK::RunarArtifact.from_json(RunarCompiler.artifact_to_json(RunarCompiler.compile_from_source(path)))
    end
  end

  def f0083_pub(key)
    Runar::SDK::LocalSigner.new(key).get_public_key
  end

  # A contract UTXO the provider knows, a funding coin, and the contract.
  def f0083_setup(art, ctor, key)
    signer = Runar::SDK::LocalSigner.new(key)
    locking_hex = Runar::SDK::RunarContract.new(art, ctor).get_locking_script
    primary = Runar::SDK::Utxo.new(txid: 'aa' * 32, output_index: 0, satoshis: 50_000, script: locking_hex)
    provider = Runar::SDK::MockProvider.new
    provider.add_utxo(signer.get_address, Runar::SDK::Utxo.new(
                                            txid: 'bb' * 32, output_index: 0, satoshis: 100_000,
                                            script: Runar::SDK.build_p2pkh_script(signer.get_address)
                                          ))
    provider.add_contract_utxo(locking_hex, primary)
    [Runar::SDK::RunarContract.from_utxo(art, primary), provider, signer, primary]
  end

  def f0083_expected_digest(tx_hex, utxo)
    pre = Runar::SDK.compute_op_push_tx_preimage(tx_hex, 0, utxo.script, utxo.satoshis, -1, 0x41)
    Digest::SHA256.hexdigest(Digest::SHA256.digest([pre].pack('H*')))
  end

  def f0083_prepare_sign_finalize(contract, provider, signer, utxo, method, args, keys)
    prepared = contract.prepare_call(method, args, provider, signer)
    expect(prepared.sig_indices.length).to eq(keys.length)
    want = f0083_expected_digest(prepared.tx_hex, utxo)
    expect(prepared.sighash).to eq(want)
    digest = [prepared.sighash].pack('H*')
    sigs = {}
    prepared.sig_indices.each_with_index do |idx, i|
      der = Runar::ECDSA.ecdsa_sign(keys[i].to_i(16), digest)
      expect(Runar::ECDSA.ecdsa_verify(der, [f0083_pub(keys[i])].pack('H*'), [want].pack('H*'))).to be true
      sigs[idx] = "#{der.unpack1('H*')}41"
    end
    contract.finalize_call(prepared, sigs, provider)
    provider.get_broadcasted_txs.last
  end

  it 'P2PKH unlock: sighash is the input-0 ALL|FORKID digest and finalize_call equals call()' do
    art = f0083_artifact('P2PKH', p2pkh_src)
    pkh = Digest::RMD160.hexdigest(Digest::SHA256.digest([f0083_pub(key_a)].pack('H*')))

    c, p, s, u = f0083_setup(art, [pkh], key_a)
    ext_tx = f0083_prepare_sign_finalize(c, p, s, u, 'unlock', [nil, nil], [key_a])

    c2, p2, s2, = f0083_setup(art, [pkh], key_a)
    c2.call('unlock', [nil, nil], p2, s2)
    expect(ext_tx).to eq(p2.get_broadcasted_txs.last)
  end

  it 'two-Sig unlock: both Sigs sign the one sighash' do
    art = f0083_artifact('TwoSig', two_sig_src)
    c, p, s, u = f0083_setup(art, [f0083_pub(key_a), f0083_pub(key_b)], key_a)
    f0083_prepare_sign_finalize(c, p, s, u, 'unlock', [nil, nil], [key_a, key_b])
  end

  it 'Mixed: the Sig-only method of a contract with a checkPreimage method signs the full script' do
    art = f0083_artifact('Mixed', mixed_src)
    c, p, s, u = f0083_setup(art, [f0083_pub(key_a)], key_a)
    ext_tx = f0083_prepare_sign_finalize(c, p, s, u, 'a', [nil], [key_a])

    c2, p2, s2, = f0083_setup(art, [f0083_pub(key_a)], key_a)
    c2.call('a', [nil], p2, s2)
    expect(ext_tx).to eq(p2.get_broadcasted_txs.last)
  end

  it 'P2PKH unlock with terminal_outputs: same digest on the terminal prepare path; finalize_call equals call()' do
    art = f0083_artifact('P2PKH', p2pkh_src)
    pkh = Digest::RMD160.hexdigest(Digest::SHA256.digest([f0083_pub(key_a)].pack('H*')))
    opts = Runar::SDK::CallOptions.new(
      terminal_outputs: [Runar::SDK::TerminalOutput.new(script_hex: Runar::SDK.build_p2pkh_script(f0083_pub(key_a)),
                                                        satoshis: 40_000)]
    )

    c, p, s, u = f0083_setup(art, [pkh], key_a)
    prepared = c.prepare_call('unlock', [nil, nil], p, s, opts)
    expect(prepared.sighash).to eq(f0083_expected_digest(prepared.tx_hex, u))
    der = Runar::ECDSA.ecdsa_sign(key_a.to_i(16), [prepared.sighash].pack('H*'))
    c.finalize_call(prepared, { prepared.sig_indices[0] => "#{der.unpack1('H*')}41" }, p)

    c2, p2, s2, = f0083_setup(art, [pkh], key_a)
    c2.call('unlock', [nil, nil], p2, s2, opts)
    expect(p.get_broadcasted_txs.last).to eq(p2.get_broadcasted_txs.last)
  end

  # F1 (review r1): a stateless method with no SigHashPreimage param that still
  # EXECUTES an OP_CODESEPARATOR (checkPreimage on a ByteString) needs the
  # post-separator subscript, which the SDK cannot determine without a covenant
  # preimage. prepare_call must leave sighash EMPTY (fail closed) on both
  # prepare paths. Only the CALLED method's separators count: Sig-only methods
  # before, between and after other methods' separators (behind a
  # constructor-arg push) keep their digest, and finalize_call equals call().
  # Does not prove: the parent_stateful arm of the helper (unreachable here),
  # or script execution (Ruby ships no interpreter).
  f1_src = <<~TS
    class F1 extends SmartContract {
      readonly owner: PubKey;
      constructor(owner: PubKey) { super(owner); this.owner = owner; }
      public a(pre: ByteString, sig: Sig): void {
        assert(checkPreimage(pre));
        assert(checkSig(sig, this.owner));
      }
    }
  TS

  order_src = <<~TS
    class Order extends SmartContract {
      readonly owner: PubKey;
      constructor(owner: PubKey) { super(owner); this.owner = owner; }
      public first(sig: Sig): void { assert(checkSig(sig, this.owner)); }
      public cov(txPreimage: SigHashPreimage): void { assert(checkPreimage(txPreimage)); }
      public mid(sig: Sig): void { assert(checkSig(sig, this.owner)); }
      public f1(pre: ByteString, sig: Sig): void {
        assert(checkPreimage(pre));
        assert(checkSig(sig, this.owner));
      }
      public last(sig: Sig): void { assert(checkSig(sig, this.owner)); }
    }
  TS

  def f0083_expect_empty_both_paths(contract, provider, signer, method, owner_pub)
    prepared = contract.prepare_call(method, ['00', nil], provider, signer)
    expect(prepared.sig_indices).to eq([1])
    expect(prepared.sighash).to eq('')
    opts = Runar::SDK::CallOptions.new(
      terminal_outputs: [Runar::SDK::TerminalOutput.new(script_hex: Runar::SDK.build_p2pkh_script(owner_pub),
                                                        satoshis: 40_000)]
    )
    expect(contract.prepare_call(method, ['00', nil], provider, signer, opts).sighash).to eq('')
  end

  it 'F1: a single method that executes an OP_CODESEPARATOR with no covenant preimage leaves sighash empty' do
    art = f0083_artifact('F1', f1_src)
    expect(art.code_separator_indices.length).to eq(1)
    c, p, s, = f0083_setup(art, [f0083_pub(key_a)], key_a)
    f0083_expect_empty_both_paths(c, p, s, 'a', f0083_pub(key_a))
  end

  it 'ordering: only the CALLED method separators matter' do
    art = f0083_artifact('Order', order_src)
    expect(art.code_separator_indices.length).to eq(2)
    %w[first mid last].each do |m|
      c, p, s, u = f0083_setup(art, [f0083_pub(key_a)], key_a)
      ext_tx = f0083_prepare_sign_finalize(c, p, s, u, m, [nil], [key_a])
      c2, p2, s2, = f0083_setup(art, [f0083_pub(key_a)], key_a)
      c2.call(m, [nil], p2, s2)
      expect(ext_tx).to eq(p2.get_broadcasted_txs.last)
    end
    c, p, s, = f0083_setup(art, [f0083_pub(key_a)], key_a)
    f0083_expect_empty_both_paths(c, p, s, 'f1', f0083_pub(key_a))
  end
end
