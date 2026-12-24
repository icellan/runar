# frozen_string_literal: true

# F-0150: WalletProvider handed back transaction bytes without checking that
# they are the transaction that was asked for.
#
#   * get_raw_transaction cached and returned whatever the overlay service sent
#     for /api/tx/<txid>/hex. A malicious or broken overlay could answer with a
#     different, well-formed transaction.
#   * get_transaction (the path RunarContract.from_txid reads) decoded the
#     cached hex under the requested txid without hashing it. Whatever was
#     cached under a txid (an overlay answer, a wallet's create_action result,
#     a caller's cache_tx) was adopted as that txid's outputs, so from_txid
#     restored a contract from attacker-chosen script and satoshis.
#
# The fix requires hash256(raw) reversed == requested txid on both paths and
# raises a "WalletProvider: ... txid mismatch" error otherwise. The overlay
# answer is checked before it is cached.
#
# Vectors: the victim tx is the F-0081 vector. The attacker tx and the coverage
# vectors were built byte by byte and cross-checked with @bsv/sdk:
#   cd packages/runar-sdk && node -e 'const {Transaction}=require("@bsv/sdk");
#     const t=Transaction.fromHex(HEX); console.log(t.id("hex"),
#     t.outputs.map(o=>[o.satoshis,o.lockingScript.toHex()]))'
# @bsv/sdk gives the same txids, satoshis and locking scripts asserted below.
#
# What this proves: a different, well-formed transaction served under a
# victim's txid is refused by from_txid / get_transaction and by the overlay
# path of get_raw_transaction (and is not cached), matching transactions are
# still returned, malformed overlay bodies raise a WalletProvider error, and
# get_transaction decodes P2PKH, OP_RETURN, a 300-byte script (0xfd length
# varint) and a zero-output tx the same as @bsv/sdk.
# A cache HIT in get_raw_transaction is verified as well, and
# deploy_with_wallet refuses a wallet create_action result whose raw_tx does
# not hash to the txid the wallet reported, before caching it.
# What it does not prove: a deploy_with_wallet result that carries no raw_tx
# is still accepted on the wallet's word (there are no bytes to check), and no
# live overlay or wallet is exercised (Net::HTTP.get_response is stubbed).

require 'spec_helper'
require 'net/http'
require 'runar/sdk'

RSpec.describe 'F-0150 WalletProvider verifies the txid of the raw tx it returns' do
  # F-0081 vector: 2-in/2-out, output 0 = 10000 sat "51".
  let(:victim_hex) do
    '0200000002000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f' \
      '000000000151ffffffff404142434445464748494a4b4c4d4e4f505152535455565758595a5b' \
      '5c5d5e5f0300000000feffffff021027000000000000015122020000000000001976a914abab' \
      'abababababababababababababababababab88ace8030000'
  end
  let(:victim_txid) { 'e2800c48c8673f5053d85747c22f4666612ab306fb91a9738b38103913f8c0f7' }

  # A different, well-formed tx: 1-in/1-out, output 0 = 10000 sat "52".
  let(:attacker_hex) do
    '01000000011111111111111111111111111111111111111111111111111111111111111111' \
      '010000000100ffffffff011027000000000000015200000000'
  end
  let(:attacker_txid) { '3245bc4ac6de07fcecb8ad314026e75439e4dbdbd4f8bfa4bf7c8c1ee3883d54' }

  let(:artifact) do
    Runar::SDK::RunarArtifact.from_json(JSON.generate(
      version: '1.0', compilerVersion: '0.1.0', contractName: 'One',
      abi: { constructor: { params: [] },
             methods: [{ name: 'unlock', params: [], isPublic: true }] },
      script: '51', asm: 'OP_1', stateFields: [], constructorSlots: []
    ))
  end

  def provider(overlay_url: nil)
    Runar::SDK::WalletProvider.new(wallet: nil, signer: nil, basket: 'b', overlay_url: overlay_url)
  end

  def stub_overlay(body)
    resp = Net::HTTPOK.new('1.1', '200', 'OK')
    resp.instance_variable_set(:@read, true)
    resp.instance_variable_set(:@body, body)
    allow(Net::HTTP).to receive(:get_response).and_return(resp)
  end

  describe 'get_transaction / RunarContract.from_txid' do
    it 'refuses a different transaction cached under the requested txid' do
      p = provider
      p.cache_tx(victim_txid, attacker_hex)
      expect { p.get_transaction(victim_txid) }
        .to raise_error(RuntimeError, /WalletProvider.*txid mismatch.*#{attacker_txid}/m)
      expect { Runar::SDK::RunarContract.from_txid(artifact, victim_txid, 0, p) }
        .to raise_error(RuntimeError, /txid mismatch/)
    end

    it 'restores the contract when the cached hex is the requested transaction' do
      p = provider
      p.cache_tx(victim_txid, victim_hex)
      contract = Runar::SDK::RunarContract.from_txid(artifact, victim_txid, 0, p)
      expect(contract.get_utxo.txid).to eq(victim_txid)
      expect(contract.get_utxo.satoshis).to eq(10_000)
      expect(contract.get_utxo.script).to eq('51')
    end

    it 'accepts an upper-case requested txid for the matching transaction' do
      p = provider
      p.cache_tx(victim_txid.upcase, victim_hex)
      expect(p.get_transaction(victim_txid.upcase).outputs.length).to eq(2)
    end
  end

  describe 'get_raw_transaction cache path' do
    it 'refuses a different transaction cached under the requested txid' do
      p = provider
      p.cache_tx(victim_txid, attacker_hex)
      expect { p.get_raw_transaction(victim_txid) }
        .to raise_error(RuntimeError, /WalletProvider.*txid mismatch.*#{attacker_txid}/m)
    end

    it 'returns the cached hex when it is the requested transaction' do
      p = provider
      p.cache_tx(victim_txid, victim_hex)
      expect(p.get_raw_transaction(victim_txid)).to eq(victim_hex)
    end
  end

  describe 'deploy_with_wallet' do
    # BRC-100 stub whose create_action reports a txid and raw_tx of its choosing.
    let(:wallet_class) do
      Class.new(Runar::SDK::WalletClient) do
        def initialize(result)
          @result = result
        end

        def create_action(description:, outputs:)
          @result
        end
      end
    end

    def deploy_with(result)
      wallet = wallet_class.new(result)
      signer = Runar::SDK::MockSigner.new
      p = Runar::SDK::WalletProvider.new(wallet: wallet, signer: signer, basket: 'b')
      contract = Runar::SDK::RunarContract.new(
        Runar::SDK::RunarArtifact.new(version: 'runar-v1.0.0-rc.1', contract_name: 'One', script: '51'), []
      )
      contract.connect(p, signer)
      [contract, p]
    end

    it 'refuses a wallet result whose raw_tx does not hash to its txid, and caches nothing' do
      contract, p = deploy_with(txid: victim_txid, raw_tx: attacker_hex)
      expect { contract.deploy_with_wallet(satoshis: 1) }
        .to raise_error(RuntimeError, /WalletProvider.*txid mismatch.*#{attacker_txid}/m)
      expect { p.get_transaction(victim_txid) }.to raise_error(RuntimeError, /not found/)
    end

    it 'caches a wallet result whose raw_tx is the reported transaction' do
      contract, p = deploy_with(txid: victim_txid, raw_tx: victim_hex)
      expect(contract.deploy_with_wallet(satoshis: 1)[:txid]).to eq(victim_txid)
      expect(p.get_raw_transaction(victim_txid)).to eq(victim_hex)
    end
  end

  describe 'get_raw_transaction overlay path' do
    it 'refuses and does not cache an overlay body that hashes to a different txid' do
      stub_overlay(attacker_hex)
      p = provider(overlay_url: 'http://overlay.invalid')
      expect { p.get_raw_transaction(victim_txid) }
        .to raise_error(RuntimeError, /WalletProvider.*txid mismatch.*#{attacker_txid}/m)
      # Not cached: a second lookup goes back to the overlay and is refused again.
      expect { p.get_raw_transaction(victim_txid) }.to raise_error(RuntimeError, /txid mismatch/)
      expect { p.get_transaction(victim_txid) }.to raise_error(RuntimeError, /not found/)
    end

    it 'returns and caches an overlay body that is the requested transaction' do
      stub_overlay("#{victim_hex}\n")
      p = provider(overlay_url: 'http://overlay.invalid')
      expect(p.get_raw_transaction(victim_txid)).to eq(victim_hex)
      expect(p.get_transaction(victim_txid).outputs[0].script).to eq('51')
    end

    {
      'empty' => '',
      'odd length' => '0100000',
      'non-hex' => 'zz' * 40,
      'short' => '0100'
    }.each do |label, body|
      it "raises a WalletProvider error on a #{label} overlay body" do
        stub_overlay(body)
        expect { provider(overlay_url: 'http://overlay.invalid').get_raw_transaction(victim_txid) }
          .to raise_error(RuntimeError, /WalletProvider/)
      end
    end
  end

  describe 'get_transaction output parsing (coverage, matches @bsv/sdk)' do
    let(:big_script) { "4d2901#{'ab' * 297}" } # 300 bytes: length varint fd2c01
    let(:multi_hex) do
      '01000000011111111111111111111111111111111111111111111111111111111111111111' \
        '010000000100ffffffff03e8030000000000001976a914' + ('cd' * 20) + '88ac' \
        '0000000000000000066a04deadbeef' \
        '8813000000000000fd2c01' + big_script + '00000000'
    end
    let(:multi_txid) { 'bc48d1153d556f18d30ba661dfdcf00fb6d533e53cc155d9c94a96047840fd62' }
    let(:zero_hex) do
      '01000000011111111111111111111111111111111111111111111111111111111111111111' \
        '010000000100ffffffff0000000000'
    end
    let(:zero_txid) { 'cb0b41047b8f2f59069975a6448886526a8c7ef17e31f0b36c72eb26390dadc2' }

    it 'decodes P2PKH, OP_RETURN and a 300-byte script output' do
      p = provider
      p.cache_tx(multi_txid, multi_hex)
      outs = p.get_transaction(multi_txid).outputs
      expect(outs.map(&:satoshis)).to eq([1000, 0, 5000])
      expect(outs[0].script).to eq("76a914#{'cd' * 20}88ac")
      expect(outs[1].script).to eq('6a04deadbeef')
      expect(outs[2].script).to eq(big_script)
    end

    it 'decodes a zero-output transaction' do
      p = provider
      p.cache_tx(zero_txid, zero_hex)
      expect(p.get_transaction(zero_txid).outputs).to eq([])
    end
  end
end
