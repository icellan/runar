# frozen_string_literal: true

# F-0081: WalletProvider#get_transaction used to return
#   TransactionData.new(txid: txid, version: 1, raw: raw)
# without parsing the cached raw hex, so every transaction it returned had no
# inputs, no outputs, a hard-coded version 1 and locktime 0.
# RunarContract.from_txid through a WalletProvider therefore failed with
# "output index 0 out of range (tx has 0 outputs)", and the deploy/call paths
# handed callers a transaction with no outputs.
#
# The TS reference (packages/runar-sdk/src/providers/wallet-provider.ts,
# getTransaction) parses the cached hex and throws when it does not parse.
#
# The expected values below are what @bsv/sdk's Transaction.fromHex returns for
# the same hex (txid, version, locktime, each input's source txid / index /
# unlocking script / sequence, each output's satoshis / locking script).
#
# What this proves: the Ruby wallet provider decodes a cached 2-in/2-out raw tx
# field-for-field the same as the TS SDK, from_txid works through it, and hex
# that is not a whole transaction raises instead of yielding an empty one.
# What it does not prove: anything about txid verification of the cached hex
# against its cache key, or the overlay path of get_raw_transaction.

require 'spec_helper'
require 'runar/sdk'

RSpec.describe 'F-0081 WalletProvider#get_transaction parses the cached raw tx' do
  # version 2; inputs: (00..1f wire order, vout 0, scriptSig 51, seq ffffffff),
  # (40..5f wire order, vout 3, empty scriptSig, seq fffffffe);
  # outputs: 10000 sat "51", 546 sat P2PKH(ab*20); locktime 1000.
  RAW_HEX = '0200000002000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f' \
            '000000000151ffffffff404142434445464748494a4b4c4d4e4f505152535455565758595a5b' \
            '5c5d5e5f0300000000feffffff021027000000000000015122020000000000001976a914abab' \
            'abababababababababababababababababab88ace8030000'
  TXID = 'e2800c48c8673f5053d85747c22f4666612ab306fb91a9738b38103913f8c0f7'

  let(:provider) { Runar::SDK::WalletProvider.new(wallet: nil, signer: nil, basket: 'b') }

  it 'returns the inputs, outputs, version and locktime of the cached tx' do
    provider.cache_tx(TXID, RAW_HEX)
    tx = provider.get_transaction(TXID)

    expect(tx.txid).to eq(TXID)
    expect(tx.version).to eq(2)
    expect(tx.locktime).to eq(1000)
    expect(tx.raw).to eq(RAW_HEX)

    expect(tx.inputs.length).to eq(2)
    expect(tx.inputs[0].txid).to eq('1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100')
    expect(tx.inputs[0].output_index).to eq(0)
    expect(tx.inputs[0].script).to eq('51')
    expect(tx.inputs[0].sequence).to eq(4_294_967_295)
    expect(tx.inputs[1].txid).to eq('5f5e5d5c5b5a595857565554535251504f4e4d4c4b4a49484746454443424140')
    expect(tx.inputs[1].output_index).to eq(3)
    expect(tx.inputs[1].script).to eq('')
    expect(tx.inputs[1].sequence).to eq(4_294_967_294)

    expect(tx.outputs.length).to eq(2)
    expect(tx.outputs[0].satoshis).to eq(10_000)
    expect(tx.outputs[0].script).to eq('51')
    expect(tx.outputs[1].satoshis).to eq(546)
    expect(tx.outputs[1].script).to eq('76a914abababababababababababababababababababab88ac')
  end

  it 'lets RunarContract.from_txid restore a contract from a cached tx' do
    artifact = Runar::SDK::RunarArtifact.from_json(JSON.generate(
      version: '1.0', compilerVersion: '0.1.0', contractName: 'One',
      abi: { constructor: { params: [] },
             methods: [{ name: 'unlock', params: [], isPublic: true }] },
      script: '51', asm: 'OP_1', stateFields: [], constructorSlots: []
    ))
    provider.cache_tx(TXID, RAW_HEX)

    contract = Runar::SDK::RunarContract.from_txid(artifact, TXID, 0, provider)
    expect(contract.get_utxo.satoshis).to eq(10_000)
    expect(contract.get_utxo.script).to eq('51')
  end

  it 'raises on cached hex that is not a whole transaction instead of returning an empty tx' do
    {
      'truncated' => RAW_HEX[0, RAW_HEX.length - 8],
      'trailing bytes' => "#{RAW_HEX}00",
      'odd length' => "#{RAW_HEX}0",
      'non-hex' => RAW_HEX.sub('ffffffff', 'zzzzzzzz')
    }.each do |label, bad|
      provider.cache_tx(label, bad)
      expect { provider.get_transaction(label) }
        .to raise_error(RuntimeError, /WalletProvider/), "expected #{label} to raise"
    end
  end
end
