/**
 * FungibleToken integration test — stateful contract with merge via addOutput.
 *
 * FungibleToken is a StatefulSmartContract with properties:
 *   - owner: PubKey (mutable)
 *   - balance: bigint (mutable)
 *   - mergeBalance: bigint (mutable, used for cross-input merge verification)
 *   - tokenId: ByteString (readonly)
 *
 * Methods: transfer(sig, to, amount, outputSatoshis), send(sig, to, outputSatoshis),
 *          merge(sig, otherBalance, allPrevouts, otherParentTx, outputSatoshis)
 *
 * Companion-parent merge (W8): otherParentTx authenticates the companion.
 * One-input reject is pinned by
 * packages/runar-testing/src/__tests__/w8-token-ft-solo-merge-known-broken.test.ts.
 */

import { describe, it, expect } from 'vitest';
import { compileContract } from './helpers/compile.js';
import { RunarContract } from 'runar-sdk';
import { createFundedWallet, createWallet } from './helpers/wallet.js';
import { createProvider, expectOnlyChangeRejected } from './helpers/node.js';

/**
 * Build allPrevouts hex from a list of outpoints (txid + outputIndex).
 * Each outpoint is txid in little-endian (32 bytes) + vout in little-endian (4 bytes).
 */
function buildAllPrevouts(utxos: Array<{ txid: string; outputIndex: number }>): string {
  let hex = '';
  for (const utxo of utxos) {
    // txid is displayed big-endian, reverse to little-endian
    const txidLE = utxo.txid.match(/.{2}/g)!.reverse().join('');
    // vout as 4-byte little-endian
    const voutLE = utxo.outputIndex.toString(16).padStart(8, '0')
      .match(/.{2}/g)!.reverse().join('');
    hex += txidLE + voutLE;
  }
  return hex;
}

describe('FungibleToken', () => {
  it('should compile the FungibleToken contract', () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');
    expect(artifact).toBeTruthy();
    expect(artifact.contractName).toBe('FungibleToken');
  });

  it('should deploy with owner and initial balance', async () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');

    const provider = createProvider();
    const owner = createWallet();
    const { signer } = await createFundedWallet(provider);

    const tokenIdHex = Buffer.from('TEST-TOKEN-001').toString('hex');

    // Constructor: (owner: PubKey, balance: bigint, mergeBalance: bigint, tokenId: ByteString)
    const contract = new RunarContract(artifact, [
      owner.pubKeyHex,
      1000n,
      0n,
      tokenIdHex,
    ]);

    const { txid: deployTxid } = await contract.deploy(provider, signer, {});
    expect(deployTxid).toBeTruthy();
    expect(typeof deployTxid).toBe('string');
    expect(deployTxid.length).toBe(64);
  });

  it('should deploy with zero initial balance', async () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');

    const provider = createProvider();
    const owner = createWallet();
    const { signer } = await createFundedWallet(provider);

    const tokenIdHex = Buffer.from('ZERO-BAL-TOKEN').toString('hex');

    const contract = new RunarContract(artifact, [
      owner.pubKeyHex,
      0n,
      0n,
      tokenIdHex,
    ]);

    const { txid: deployTxid } = await contract.deploy(provider, signer, {});
    expect(deployTxid).toBeTruthy();
  });

  it('should deploy with large balance', async () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');

    const provider = createProvider();
    const owner = createWallet();
    const { signer } = await createFundedWallet(provider);

    const tokenIdHex = Buffer.from('BIG-TOKEN').toString('hex');

    const contract = new RunarContract(artifact, [
      owner.pubKeyHex,
      21000000_00000000n, // 21 million * 10^8 (satoshi-scale)
      0n,
      tokenIdHex,
    ]);

    const { txid: deployTxid } = await contract.deploy(provider, signer, {});
    expect(deployTxid).toBeTruthy();
  });

  it('should send entire balance to a recipient', async () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');

    const provider = createProvider();
    const { signer, pubKeyHex } = await createFundedWallet(provider);
    const recipient = createWallet();

    const tokenIdHex = Buffer.from('SEND-TOKEN').toString('hex');

    const contract = new RunarContract(artifact, [
      pubKeyHex,
      1000n,
      0n,
      tokenIdHex,
    ]);

    await contract.deploy(provider, signer, {});

    // send(sig, to, outputSatoshis) — null Sig is auto-computed from the signer
    // No manual newState — SDK auto-computes from ANF IR
    const { txid: callTxid } = await contract.call(
      'send', [null, recipient.pubKeyHex, 1n], provider, signer,
    );
    expect(callTxid).toBeTruthy();
    expect(callTxid.length).toBe(64);
  });

  it('should reject send with wrong signer', async () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');

    const provider = createProvider();
    const { signer: ownerSigner, pubKeyHex: ownerPubKey } = await createFundedWallet(provider);
    const recipient = createWallet();

    const tokenIdHex = Buffer.from('REJECT-SEND-TOKEN').toString('hex');

    const contract = new RunarContract(artifact, [
      ownerPubKey,
      1000n,
      0n,
      tokenIdHex,
    ]);

    await contract.deploy(provider, ownerSigner, {});

    const { signer: wrongSigner } = await createFundedWallet(provider);

    // Auto-compute state, but wrong signer → checkSig fails on-chain
    await expectOnlyChangeRejected(provider, { bad: wrongSigner, good: ownerSigner }, (signer) =>
      contract.call(
        'send', [null, recipient.pubKeyHex, 1n], provider, signer,
      ),
    );
  });

  it('should transfer tokens (split into 2 outputs)', async () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');
    const provider = createProvider();
    const { signer, pubKeyHex } = await createFundedWallet(provider);
    const recipient = createWallet();
    const tokenIdHex = Buffer.from('TRANSFER-TOKEN').toString('hex');

    const contract = new RunarContract(artifact, [pubKeyHex, 1000n, 0n, tokenIdHex]);
    await contract.deploy(provider, signer, {});

    // transfer(sig, to, amount, outputSatoshis) — creates 2 outputs
    const { txid } = await contract.call(
      'transfer', [null, recipient.pubKeyHex, 300n, 1n], provider, signer,
      {
        outputs: [
          { satoshis: 1, state: { owner: recipient.pubKeyHex, balance: 300n, mergeBalance: 0n } },
          { satoshis: 1, state: { owner: pubKeyHex, balance: 700n, mergeBalance: 0n } },
        ],
      },
    );
    expect(txid).toBeTruthy();
    expect(txid.length).toBe(64);
  });

  it('should merge two token UTXOs into one', async () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');
    const provider = createProvider();
    const { signer, pubKeyHex } = await createFundedWallet(provider);
    const tokenIdHex = Buffer.from('MERGE-TOKEN').toString('hex');

    // Deploy two contracts with the same owner and tokenId
    const contract1 = new RunarContract(artifact, [pubKeyHex, 400n, 0n, tokenIdHex]);
    await contract1.deploy(provider, signer, {});

    const contract2 = new RunarContract(artifact, [pubKeyHex, 600n, 0n, tokenIdHex]);
    await contract2.deploy(provider, signer, {});

    const utxo1 = contract1.getUtxo()!;
    const utxo2 = contract2.getUtxo()!;
    const parent1 = await provider.getRawTransaction(contract1.getUtxo()!.txid);
    const parent2 = await provider.getRawTransaction(utxo2.txid);

    // merge(sig, otherBalance, allPrevouts, otherParentTx, outputSatoshis)
    const { txid } = await contract1.call(
      'merge', [null, 600n, null, parent2, 1n], provider, signer,
      {
        additionalContractInputs: [utxo2],
        additionalContractInputArgs: [[null, 400n, null, parent1, 1n]],
        outputs: [
          { satoshis: 1, state: { owner: pubKeyHex, balance: 400n, mergeBalance: 600n } },
        ],
      },
    );
    expect(txid).toBeTruthy();
    expect(txid.length).toBe(64);
  });

  it('should reject merge with inflated otherBalance (supply inflation attack)', async () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');
    const provider = createProvider();
    const { signer, pubKeyHex } = await createFundedWallet(provider);
    const tokenIdHex = Buffer.from('INFLATE-TOKEN').toString('hex');

    const contract1 = new RunarContract(artifact, [pubKeyHex, 400n, 0n, tokenIdHex]);
    await contract1.deploy(provider, signer, {});

    const contract2 = new RunarContract(artifact, [pubKeyHex, 600n, 0n, tokenIdHex]);
    await contract2.deploy(provider, signer, {});

    // Each input claims the other's balance; the honest claims are 600 and 400.
    // The claimed output agrees with input 0's args, so hashOutputs matches there.
    // Two checks refuse the lie: assert(otherPrimary + otherMerge === otherBalance)
    // on both inputs, and hashOutputs on input 1, which builds a different output.
    // Neither can be isolated with two token inputs.
    const utxo2 = contract2.getUtxo()!;
    const parent1 = await provider.getRawTransaction(contract1.getUtxo()!.txid);
    const parent2 = await provider.getRawTransaction(utxo2.txid);
    await expectOnlyChangeRejected(provider, { bad: 1600n, good: 600n }, (claimed) =>
      contract1.call(
        'merge', [null, claimed, null, parent2, 1n], provider, signer,
        {
          additionalContractInputs: [utxo2],
          additionalContractInputArgs: [[null, claimed - 200n, null, parent1, 1n]],
          outputs: [
            { satoshis: 1, state: { owner: pubKeyHex, balance: 400n, mergeBalance: claimed } },
          ],
        },
      ),
    );
  });

  it('should reject merge with deflated otherBalance', async () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');
    const provider = createProvider();
    const { signer, pubKeyHex } = await createFundedWallet(provider);
    const tokenIdHex = Buffer.from('DEFLATE-TOKEN').toString('hex');

    const contract1 = new RunarContract(artifact, [pubKeyHex, 400n, 0n, tokenIdHex]);
    await contract1.deploy(provider, signer, {});

    const contract2 = new RunarContract(artifact, [pubKeyHex, 600n, 0n, tokenIdHex]);
    await contract2.deploy(provider, signer, {});

    // Each input claims the other's balance; the honest claims are 600 and 400.
    // Three checks refuse the lie, and none can be isolated with two token inputs:
    // assert(otherPrimary + otherMerge === otherBalance) on both inputs, and on
    // input 1 also assert(otherBalance >= 0) and hashOutputs. The companion balance
    // is decoded as unsigned, so a negative claim always fails the first check too.
    const utxo2 = contract2.getUtxo()!;
    const parent1 = await provider.getRawTransaction(contract1.getUtxo()!.txid);
    const parent2 = await provider.getRawTransaction(utxo2.txid);
    await expectOnlyChangeRejected(provider, { bad: 100n, good: 600n }, (claimed) =>
      contract1.call(
        'merge', [null, claimed, null, parent2, 1n], provider, signer,
        {
          additionalContractInputs: [utxo2],
          additionalContractInputArgs: [[null, claimed - 200n, null, parent1, 1n]],
          outputs: [
            { satoshis: 1, state: { owner: pubKeyHex, balance: 400n, mergeBalance: claimed } },
          ],
        },
      ),
    );
  });

  it('should merge with one zero-balance UTXO', async () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');
    const provider = createProvider();
    const { signer, pubKeyHex } = await createFundedWallet(provider);
    const tokenIdHex = Buffer.from('ZERO-MERGE-TOKEN').toString('hex');

    const contract1 = new RunarContract(artifact, [pubKeyHex, 0n, 0n, tokenIdHex]);
    await contract1.deploy(provider, signer, {});

    const contract2 = new RunarContract(artifact, [pubKeyHex, 500n, 0n, tokenIdHex]);
    await contract2.deploy(provider, signer, {});

    const utxo2 = contract2.getUtxo()!;
    const parent1 = await provider.getRawTransaction(contract1.getUtxo()!.txid);
    const parent2 = await provider.getRawTransaction(utxo2.txid);
    const { txid } = await contract1.call(
      'merge', [null, 500n, null, parent2, 1n], provider, signer,
      {
        additionalContractInputs: [utxo2],
        additionalContractInputArgs: [[null, 0n, null, parent1, 1n]],
        outputs: [
          { satoshis: 1, state: { owner: pubKeyHex, balance: 0n, mergeBalance: 500n } },
        ],
      },
    );
    expect(txid).toBeTruthy();
    expect(txid.length).toBe(64);
  });

  it('should reject merge with wrong signer', async () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');
    const provider = createProvider();
    const { signer: ownerSigner, pubKeyHex: ownerPubKey } = await createFundedWallet(provider);
    const { signer: wrongSigner } = await createFundedWallet(provider);
    const tokenIdHex = Buffer.from('WRONG-MERGE-TOKEN').toString('hex');

    const contract1 = new RunarContract(artifact, [ownerPubKey, 400n, 0n, tokenIdHex]);
    await contract1.deploy(provider, ownerSigner, {});

    const contract2 = new RunarContract(artifact, [ownerPubKey, 600n, 0n, tokenIdHex]);
    await contract2.deploy(provider, ownerSigner, {});

    const utxo2 = contract2.getUtxo()!;
    const parent1 = await provider.getRawTransaction(contract1.getUtxo()!.txid);
    const parent2 = await provider.getRawTransaction(utxo2.txid);
    await expectOnlyChangeRejected(provider, { bad: wrongSigner, good: ownerSigner }, (signer) =>
      contract1.call(
        'merge', [null, 600n, null, parent2, 1n], provider, signer,
        {
          additionalContractInputs: [utxo2],
          additionalContractInputArgs: [[null, 400n, null, parent1, 1n]],
          outputs: [
            { satoshis: 1, state: { owner: ownerPubKey, balance: 400n, mergeBalance: 600n } },
          ],
        },
      ),
    );
  });

  it('should transfer exact balance (single output, no change)', async () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');
    const provider = createProvider();
    const { signer, pubKeyHex } = await createFundedWallet(provider);
    const recipient = createWallet();
    const tokenIdHex = Buffer.from('EXACT-TRANSFER').toString('hex');

    const contract = new RunarContract(artifact, [pubKeyHex, 1000n, 0n, tokenIdHex]);
    await contract.deploy(provider, signer, {});

    // Transfer the entire balance — only 1 output (recipient gets everything)
    const { txid } = await contract.call(
      'transfer', [null, recipient.pubKeyHex, 1000n, 1n], provider, signer,
      {
        outputs: [
          { satoshis: 1, state: { owner: recipient.pubKeyHex, balance: 1000n, mergeBalance: 0n } },
        ],
      },
    );
    expect(txid).toBeTruthy();
    expect(txid.length).toBe(64);
  });

  it('should reject transfer with inflated balance', async () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');
    const provider = createProvider();
    const { signer, pubKeyHex } = await createFundedWallet(provider);
    const recipient = createWallet();
    const tokenIdHex = Buffer.from('INFLATE-TRANSFER').toString('hex');

    const contract = new RunarContract(artifact, [pubKeyHex, 1000n, 0n, tokenIdHex]);
    await contract.deploy(provider, signer, {});

    // Bob gets 800; alice keeping 500 makes 1300 (inflated from 1000).
    await expectOnlyChangeRejected(provider, { bad: 500n, good: 200n }, (senderKeeps) =>
      contract.call(
        'transfer', [null, recipient.pubKeyHex, 800n, 1n], provider, signer,
        {
          outputs: [
            { satoshis: 1, state: { owner: recipient.pubKeyHex, balance: 800n, mergeBalance: 0n } },
            { satoshis: 1, state: { owner: pubKeyHex, balance: senderKeeps, mergeBalance: 0n } },
          ],
        },
      ),
    );
  });

  it('should reject transfer with deflated balance', async () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');
    const provider = createProvider();
    const { signer, pubKeyHex } = await createFundedWallet(provider);
    const recipient = createWallet();
    const tokenIdHex = Buffer.from('DEFLATE-TRANSFER').toString('hex');

    const contract = new RunarContract(artifact, [pubKeyHex, 1000n, 0n, tokenIdHex]);
    await contract.deploy(provider, signer, {});

    // Bob gets 300; alice keeping 200 makes 500 (deflated from 1000).
    await expectOnlyChangeRejected(provider, { bad: 200n, good: 700n }, (senderKeeps) =>
      contract.call(
        'transfer', [null, recipient.pubKeyHex, 300n, 1n], provider, signer,
        {
          outputs: [
            { satoshis: 1, state: { owner: recipient.pubKeyHex, balance: 300n, mergeBalance: 0n } },
            { satoshis: 1, state: { owner: pubKeyHex, balance: senderKeeps, mergeBalance: 0n } },
          ],
        },
      ),
    );
  });

  it('should reject transfer of zero amount', async () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');
    const provider = createProvider();
    const { signer, pubKeyHex } = await createFundedWallet(provider);
    const recipient = createWallet();
    const tokenIdHex = Buffer.from('ZERO-TRANSFER').toString('hex');

    const contract = new RunarContract(artifact, [pubKeyHex, 1000n, 0n, tokenIdHex]);
    await contract.deploy(provider, signer, {});

    // Zero amount should fail assert(amount > 0)
    await expectOnlyChangeRejected(provider, { bad: 0n, good: 1n }, (amount) =>
      contract.call(
        'transfer', [null, recipient.pubKeyHex, amount, 1n], provider, signer,
        {
          outputs: [
            { satoshis: 1, state: { owner: recipient.pubKeyHex, balance: amount, mergeBalance: 0n } },
            { satoshis: 1, state: { owner: pubKeyHex, balance: 1000n - amount, mergeBalance: 0n } },
          ],
        },
      ),
    );
  });

  it('should reject transfer exceeding balance', async () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');
    const provider = createProvider();
    const { signer, pubKeyHex } = await createFundedWallet(provider);
    const recipient = createWallet();
    const tokenIdHex = Buffer.from('EXCEED-TRANSFER').toString('hex');

    const contract = new RunarContract(artifact, [pubKeyHex, 1000n, 0n, tokenIdHex]);
    await contract.deploy(provider, signer, {});

    // Amount exceeds balance — should fail assert(amount <= totalBalance)
    await expectOnlyChangeRejected(provider, { bad: 1001n, good: 1000n }, (amount) =>
      contract.call(
        'transfer', [null, recipient.pubKeyHex, amount, 1n], provider, signer,
        {
          outputs: [
            { satoshis: 1, state: { owner: recipient.pubKeyHex, balance: amount, mergeBalance: 0n } },
          ],
        },
      ),
    );
  });

  it('should reject transfer with wrong signer', async () => {
    const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');
    const provider = createProvider();
    const { signer: ownerSigner, pubKeyHex: ownerPubKey } = await createFundedWallet(provider);
    const { signer: wrongSigner } = await createFundedWallet(provider);
    const recipient = createWallet();
    const tokenIdHex = Buffer.from('REJECT-TRANSFER').toString('hex');

    const contract = new RunarContract(artifact, [ownerPubKey, 1000n, 0n, tokenIdHex]);
    await contract.deploy(provider, ownerSigner, {});

    await expectOnlyChangeRejected(provider, { bad: wrongSigner, good: ownerSigner }, (signer) =>
      contract.call('transfer', [null, recipient.pubKeyHex, 300n, 1n], provider, signer, {
        outputs: [
          { satoshis: 1, state: { owner: recipient.pubKeyHex, balance: 300n, mergeBalance: 0n } },
          { satoshis: 1, state: { owner: ownerPubKey, balance: 700n, mergeBalance: 0n } },
        ],
      }),
    );
  });
});
