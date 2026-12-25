/**
 * Escrow integration test — stateless contract with dual-signature checkSig.
 *
 * Escrow is a stateless contract that locks funds and allows release or refund
 * via two methods, each requiring two signatures for security:
 *   - release(sellerSig, arbiterSig) — seller + arbiter both sign to release funds
 *   - refund(buyerSig, arbiterSig) — buyer + arbiter both sign to refund
 *
 * No single party can act unilaterally — the arbiter serves as a trust anchor — but only when the
 * buyer, seller and arbiter keys are distinct and independently controlled. The deploy test uses
 * three distinct keys, but the spend tests use one key for two roles (seller and arbiter for
 * release, buyer and arbiter for refund; see below), so they exercise the script, not that guarantee.
 *
 * The SDK's contract.call() auto-computes Sig params set to null using the
 * single signer's private key. For dual-sig testing, we use the same key for
 * both required roles so both null params auto-compute correctly.
 */

import { describe, it, expect } from 'vitest';
import { compileContract } from './helpers/compile.js';
import { RunarContract } from 'runar-sdk';
import { createFundedWallet, createWallet } from './helpers/wallet.js';
import { createProvider, expectOnlyChangeRejected } from './helpers/node.js';

describe('Escrow', () => {
  it('should compile the Escrow contract', () => {
    const artifact = compileContract('examples/ts/escrow/Escrow.runar.ts');
    expect(artifact).toBeTruthy();
    expect(artifact.contractName).toBe('Escrow');
  });

  it('should deploy with three distinct pubkeys', async () => {
    const artifact = compileContract('examples/ts/escrow/Escrow.runar.ts');

    const provider = createProvider();
    const buyer = createWallet();
    const seller = createWallet();
    const arbiter = createWallet();

    // Fund a separate wallet to pay for the deploy transaction
    const { signer } = await createFundedWallet(provider);

    // Constructor takes (buyer: PubKey, seller: PubKey, arbiter: PubKey)
    const contract = new RunarContract(artifact, [
      buyer.pubKeyHex,
      seller.pubKeyHex,
      arbiter.pubKeyHex,
    ]);

    const { txid: deployTxid } = await contract.deploy(provider, signer, { satoshis: 5000 });
    expect(deployTxid).toBeTruthy();
    expect(typeof deployTxid).toBe('string');
    expect(deployTxid.length).toBe(64);
  });

  it('should deploy with the same key for multiple roles', async () => {
    const artifact = compileContract('examples/ts/escrow/Escrow.runar.ts');

    const provider = createProvider();
    const buyerAndArbiter = createWallet();
    const seller = createWallet();

    const { signer } = await createFundedWallet(provider);

    // Same key as both buyer and arbiter
    const contract = new RunarContract(artifact, [
      buyerAndArbiter.pubKeyHex,
      seller.pubKeyHex,
      buyerAndArbiter.pubKeyHex,
    ]);

    const { txid: deployTxid } = await contract.deploy(provider, signer, { satoshis: 5000 });
    expect(deployTxid).toBeTruthy();
  });

  it('should deploy and spend with release(sellerSig, arbiterSig)', async () => {
    const artifact = compileContract('examples/ts/escrow/Escrow.runar.ts');

    const provider = createProvider();
    const buyer = createWallet();

    // Use the same funded wallet as both seller and arbiter so both null Sig
    // params auto-compute to the same key (dual-sig requires both to match)
    const { signer, pubKeyHex } = await createFundedWallet(provider);

    // Constructor takes (buyer: PubKey, seller: PubKey, arbiter: PubKey)
    const contract = new RunarContract(artifact, [
      buyer.pubKeyHex,
      pubKeyHex,    // seller
      pubKeyHex,    // arbiter (same key)
    ]);

    await contract.deploy(provider, signer, { satoshis: 5000 });

    // release(sellerSig=null, arbiterSig=null) — both auto-computed from same signer
    const { txid: callTxid } = await contract.call(
      'release', [null, null], provider, signer,
    );
    expect(callTxid).toBeTruthy();
    expect(callTxid.length).toBe(64);
  });

  it('should deploy and spend with refund(buyerSig, arbiterSig)', async () => {
    const artifact = compileContract('examples/ts/escrow/Escrow.runar.ts');

    const provider = createProvider();
    const seller = createWallet();

    // Use the same funded wallet as both buyer and arbiter
    const { signer, pubKeyHex } = await createFundedWallet(provider);

    const contract = new RunarContract(artifact, [
      pubKeyHex,    // buyer
      seller.pubKeyHex,
      pubKeyHex,    // arbiter (same key as buyer)
    ]);

    await contract.deploy(provider, signer, { satoshis: 5000 });

    // refund(buyerSig=null, arbiterSig=null) — both auto-computed from same signer
    const { txid: callTxid } = await contract.call(
      'refund', [null, null], provider, signer,
    );
    expect(callTxid).toBeTruthy();
    expect(callTxid.length).toBe(64);
  });

  // release needs BOTH the seller and the arbiter signature. One signer produces
  // both; making it neither party left both checkSig guards failing, so the
  // second was never shown to matter. Each half gets exactly one key wrong.
  it('should reject release with wrong signer', async () => {
    const artifact = compileContract('examples/ts/escrow/Escrow.runar.ts');

    const provider = createProvider();
    const other = createWallet();
    const { signer, pubKeyHex: mine } = await createFundedWallet(provider);
    const theirs = createWallet().pubKeyHex;

    // The keys are constructor arguments, so each spend deploys its own contract.
    const deploy = async ([firstKey, arbiterKey]: string[]) => {
      const contract = new RunarContract(artifact, [other.pubKeyHex, firstKey, arbiterKey]);
      await contract.deploy(provider, signer, { satoshis: 5000 });
      return contract;
    };

    // seller signature wrong, then arbiter signature wrong
    for (const bad of [[theirs, mine], [mine, theirs]]) {
      await expectOnlyChangeRejected(provider, { bad, good: [mine, mine], deploy }, (_keys, contract) =>
        contract.call('release', [null, null], provider, signer),
      );
    }
  });

  // refund needs BOTH the buyer and the arbiter signature. One signer produces
  // both; making it neither party left both checkSig guards failing, so the
  // second was never shown to matter. Each half gets exactly one key wrong.
  it('should reject refund with wrong signer', async () => {
    const artifact = compileContract('examples/ts/escrow/Escrow.runar.ts');

    const provider = createProvider();
    const other = createWallet();
    const { signer, pubKeyHex: mine } = await createFundedWallet(provider);
    const theirs = createWallet().pubKeyHex;

    // The keys are constructor arguments, so each spend deploys its own contract.
    const deploy = async ([firstKey, arbiterKey]: string[]) => {
      const contract = new RunarContract(artifact, [firstKey, other.pubKeyHex, arbiterKey]);
      await contract.deploy(provider, signer, { satoshis: 5000 });
      return contract;
    };

    // buyer signature wrong, then arbiter signature wrong
    for (const bad of [[theirs, mine], [mine, theirs]]) {
      await expectOnlyChangeRejected(provider, { bad, good: [mine, mine], deploy }, (_keys, contract) =>
        contract.call('refund', [null, null], provider, signer),
      );
    }
  });
});
