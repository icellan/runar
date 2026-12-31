/**
 * PostQuantumWallet integration test — Hybrid ECDSA + WOTS+ contract.
 *
 * ## Security Model: Two-Layer Authentication
 *
 * This contract creates a quantum-resistant spending path by combining
 * classical ECDSA with WOTS+ (Winternitz One-Time Signature):
 *
 * 1. **ECDSA** proves the signature commits to this specific transaction
 *    (via OP_CHECKSIG over the sighash preimage).
 * 2. **WOTS+** proves the ECDSA signature was authorized by the WOTS key
 *    holder — the ECDSA signature bytes ARE the message that WOTS signs.
 *
 * A quantum attacker who can break ECDSA could forge a valid ECDSA
 * signature, but they cannot produce a valid WOTS+ signature over their
 * forged sig without knowing the WOTS secret key.
 *
 * ## Constructor
 *   - ecdsaPubKeyHash: Addr — 20-byte HASH160 of compressed ECDSA public key
 *   - wotsPubKeyHash: ByteString — 20-byte HASH160 of 64-byte WOTS+ public key
 *
 * ## Method: spend(wotsSig, wotsPubKey, sig, pubKey)
 *   - wotsSig: 2,144-byte WOTS+ signature (67 chains x 32 bytes)
 *   - wotsPubKey: 64-byte WOTS+ public key (pubSeed[32] || pkRoot[32])
 *   - sig: ~72-byte DER-encoded ECDSA signature + sighash flag
 *   - pubKey: 33-byte compressed ECDSA public key
 *
 * ## Script Size
 *   ~20 KB — dominated by the inline WOTS+ verification logic.
 */

import { describe, it, expect } from 'vitest';
import { Transaction, LockingScript, UnlockingScript } from '@bsv/sdk';
import { compileContract } from './helpers/compile.js';
import { RunarContract, encodePushData } from 'runar-sdk';
import { createFundedWallet } from './helpers/wallet.js';
import type { TestWallet } from './helpers/wallet.js';
import { wotsKeygen, wotsSign, wotsPubKeyHex } from './helpers/crypto.js';
import type { WOTSKeyPair } from './helpers/crypto.js';
import { createHash } from 'node:crypto';
import { createProvider, expectOnlyChangeRejected, rpcCall } from './helpers/node.js';

function hash160hex(data: Buffer): string {
  const sha = createHash('sha256').update(data).digest();
  return createHash('ripemd160').update(sha).digest('hex');
}

/** The deterministic WOTS+ keypair the spend tests commit to. */
function testKeypair(): { kp: WOTSKeyPair; pubSeed: Buffer } {
  const seed = Buffer.alloc(32);
  seed[0] = 0x42;
  const pubSeed = Buffer.alloc(32);
  pubSeed[0] = 0x01;
  return { kp: wotsKeygen(seed, pubSeed), pubSeed };
}

/**
 * Deploy the wallet and build the transaction that spends it, ECDSA-signed.
 *
 * `contract.call()` cannot drive this contract: the WOTS+ signature is an
 * ordinary ByteString argument that has to cover the ECDSA signature bytes,
 * and call() only produces those after the arguments are fixed. So the spend
 * is built by hand, as integration/go/wots_test.go does: one input (the
 * contract UTXO), one P2PKH output, sign, then WOTS-sign the signature.
 *
 * The unlocking script is not part of the BIP-143 preimage, so the ECDSA
 * signature made here stays valid whatever `unlock()` later attaches.
 */
async function deployAndSignSpend(provider: ReturnType<typeof createProvider>, wallet: TestWallet, kp: WOTSKeyPair) {
  const artifact = compileContract('examples/ts/post-quantum-wallet/PostQuantumWallet.runar.ts');
  const contract = new RunarContract(artifact, [wallet.pubKeyHash, hash160hex(kp.pk)]);
  await contract.deploy(provider, wallet.signer, { satoshis: 10000 });
  expect(contract.getUtxo()).toBeTruthy();
  const utxo = contract.getUtxo()!;

  const tx = new Transaction();
  tx.addInput({ sourceTXID: utxo.txid, sourceOutputIndex: utxo.outputIndex, unlockingScript: new UnlockingScript(), sequence: 0xffffffff });
  tx.addOutput({ satoshis: 9000, lockingScript: LockingScript.fromHex('76a914' + wallet.pubKeyHash + '88ac') });

  const ecdsaSigHex = await wallet.signer.sign(tx.toHex(), 0, utxo.script, utxo.satoshis);

  /** Attach <wotsSig> <wotsPubKey> <ecdsaSig> <ecdsaPubKey> and return the tx. */
  const unlock = (wotsSig: Buffer): Transaction => {
    tx.inputs[0]!.unlockingScript = UnlockingScript.fromHex(
      encodePushData(wotsSig.toString('hex')) +
        encodePushData(wotsPubKeyHex(kp)) +
        encodePushData(ecdsaSigHex) +
        encodePushData(wallet.pubKeyHex),
    );
    return tx;
  };
  return { ecdsaSig: Buffer.from(ecdsaSigHex, 'hex'), unlock };
}

describe('PostQuantumWallet', () => {
  it('should compile the contract', () => {
    const artifact = compileContract('examples/ts/post-quantum-wallet/PostQuantumWallet.runar.ts');
    expect(artifact).toBeTruthy();
    expect(artifact.contractName).toBe('PostQuantumWallet');
    expect(artifact.script.length).toBeGreaterThan(0);
  });

  it('should produce a script of approximately 20 KB', () => {
    const artifact = compileContract('examples/ts/post-quantum-wallet/PostQuantumWallet.runar.ts');
    const scriptBytes = artifact.script.length / 2;
    // WOTS+ scripts are typically ~20 KB
    expect(scriptBytes).toBeGreaterThan(5000);
    expect(scriptBytes).toBeLessThan(50000);
  });

  it('should deploy with ECDSA + WOTS+ keys', async () => {
    const artifact = compileContract('examples/ts/post-quantum-wallet/PostQuantumWallet.runar.ts');

    const provider = createProvider();
    const { signer, pubKeyHash } = await createFundedWallet(provider);

    // Generate WOTS+ keypair from a deterministic seed
    const seed = Buffer.alloc(32);
    seed[0] = 0x42;
    const pubSeed = Buffer.alloc(32);
    pubSeed[0] = 0x01;
    const kp = wotsKeygen(seed, pubSeed);

    // Constructor: (ecdsaPubKeyHash, wotsPubKeyHash)
    const wotsPubKeyHashHex = hash160hex(kp.pk);
    const contract = new RunarContract(artifact, [pubKeyHash, wotsPubKeyHashHex]);

    const { txid: deployTxid } = await contract.deploy(provider, signer, { satoshis: 10000 });
    expect(deployTxid).toBeTruthy();
    expect(typeof deployTxid).toBe('string');
    expect(deployTxid.length).toBe(64);
  });

  it('should deploy with a different seed', async () => {
    const artifact = compileContract('examples/ts/post-quantum-wallet/PostQuantumWallet.runar.ts');

    const provider = createProvider();
    const { signer, pubKeyHash } = await createFundedWallet(provider);

    // Different seed produces a different public key
    const seed = Buffer.alloc(32);
    seed[0] = 0x99;
    seed[1] = 0xAB;
    const pubSeed = Buffer.alloc(32);
    pubSeed[0] = 0x02;
    const kp = wotsKeygen(seed, pubSeed);

    const wotsPubKeyHashHex = hash160hex(kp.pk);
    const contract = new RunarContract(artifact, [pubKeyHash, wotsPubKeyHashHex]);

    const { txid: deployTxid } = await contract.deploy(provider, signer, { satoshis: 10000 });
    expect(deployTxid).toBeTruthy();
  });

  // The three tests below broadcast a real spending transaction, so the node
  // executes the ~20 KB locking script. They prove the compiled verifyWOTS
  // accepts an honest signature and refuses the two forgeries tried here.
  // They do not prove WOTS+ is unforgeable in general, and the signer is this
  // suite's own helpers/crypto.ts, not an independent implementation.

  it('should deploy and spend with valid ECDSA + WOTS+ signatures', async () => {
    const provider = createProvider();
    const wallet = await createFundedWallet(provider);
    const { kp, pubSeed } = testKeypair();

    const { ecdsaSig, unlock } = await deployAndSignSpend(provider, wallet, kp);

    // WOTS+ signs the ECDSA signature bytes (DER + sighash flag).
    const tx = unlock(wotsSign(ecdsaSig, kp.sk, pubSeed));

    const txid = await provider.broadcast(tx);
    expect(txid).toHaveLength(64);
    const mined = (await rpcCall('getrawtransaction', txid, true)) as { confirmations?: number };
    expect(mined.confirmations ?? 0).toBeGreaterThanOrEqual(1);
  });

  it('should reject spend with tampered signature', async () => {
    const provider = createProvider();
    const wallet = await createFundedWallet(provider);
    const { kp, pubSeed } = testKeypair();

    const { ecdsaSig, unlock } = await deployAndSignSpend(provider, wallet, kp);

    // An otherwise honest spend with one WOTS+ chain value corrupted: the
    // ECDSA half still verifies, so only verifyWOTS can refuse it.
    const honest = Buffer.from(wotsSign(ecdsaSig, kp.sk, pubSeed));
    const tampered = Buffer.from(honest);
    tampered[100] ^= 0xff;

    await expectOnlyChangeRejected(provider, { bad: tampered, good: honest }, (wotsSig) => provider.broadcast(unlock(wotsSig)));
  });

  it('should reject spend with wrong message', async () => {
    const provider = createProvider();
    const wallet = await createFundedWallet(provider);
    const { kp, pubSeed } = testKeypair();

    const { ecdsaSig, unlock } = await deployAndSignSpend(provider, wallet, kp);

    // The attack the contract exists to stop: a valid ECDSA signature the
    // WOTS+ key holder never authorised. The WOTS+ signature is genuine, but
    // over different bytes than the ECDSA signature presented.
    const otherMsg = Buffer.from(ecdsaSig);
    otherMsg[0] ^= 0xff;

    await expectOnlyChangeRejected(provider, { bad: otherMsg, good: Buffer.from(ecdsaSig) }, (message) => provider.broadcast(unlock(wotsSign(message, kp.sk, pubSeed))));
  });
});
