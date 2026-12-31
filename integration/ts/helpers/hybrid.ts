import { createHash } from 'node:crypto';
import { Transaction, LockingScript, UnlockingScript } from '@bsv/sdk';
import { RunarContract, encodePushData } from 'runar-sdk';
import { compileContract } from './compile.js';
import { createFundedWallet } from './wallet.js';
import { createProvider, expectOnlyChangeRejected } from './node.js';

/**
 * Deploy a hybrid wallet (P256Wallet, P384Wallet, SPHINCSWallet), then prove on
 * the node that the second signature is what guards it.
 *
 * The wallets lock to `(hash160(ecdsaPubKey), hash160(secondPk))` and need a
 * second signature, made by `secondSign`, over the ECDSA signature bytes.
 * `contract.call()` cannot drive that: it only produces the ECDSA signature
 * after the other arguments are fixed. So the spend is built by hand, unlocked
 * by `<secondSig> <secondPk> <ecdsaSig> <ecdsaPubKey>`.
 *
 * The refused spend is the attack the contracts stop: a valid ECDSA signature
 * the second key's holder never authorised. The second signature is genuine but
 * covers other bytes, so only the second verifier can refuse it. The honest
 * spend of the same UTXO must then be accepted.
 */
export async function expectOnlyChangeRejectedHybrid(
  sourcePath: string,
  secondPk: Buffer,
  secondSign: (message: Buffer) => Buffer,
): Promise<void> {
  const provider = createProvider();
  const wallet = await createFundedWallet(provider);
  const secondPkHash = createHash('ripemd160').update(createHash('sha256').update(secondPk).digest()).digest('hex');

  const contract = new RunarContract(compileContract(sourcePath), [wallet.pubKeyHash, secondPkHash]);
  await contract.deploy(provider, wallet.signer, { satoshis: 50000 });
  const utxo = contract.getUtxo()!;

  const tx = new Transaction();
  tx.addInput({ sourceTXID: utxo.txid, sourceOutputIndex: utxo.outputIndex, unlockingScript: new UnlockingScript(), sequence: 0xffffffff });
  tx.addOutput({ satoshis: 49000, lockingScript: LockingScript.fromHex('76a914' + wallet.pubKeyHash + '88ac') });

  // The unlocking script is not part of the BIP-143 preimage, so this signature
  // stays valid whatever is pushed next to it.
  const ecdsaSigHex = await wallet.signer.sign(tx.toHex(), 0, utxo.script, utxo.satoshis);
  const ecdsaSig = Buffer.from(ecdsaSigHex, 'hex');
  const other = Buffer.from(ecdsaSig);
  other[0]! ^= 0xff;

  await expectOnlyChangeRejected(provider, { bad: other, good: ecdsaSig }, (message) => {
    tx.inputs[0]!.unlockingScript = UnlockingScript.fromHex(
      encodePushData(secondSign(message).toString('hex')) +
        encodePushData(secondPk.toString('hex')) +
        encodePushData(ecdsaSigHex) +
        encodePushData(wallet.pubKeyHex),
    );
    return provider.broadcast(tx);
  });
}
