/**
 * F-0148: `MockProvider`'s broadcast validation must apply NULLFAIL (BIP 146),
 * which the regtest node enforces at mempool acceptance
 * (`integration/regtest.sh`, `acceptnonstdtxn=0`). `@bsv/sdk`'s `Spend` skips
 * it unless an explicit `verifyFlags` set names it, so a spend whose
 * `OP_CHECKSIG` was handed a NON-EMPTY, well-formed signature that does not
 * verify pushed false and was acked.
 *
 * The UTXO script is `<pk> OP_CHECKSIG OP_DROP OP_1`: it succeeds whatever the
 * CHECKSIG pushes, so the only way to reject is the check itself aborting.
 *
 * What this proves: a version-1 broadcast spending it with a strict-DER,
 * low-S, wrong-key signature is now refused for NULLFAIL; the same spend with
 * an EMPTY signature (a legitimate "no") is still accepted.
 *
 * What this does not prove: anything on a live node, or the dry-run helpers
 * `dryRunContractInput` / `dryRunMultiContractInput`, which build their own
 * plain `Spend` and are not changed here.
 */
import { describe, it, expect } from 'vitest';
import {
  Hash,
  LockingScript,
  PrivateKey,
  Transaction,
  TransactionSignature,
  UnlockingScript,
} from '@bsv/sdk';
import { MockProvider } from '../providers/mock.js';

const KNOWN_TXID = 'cd'.repeat(32);
const OWNER = PrivateKey.fromHex('11'.repeat(32));
const STRANGER = PrivateKey.fromHex('22'.repeat(32));
const SCOPE = TransactionSignature.SIGHASH_ALL | TransactionSignature.SIGHASH_FORKID;
const LOCK_ASM = `${OWNER.toPublicKey().toString()} OP_CHECKSIG OP_DROP OP_1`;

function broadcastWith(unlockingAsm: string): Promise<string> {
  const provider = new MockProvider('testnet', { enforceFeeFloor: false });
  provider.addContractUtxo('f0148', {
    txid: KNOWN_TXID,
    outputIndex: 0,
    satoshis: 900,
    script: LockingScript.fromASM(LOCK_ASM).toHex(),
  });
  const tx = new Transaction();
  expect(tx.version).toBe(1);
  tx.addInput({
    sourceTXID: KNOWN_TXID,
    sourceOutputIndex: 0,
    unlockingScript: UnlockingScript.fromASM(unlockingAsm),
    sequence: 0xffffffff,
  });
  tx.addOutput({ satoshis: 800, lockingScript: LockingScript.fromHex('51') });
  return provider.broadcast(tx);
}

/** Strict-DER, low-S, ALL|FORKID signature by a key that is not the owner's. */
function strangerSig(): string {
  const sig = STRANGER.sign(Hash.sha256(Array.from(Buffer.from('f0148', 'utf8'))));
  const txSig = new TransactionSignature(sig.r, sig.s, SCOPE);
  expect(txSig.hasLowS()).toBe(true);
  return Buffer.from(txSig.toChecksigFormat()).toString('hex');
}

describe('F-0148: MockProvider enforces NULLFAIL on broadcast', () => {
  it('an empty signature (pushes false, dropped) is accepted', async () => {
    await expect(broadcastWith('OP_0')).resolves.toMatch(/^[0-9a-f]{64}$/);
  });

  it('a non-empty signature that does not verify is refused (was: acked)', async () => {
    await expect(broadcastWith(strangerSig())).rejects.toThrow(
      /requires failing signatures to be empty/,
    );
  });
});
