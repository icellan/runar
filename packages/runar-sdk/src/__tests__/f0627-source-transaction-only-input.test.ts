/**
 * F-0627: MockProvider found an input that carries only `sourceTransaction`
 * (no `sourceTXID`) in its list of known outpoints, then validated it with
 * `sourceTXID: undefined`, so the BIP-143 digest was wrong and a correctly
 * signed P2PKH spend was refused.
 *
 * Proves: such a spend is accepted, alone and beside a second input of the same
 * shape (whose outpoint is part of the first one's digest), and a signature by
 * another key is still refused. The older P1-1 test spends OP_TRUE, which
 * checks no signature and so cannot see the outpoint.
 */
import { describe, it, expect } from 'vitest';
import { LockingScript, P2PKH, PrivateKey, Transaction, UnlockingScript } from '@bsv/sdk';
import { MockProvider } from '../providers/mock.js';

const OWNER = PrivateKey.fromHex('00'.repeat(31) + '05');
const STRANGER = PrivateKey.fromHex('00'.repeat(31) + '06');
const LOCK = new P2PKH().lock(OWNER.toPublicKey().toAddress());

/** A parent paying two outputs to OWNER, registered with the provider. */
function seeded(provider: MockProvider): Transaction {
  const parent = new Transaction();
  parent.addInput({
    sourceTXID: 'aa'.repeat(32), sourceOutputIndex: 0, unlockingScript: new UnlockingScript(), sequence: 0xffffffff,
  });
  for (let i = 0; i < 2; i++) parent.addOutput({ satoshis: 50_000, lockingScript: LOCK });
  for (let i = 0; i < 2; i++) {
    provider.addContractUtxo(`parent-${i}`, {
      txid: parent.id('hex'), outputIndex: i, satoshis: 50_000, script: LOCK.toHex(),
    });
  }
  return parent;
}

async function spend(parent: Transaction, vouts: number[], key: PrivateKey): Promise<Transaction> {
  const tx = new Transaction();
  for (const sourceOutputIndex of vouts) {
    tx.addInput({
      sourceTransaction: parent, sourceOutputIndex, sequence: 0xffffffff,
      unlockingScriptTemplate: new P2PKH().unlock(key),
    });
  }
  tx.addOutput({ satoshis: 40_000, lockingScript: LockingScript.fromHex('51') });
  await tx.sign();
  // `sign` fills in the txid; drop it again, the shape under test has none.
  for (const input of tx.inputs) input.sourceTXID = undefined;
  return tx;
}

describe('F-0627: MockProvider validates an input that carries only sourceTransaction', () => {
  for (const vouts of [[0], [0, 1]]) {
    it(`accepts ${vouts.length} correctly signed input(s)`, async () => {
      const provider = new MockProvider();
      const tx = await spend(seeded(provider), vouts, OWNER);
      await expect(provider.broadcast(tx)).resolves.toMatch(/^[0-9a-f]{64}$/);
      expect(provider.getValidationStats()).toEqual({ validated: vouts.length, skipped: 0 });
    });
  }

  it('refuses a signature by another key', async () => {
    const provider = new MockProvider();
    const tx = await spend(seeded(provider), [0], STRANGER);
    await expect(provider.broadcast(tx)).rejects.toThrow(/refusing to broadcast invalid transaction/);
  });
});
