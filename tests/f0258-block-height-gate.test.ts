/**
 * F-0258 (CL-BUG-257): IntentCurrentBlockHeight asserted
 * `currentBlockHeight() <= deadline` as a "not after the deadline" guard. The
 * value is the nLockTime the spender writes, so a late spender wrote an old one
 * and the guard passed. The example now gates the other way: nLockTime must be
 * at least `deadline` and nSequence must not be final.
 *
 * Proves, on the compiled TypeScript example and the @bsv/sdk Spend engine:
 *   - a spend after the deadline that names an older nLockTime is refused, with
 *     a final and with a non-final sequence (both were accepted);
 *   - a spend that names the deadline or a later height is accepted;
 *   - an all-final spend is refused at any nLockTime.
 *
 * Does not prove: that nodes hold back a non-final transaction until the block
 * height reaches its nLockTime. That is a consensus rule on the transaction;
 * the script engine does not see the chain. The other eight formats are held
 * to the same bytes by the conformance suite.
 */
import { describe, it, expect } from 'vitest';
import { RunarContract } from 'runar-sdk';
import { coin, compileSource, fundingTx, lockingScript, outpoint, readSource, sha256, spend, utxoOf } from './helpers/covenant-chain.js';

const FILE = 'examples/ts/intent-current-block-height/IntentCurrentBlockHeight.runar.ts';
const ARTIFACT = compileSource(readSource(FILE), FILE);
const DEADLINE = 800_000n;
const NON_FINAL = 0xfffffffe;
const FINAL = 0xffffffff;

async function spendAt(lockTime: number, sequence: number): Promise<boolean> {
  const c = coin(fundingTx([lockingScript(ARTIFACT, [DEADLINE, 0n])]));
  const next = lockingScript(ARTIFACT, [DEADLINE, 0n], { count: 1n, _spentOutpointHash: sha256(outpoint(c)) });
  const r = await spend(
    [c],
    [{ contract: RunarContract.fromUtxo(ARTIFACT, utxoOf(c)), method: 'spend', args: [] }],
    [{ satoshis: 1000, script: next }],
    { lockTime, sequence },
  );
  return r.verdicts[0]!.ok;
}

describe('F-0258: IntentCurrentBlockHeight on the script engine', () => {
  // The attack: the chain is past the deadline and the spender writes any old height.
  it.each([
    [0, FINAL],
    [0, NON_FINAL],
    [799_999, NON_FINAL],
    [799_999, FINAL],
  ])('refuses nLockTime %i below the deadline, nSequence %i', async (lockTime, sequence) => {
    expect(await spendAt(lockTime, sequence)).toBe(false);
  });

  it.each([800_000, 800_001, 499_999_999])('accepts nLockTime %i with a non-final input', async (lockTime) => {
    expect(await spendAt(lockTime, NON_FINAL)).toBe(true);
  });

  it.each([800_000, 499_999_999])('refuses nLockTime %i with a final input, which consensus would mine at once', async (lockTime) => {
    expect(await spendAt(lockTime, FINAL)).toBe(false);
  });

  it('refuses a Unix timestamp, which is above every block height', async () => {
    expect(await spendAt(500_000_000, NON_FINAL)).toBe(false);
    expect(await spendAt(1_700_000_000, NON_FINAL)).toBe(false);
  });
});
