// INTERPRETER-ONLY: spendability covered by conformance/witnesses/real-crypto/intent-current-block-height.json
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract } from 'runar-testing';

/**
 * R-106 — `intent-current-block-height` had no test in any of the nine formats.
 *
 * `currentBlockHeight()` is one of the three cross-tier intent intrinsics that
 * this audit also found documented only in a niche pattern doc. It desugars to
 * a read of the preimage's locktime, which the spender chooses. A lower bound on
 * it holds a spend back until that height; an upper bound proves nothing (F-0258).
 * A guard is only tested by the call that must fail. The same cases run on the
 * compiled script in tests/f0258-block-height-gate.test.ts.
 */
const __dirname = dirname(fileURLToPath(import.meta.url));
const FILE = 'IntentCurrentBlockHeight.runar.ts';
const source = readFileSync(join(__dirname, FILE), 'utf8');

const spendAt = (locktime: bigint, sequence = 0xfffffffen, count = 0n) => {
  const c = TestContract.fromSource(source, { deadline: 800_000n, count }, FILE);
  c.setMockPreimage({ locktime, sequence });
  return { success: c.call('spend', {}).success, count: c.state.count };
};

describe('IntentCurrentBlockHeight (not spendable before a block height)', () => {
  it('spends at and after the deadline and advances the counter', () => {
    expect(spendAt(800_000n)).toEqual({ success: true, count: 1n });
    expect(spendAt(800_001n)).toEqual({ success: true, count: 1n });
  });

  it('FAILS with an nLockTime below the deadline and keeps the counter', () => {
    expect(spendAt(799_999n, 0xfffffffen, 5n)).toEqual({ success: false, count: 5n });
    expect(spendAt(0n, 0xfffffffen, 5n)).toEqual({ success: false, count: 5n });
  });

  it('FAILS with a final sequence, for which consensus ignores nLockTime', () => {
    expect(spendAt(800_000n, 0xffffffffn, 5n)).toEqual({ success: false, count: 5n });
  });
});
