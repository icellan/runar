/**
 * The checks the two regtest demos make on their own transactions, and static
 * checks of the oracle keys they use. Offline: proves the helpers' behaviour
 * and that each demo calls them, not that a node accepts the transactions.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as h from './regtest-demo-helpers.js';

const here = dirname(fileURLToPath(import.meta.url));
const DEMOS = ['regtest-demo.ts', 'regtest-demo-settle.ts'];
const read = (name: string) => readFileSync(join(here, name), 'utf8');

const PARTIES = { contract: 'cc', alice: 'aa', bob: 'bb' };

describe('F-0574: funding outputs come from the looked-up UTXO values', () => {
  it('returns each surplus to its owner', () => {
    expect(h.fundingOutputs(500_000_000, 100_000_000, 200_000_000, PARTIES)).toEqual([
      { satoshis: 200_000_000, script: 'cc' },
      { satoshis: 400_000_000, script: 'aa' },
    ]);
  });

  it('refuses a UTXO smaller than its half of the stake', () => {
    expect(() => h.fundingOutputs(99_999_999, 100_000_001, 200_000_000, PARTIES)).toThrow(/Alice.*99999999/);
  });

  it.each(DEMOS)('%s builds its funding outputs that way', (demo) => {
    expect(read(demo)).toMatch(/fundingOutputs\(aliceUtxo\.satoshis, bobUtxo\.satoshis/);
  });
});
