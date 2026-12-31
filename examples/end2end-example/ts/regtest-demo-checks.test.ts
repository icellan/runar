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

describe('F-1382: the spend on chain must match the planned outputs', () => {
  const planned = [
    { satoshis: 100, script: 'aa' },
    { satoshis: 100, script: 'bb' },
  ];
  const vout = (n: number, value: number, hex: string) => ({ n, value, scriptPubKey: { hex } });
  const good = [vout(0, 0.000001, 'aa'), vout(1, 0.000001, 'bb')];

  it('accepts the planned outputs', () => {
    expect(() => h.requireOutputs('Cancel TX', planned, good)).not.toThrow();
  });

  it.each([
    ['a missing output', [good[0]!]],
    ['an extra output', [...good, vout(2, 0.000001, 'aa')]],
    ['a different amount', [good[0]!, vout(1, 0.000002, 'bb')]],
    ['a different recipient', [good[0]!, vout(1, 0.000001, 'dd')]],
  ])('rejects %s', (_name, actual) => {
    expect(() => h.requireOutputs('Cancel TX', planned, actual)).toThrow(/Cancel TX outputs/);
  });

  it.each(DEMOS)('%s compares before reporting success', (demo) => {
    const src = read(demo);
    const at = src.indexOf('requireOutputs(');
    expect(at).toBeGreaterThan(-1);
    expect(at).toBeLessThan(src.indexOf('Demo complete!'));
  });
});

describe('F-1845: a local oracle mismatch stops the settle demo', () => {
  it('throws on a mismatch and not on a match', () => {
    expect(() => h.requireAttestation(5n, 5n)).not.toThrow();
    expect(() => h.requireAttestation(5n, 6n)).toThrow(/Rabin/);
  });

  it('is called by the settle demo', () => {
    expect(read('regtest-demo-settle.ts')).toMatch(/requireAttestation\(computed, hashInt\)/);
  });
});

describe('F-0542: the demos use a real Rabin key', () => {
  it('generates a modulus of at least 2048 bits from two Blum primes', () => {
    const { p, q, n } = h.generateRabinKeyPair();
    expect(n.toString(2).length).toBeGreaterThanOrEqual(2047);
    expect(p % 4n).toBe(3n);
    expect(q % 4n).toBe(3n);
    expect(p).not.toBe(q);
    expect(n).toBe(p * q);
  }, 60_000);

  it.each(DEMOS)('%s generates its oracle key and hard-codes none', (demo) => {
    const src = read(demo);
    expect(src).toContain('generateRabinKeyPair()');
    expect(src).not.toContain('12345n');
    expect(src).not.toMatch(/generatePrimeSync\(130\)/);
  });

  it.each(DEMOS)('%s never prints the factors', (demo) => {
    expect(read(demo)).not.toMatch(/oracleKeys\.(p|q)\b/);
  });
});
