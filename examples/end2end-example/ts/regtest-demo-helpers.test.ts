/**
 * Offline tests for the pure helpers the two regtest demos share
 * (regtest-demo-helpers.ts): the price prompt (F-0343).
 *
 * What this proves: the helpers' behaviour against fixtures (a scripted
 * prompt, a scripted RPC). What it does not prove: that the demo scripts wire
 * the helpers in correctly or that a node behaves as the fixtures assume; both
 * demos need a live regtest node and are not run in CI. The wiring is checked
 * by reading and by tsc, not here.
 */
import { describe, it, expect } from 'vitest';
import {
  parsePriceAnswer,
  readPrice,
} from './regtest-demo-helpers.js';

describe('F-0343: price prompt', () => {
  it('rejects blank and whitespace-only input', () => {
    expect(parsePriceAnswer('')).toBeNull();
    expect(parsePriceAnswer('   ')).toBeNull();
    expect(parsePriceAnswer('\t\n')).toBeNull();
  });

  it('rejects zero in every spelling, because the contract requires a positive price', () => {
    for (const s of ['0', '00', '+0', '-0', '0.0', '0x0', '0e0', ' 0 ']) {
      expect(parsePriceAnswer(s), JSON.stringify(s)).toBeNull();
    }
  });

  it('accepts -1 (cancel) and whole prices from 1 to 100000', () => {
    expect(parsePriceAnswer('-1')).toBe(-1n);
    expect(parsePriceAnswer(' -1 ')).toBe(-1n);
    expect(parsePriceAnswer('1')).toBe(1n);
    expect(parsePriceAnswer('60002')).toBe(60002n);
    expect(parsePriceAnswer('100000')).toBe(100000n);
  });

  it('rejects out-of-range and non-integer input', () => {
    for (const s of ['-2', '100001', '1e3', '12.5', '0x10', 'abc', '1 2', '--1', '+5', '1n']) {
      expect(parsePriceAnswer(s), JSON.stringify(s)).toBeNull();
    }
  });

  it('re-prompts on blank and zero before returning a price, and reports each rejection', async () => {
    const answers = ['', '0', '   ', 'abc', '60002'];
    const asked: string[] = [];
    const rejected: string[] = [];
    const price = await readPrice(
      async (q) => {
        asked.push(q);
        return answers.shift()!;
      },
      (msg) => rejected.push(msg),
    );
    expect(price).toBe(60002n);
    expect(asked).toHaveLength(5);
    expect(rejected).toHaveLength(4);
    expect(answers).toEqual([]);
  });

  it('returns the cancel sentinel for -1 on the first try', async () => {
    let calls = 0;
    const price = await readPrice(
      async () => {
        calls++;
        return '-1';
      },
      () => {
        throw new Error('must not be reported as invalid');
      },
    );
    expect(price).toBe(-1n);
    expect(calls).toBe(1);
  });
});
