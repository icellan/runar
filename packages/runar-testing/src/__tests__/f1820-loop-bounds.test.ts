/**
 * F-1820: the bounded-loop fixtures only ever run five trips. This pins zero,
 * one and five trips, and the refusal of a bound that depends on an input.
 */
import { describe, expect, it } from 'vitest';
import { compile } from 'runar-compiler';
import { TestContract } from '../test-contract.js';

const source = (bound: string) => `import { SmartContract, assert } from 'runar-lang';
class Loop extends SmartContract {
  readonly expected: bigint;
  constructor(expected: bigint) { super(expected); this.expected = expected; }
  public verify(start: bigint, n: bigint) {
    let sum = 0n;
    for (let i = 0n; i < ${bound}; i++) { sum = sum + start + i; }
    assert(sum === this.expected);
  }
}
`;

describe('loop trip counts other than five', () => {
  // start = 2: no term; 2; 2+3+4+5+6.
  it.each([['0n', 0n], ['1n', 2n], ['5n', 20n]])('bound %s sums to %s', (bound, sum) => {
    const call = (expected: bigint) =>
      TestContract.fromSource(source(bound), { expected }).call('verify', { start: 2n, n: 0n });
    expect(call(sum).success).toBe(true);
    expect(call(sum + 1n).success).toBe(false);
  });

  it('refuses a bound that depends on an input', () => {
    const r = compile(source('n'), { fileName: 'Loop.runar.ts' });
    expect(r.success).toBe(false);
    expect(r.diagnostics.map((d) => d.message).join('\n')).toMatch(/Cannot determine loop bound at compile time/);
  });
});
