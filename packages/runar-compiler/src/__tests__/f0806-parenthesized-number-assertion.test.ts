import { describe, it, expect } from 'vitest';
import { compile } from '../index.js';

// F-0806 (CX-BUG-032): N-359 refuses `x as number`, but the AsExpression
// handler tested only the asserted type node's own kind and exact text, so a
// parenthesized `x as (number)` (or `((number))`) skipped the check, the type
// was erased, and the contract compiled (51a0). Go and Rust had the same
// hole; Python, Ruby, Java and Zig refuse the parenthesized type outright.
//
// What this proves: the TS tier refuses `as (number)` and `as ((number))`
// with the same N-359 sentence as a direct `as number`, and a parenthesized
// non-number assertion is still erased.
// What it does NOT prove: other tiers (gated by
// conformance/negatives/f0806-ts-as-parenthesized-number-parity.test.ts).

const MSG = "'number' type is not allowed in Rúnar contracts; use 'bigint' instead";

const src = (expr: string) => `import { SmartContract, assert } from 'runar-lang';
class N extends SmartContract {
  constructor() { super(); }
  public unlock(x: bigint) { assert((${expr}) > 1n); }
}
`;

const errors = (expr: string) =>
  compile(src(expr), { fileName: 'N.runar.ts' }).diagnostics.filter((d) => d.severity === 'error').map((d) => d.message);

describe('F-0806: a parenthesized `number` assertion is refused like a direct one', () => {
  it('direct `as number` (N-359 baseline)', () => {
    expect(errors('x as number')).toContain(MSG);
  });
  for (const expr of ['x as (number)', 'x as ((number))', 'x as (/*c*/ number)', 'x as ( // c\n number)']) {
    it(`refuses ${expr}`, () => {
      expect(errors(expr)).toContain(MSG);
    });
  }
  it('control: `x as (bigint)` is still erased', () => {
    const r = compile(src('x as (bigint)'), { fileName: 'N.runar.ts' });
    expect(r.success).toBe(true);
    expect(r.scriptHex).toBe('51a0');
  });
});
