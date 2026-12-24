import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';

// F-0739 (CX-BUG-033): a `.runar.ts` asm() arity is decoded as an exact
// integer and range-checked before it is narrowed.
//
// Pre-fix both literal branches of parseArityLiteral went through
// `Number(...)` and then back to `BigInt`, so `in_arity: 9007199254740993n`
// reached the AST as 9007199254740992: the diagnostic the compiler later
// printed named a value the source never wrote. The Go and Zig tiers already
// refuse any arity above 2147483647 ("out of range for a compile-time
// integer"); the TS parser now applies the same bound, on the bigint, before
// any conversion.
//
// What this proves: an arity above 2147483647 (bigint or numeric literal,
// in_arity or out_arity, at and far beyond 2^53) gets a parse diagnostic
// naming the field and the source text, and no bigint_literal carrying a
// rounded value reaches the AST; 2147483647 itself still parses exactly.
// What it does not prove: anything about the other tiers
// (conformance/negatives/f0739-ts-asm-arity-range-parity.test.ts).

const src = (field: string, v: string) => `import { UnsafeSmartContract, asm } from 'runar-lang';

class Anyone extends UnsafeSmartContract {
  constructor() {
    super();
  }

  public unlock() {
    asm({ body: '51', ${field === 'in_arity' ? `in_arity: ${v}, out_arity: 1` : `in_arity: 0, out_arity: ${v}`} });
  }
}
`;

const bigintsIn = (x: unknown): bigint[] => {
  const out: bigint[] = [];
  const walk = (n: unknown) => {
    if (typeof n === 'bigint') out.push(n);
    else if (Array.isArray(n)) n.forEach(walk);
    else if (n && typeof n === 'object') Object.values(n).forEach(walk);
  };
  walk(x);
  return out;
};

describe('F-0739: asm() arities are exact and range-checked', () => {
  for (const field of ['in_arity', 'out_arity']) {
    for (const v of ['2147483648', '9007199254740993', '9007199254740993n', '99999999999999999999n']) {
      it(`${field}: ${v} is refused at parse, never rounded`, () => {
        const r = parse(src(field, v), 'Anyone.runar.ts');
        const msgs = r.errors.filter((e) => e.severity === 'error').map((e) => e.message);
        expect(msgs).toContain(
          `asm() ${field} is out of range for a compile-time integer (maximum 2147483647), got '${v}'`,
        );
        const body = r.contract?.methods.find((m) => m.name === 'unlock')?.body;
        for (const b of bigintsIn(body)) {
          expect(b <= 2147483647n, `rounded or oversized arity ${b} in AST`).toBe(true);
        }
      });
    }
  }

  it('2147483647 is kept exactly (control)', () => {
    const r = parse(src('in_arity', '2147483647'), 'Anyone.runar.ts');
    expect(r.errors.filter((e) => e.severity === 'error')).toEqual([]);
    const body = r.contract?.methods.find((m) => m.name === 'unlock')?.body;
    expect(bigintsIn(body)).toContain(2147483647n);
  });
});
