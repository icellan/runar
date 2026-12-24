import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';

// F-0737 (CX-BUG-030): in `.runar.ts`, a FixedArray size is one positive
// decimal integer literal, read exactly.
//
// Pre-fix the parser ran `parseInt` over the whole text of the size argument
// and checked only that the result was positive and that the text held no
// `n` or `_`. `parseInt` stops at the first non-digit, so a size type that
// merely STARTED with a literal kept that prefix: `FixedArray<bigint, 3 | 4>`
// and `FixedArray<bigint, 3 & 4>` became length 3 and compiled (547c9c),
// while the other six tiers refused both. A size beyond 2^53 was rounded to
// the nearest double before it reached the AST.
//
// What this proves: a union or intersection size whose first operand is a
// positive integer literal is refused at the size argument and never becomes
// a fixed_array_type; a size above Number.MAX_SAFE_INTEGER is refused instead
// of being rounded; a plain decimal size still parses to its exact length.
// What it does not prove: anything about the other six tiers
// (conformance/negatives/f0737-ts-fixed-array-size-parity.test.ts pins those).
// It also does not set an upper bound on array length beyond what a
// JavaScript number can hold exactly: no tier has one today.

const contract = (size: string) => `import { SmartContract, assert, FixedArray } from 'runar-lang';

export class A extends SmartContract {
  readonly b: FixedArray<bigint, ${size}> = [1n, 2n, 3n];

  constructor() {
    super();
  }

  public unlock(x: bigint) {
    assert(this.b[0] + this.b[2] === x);
  }
}
`;

function sizeErrors(size: string) {
  const r = parse(contract(size), 'A.runar.ts');
  const errs = r.errors.filter((e) => e.severity === 'error');
  const prop = r.contract?.properties.find((p) => p.name === 'b');
  return { errs, type: prop?.type };
}

describe('F-0737: a .runar.ts FixedArray size is one exact decimal literal', () => {
  for (const size of ['3 | 4', '3 & 4']) {
    it(`refuses the size '${size}' at the size argument`, () => {
      const { errs, type } = sizeErrors(size);
      expect(errs.map((e) => e.message)).toContain(
        `FixedArray size must be a positive integer literal, got '${size}'`,
      );
      const err = errs.find((e) => e.message.includes('FixedArray size'))!;
      // Anchored at the size argument (line 4, after `FixedArray<bigint, `).
      expect(err.loc?.line).toBe(4);
      expect(err.loc?.column).toBe(33);
      expect(type?.kind).not.toBe('fixed_array_type');
    });
  }

  it('refuses a size above Number.MAX_SAFE_INTEGER instead of rounding it', () => {
    const size = '9007199254740993';
    const { errs, type } = sizeErrors(size);
    expect(errs.map((e) => e.message)).toContain(
      `FixedArray size must be a positive integer literal, got '${size}'`,
    );
    expect(type?.kind).not.toBe('fixed_array_type');
  });

  it('still reads a plain decimal size exactly (control)', () => {
    const { errs, type } = sizeErrors('3');
    expect(errs).toEqual([]);
    expect(type).toEqual({ kind: 'fixed_array_type', element: { kind: 'primitive_type', name: 'bigint' }, length: 3 });
  });
});
