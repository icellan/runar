import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';
import { validate } from '../passes/02-validate.js';

/**
 * F-0270 — a non-mutating prefix expression in a loop update is not a write.
 *
 * The loop-update converter turned every prefix operator other than `++` into
 * a `decrement_expr`, so `-i`, `!i`, `~i` counted the loop down.
 *
 * Proves: each parses as `unary_expr` and is refused by the loop-update rule;
 * `++i` / `--i` still parse as increment / decrement.
 * Does not prove: the other tiers or surfaces, or any emitted script.
 */

const src = (update: string) => `import { SmartContract, assert } from 'runar-lang';
export class Loop extends SmartContract {
  readonly n: bigint;
  constructor(n: bigint) { super(n); this.n = n; }
  public run() {
    let acc: bigint = 0n;
    for (let i: bigint = 0n; i < 3n; ${update}) { acc = acc + i; }
    assert(acc === this.n);
  }
}
`;

function updateOf(update: string) {
  const parsed = parse(src(update), 'Loop.runar.ts');
  const stmt = parsed.contract!.methods[0]!.body[1]!;
  if (stmt.kind !== 'for_statement' || stmt.update.kind !== 'expression_statement') throw new Error('bad shape');
  const errors = [...parsed.errors, ...validate(parsed.contract!).errors].map((e) => e.message);
  return { kind: stmt.update.expression.kind, errors };
}

describe('F-0270: prefix expression in a for-loop update', () => {
  for (const update of ['-i', '!i', '~i']) {
    it(`refuses ${update} and builds no decrement`, () => {
      const r = updateOf(update);
      expect(r.kind).toBe('unary_expr');
      expect(r.errors).toEqual([expect.stringMatching(/^For loop update must advance the loop variable/)]);
    });
  }

  for (const [update, kind] of [['++i', 'increment_expr'], ['--i', 'decrement_expr']] as const) {
    it(`keeps ${update} as ${kind}`, () => {
      expect(updateOf(update).kind).toBe(kind);
    });
  }
});
