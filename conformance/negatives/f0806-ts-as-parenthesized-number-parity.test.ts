import { describe, it, expect } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, compileHex, judge } from './tier-harness.js';

/**
 * F-0806 (CX-BUG-032): a parenthesized `number` assertion is refused in every
 * .runar.ts frontend.
 *
 * N-359 refuses `x as number` in all seven tiers. The TS reference, Go and
 * Rust tested only the asserted type node itself, so `x as (number)` and
 * `x as ((number))` skipped the check and compiled (51a0 in all three, at
 * HEAD 21ea6b853). Python, Ruby, Java and Zig refuse a parenthesized type
 * outright ("expected type name").
 *
 * Round 2 (review): Go's unwrap took a comment inside the parentheses for
 * the inner type, so a block or line comment inside the parentheses still let
 * `as (number)` compile there (51a0); it now skips comment nodes.
 *
 * What this proves: every available tier refuses all four shapes, fold ON; TS,
 * Go and Rust do so with the N-359 sentence (the other four refuse with their
 * own parse wording, so their rows are verdict-only).
 * What it does NOT prove: that a parenthesized non-number type is handled
 * the same everywhere (it is not: TS, Go and Rust erase `x as (bigint)`, the
 * other four refuse it; a separate, pre-existing divergence), or on chain.
 *
 * Locally the Zig rows use whatever zig-out binary is on disk.
 */

const contract = (name: string, expr: string) => `import { SmartContract, assert } from 'runar-lang';
class ${name} extends SmartContract {
  constructor() { super(); }
  public unlock(x: bigint) { assert((${expr}) > 1n); }
}
`;

const DIR = mkdtempSync(join(tmpdir(), 'f0806-'));
const tiers = buildSourceTiers().filter((t) => t.cmd !== null);
const NUMBER_RE = /'number' type is not allowed in R[úu]nar contracts; use 'bigint' instead/;
const SENTENCE_TIERS = new Set(['ts', 'go', 'rust']);

describe('F-0806: `x as (number)` is refused in every .runar.ts frontend', () => {
  it('has the TS tier and at least one peer', () => {
    expect(tiers.find((t) => t.id === 'ts')).toBeDefined();
    expect(tiers.length).toBeGreaterThanOrEqual(2);
  });

  // Round 2 (review): a comment inside the parentheses is a tree-sitter
  // `comment` node, which the Go unwrap took as the inner type.
  for (const [name, expr] of [
    ['Paren1', 'x as (number)'],
    ['Paren2', 'x as ((number))'],
    ['ParenBlockComment', 'x as (/*c*/ number)'],
    ['ParenLineComment', 'x as ( // c\n number)'],
  ] as const) {
    const file = join(DIR, `${name}.runar.ts`);
    writeFileSync(file, contract(name, expr));
    for (const tier of tiers) {
      it(`${tier.id} refuses ${expr}`, () => {
        const r = judge(tier, file);
        expect(r.verdict, r.verdict === 'accepted' ? compileHex(tier, file) : '').toBe('rejected');
        if (SENTENCE_TIERS.has(tier.id)) expect(r.diag).toMatch(NUMBER_RE);
      }, 120_000);
    }
  }
});
