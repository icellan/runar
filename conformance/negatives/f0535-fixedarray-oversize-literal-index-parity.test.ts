import { describe, it, expect, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, compileHex, judge, type Tier } from './tier-harness.js';

/**
 * F-0535 (CL-BUG-091, compiler-pipeline-b-134): a FixedArray index written as
 * an integer literal is a literal however wide it is, and is range-checked.
 *
 * The defect: Rust recognised a literal index only when it fit in i128 and Zig
 * only when it fit in i64 (`.literal_int`). A wider literal fell through to the
 * runtime-index path, whose read dispatch falls back to the last slot, so
 * `this.arr[2^128] == want` compiled in Rust and Zig and passed for
 * want == arr[2]; the other five tiers refused with "Index <n> is out of range
 * for FixedArray of length <len>".
 *
 * What this proves: oversize literal reads (expression and statement form,
 * positive and negated) and a write are refused by every available tier, and
 * every tier but Zig prints the shared sentence (Zig's CLI prints only an error
 * tag); the in-range control compiles to the same bytes in every tier.
 * What it does NOT prove: nested-array chains with an oversize hop, or the --ir
 * path (expand-fixed-arrays runs before ANF).
 *
 * Round 2 adds the ++/-- statement form with a negated oversize literal.
 *
 * The Zig rows fail on a Zig binary built before this fix.
 */

const TIERS: Tier[] = buildSourceTiers().filter((t) => t.cmd !== null);
const TMP = mkdtempSync(join(tmpdir(), 'f0535-'));
afterAll(() => rmSync(TMP, { recursive: true, force: true }));
let n = 0;
const write = (text: string): string => {
  const d = mkdtempSync(join(TMP, `c${n++}-`));
  const p = join(d, 'BigLit.runar.ts');
  writeFileSync(p, text);
  return p;
};

const stateless = (body: string) => `import { SmartContract, FixedArray, assert } from 'runar-lang';

class BigLit extends SmartContract {
  readonly arr: FixedArray<bigint, 3> = [1n, 2n, 7n];
  constructor() { super(); }
  public check(want: bigint) {
${body}
  }
}
`;
const stateful = (body: string) => `import { StatefulSmartContract, FixedArray, assert } from 'runar-lang';

class BigLit extends StatefulSmartContract {
  arr: FixedArray<bigint, 3> = [1n, 2n, 7n];
  constructor() { super(); }
  public set(v: bigint) {
${body}
    assert(v > 0n);
  }
}
`;

const P128 = '340282366920938463463374607431768211456';
const P66 = '99999999999999999999';
const I64_MIN = '9223372036854775808';
const REFUSED: [string, string, string][] = [
  ['read 2^128', stateless(`    assert(this.arr[${P128}n] == want);`), P128],
  ['read 99999999999999999999', stateless(`    assert(this.arr[${P66}n] == want);`), P66],
  ['read -2^128', stateless(`    assert(this.arr[-${P128}n] == want);`), `-${P128}`],
  ['statement-form read 2^128', stateless(`    const v: bigint = this.arr[${P128}n];\n    assert(v == want);`), P128],
  ['write 2^128', stateful(`    this.arr[${P128}n] = v;`), P128],
  // Round 2: the ++/-- statement form, which Zig bound to a temporary before
  // the range check when the literal was negated.
  ['increment 2^128', stateful(`    this.arr[${P128}n]++;`), P128],
  ['increment -2^63', stateful(`    this.arr[-${I64_MIN}n]++;`), `-${I64_MIN}`],
  ['increment -2^128', stateful(`    this.arr[-${P128}n]++;`), `-${P128}`],
  ['decrement -2^128', stateful(`    this.arr[-${P128}n]--;`), `-${P128}`],
];

describe('F-0535: an oversize literal FixedArray index is refused by every tier', () => {
  it('at least two tiers are available (all seven in CI)', () => {
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
  });

  for (const [label, text, idx] of REFUSED) {
    const p = write(text);
    const want = `Index ${idx} is out of range for FixedArray of length 3`;
    it(`${label}: refused by every tier with the shared text`, () => {
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, p);
        if (r.verdict !== 'rejected') got[tier.id] = 'ACCEPTED';
        else if (tier.id !== 'zig' && !r.diag.includes(want)) {
          got[tier.id] = `refused without the shared text: ${r.diag.trim().slice(0, 160)}`;
        } else got[tier.id] = 'refused';
      }
      expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'refused'])));
    }, 300_000);
  }

  it('control this.arr[2n]: accepted with the same bytes by every tier', () => {
    const p = write(stateless('    assert(this.arr[2n] == want);'));
    const hex: Record<string, string> = {};
    for (const tier of TIERS) hex[tier.id] = compileHex(tier, p);
    const ref = hex[TIERS[0]!.id]!;
    expect(hex).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, ref])));
  }, 300_000);
});
