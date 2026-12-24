import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0634 (CL-BUG-402) — a property typed as a NESTED FixedArray of
 * SigHashPreimage is refused by every tier with the D9 sentence.
 *
 * The defect was Zig-only: validate.zig's `holdsSigHashPreimage` checked the
 * outer element type (`.fixed_array` for a grid) and never the recorded leaf.
 * Measured at HEAD e97a9684b (stale local Zig binary): the audit probe
 * NestPre2 below compiled in Zig to `519c`; ts, go, rust, python, ruby and
 * java print "property 'p' cannot hold a SigHashPreimage".
 *
 * What this proves: every tier refuses NestPre2 with that sentence, fold ON
 * and fold OFF; the control (the same grid of bigint) compiles to `519c` in
 * all seven tiers.
 * What it does NOT prove: three or more nesting levels (Zig records no leaf
 * there and still compiles a 3-level grid of preimages: a residual, not
 * covered here), or surfaces other than `.runar.ts`.
 *
 * Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
 * rebuilt from this source (CI pins Zig 0.16.0).
 */

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

const RULE = "property 'p' cannot hold a SigHashPreimage";

const src = (leaf: string, init: string) => `import { SmartContract, assert, toByteString } from 'runar-lang';
import type { FixedArray, SigHashPreimage } from 'runar-lang';

class NestPre2 extends SmartContract {
  readonly p: FixedArray<FixedArray<${leaf}, 2>, 2> = ${init};
  constructor() { super(); }
  public unlock(a: bigint) { assert(a === 1n); }
}
`;

const BYTES = "[[toByteString('00'), toByteString('00')], [toByteString('00'), toByteString('00')]]";

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0634-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'NestPre2.runar.ts');
  writeFileSync(path, text);
  return path;
}

describe('F-0634: a nested FixedArray of SigHashPreimage property is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('refused: audit probe NestPre2 (FixedArray<FixedArray<SigHashPreimage, 2>, 2>)', () => {
    const path = write(src('SigHashPreimage', BYTES));
    const got: Record<string, string> = {};
    const expected: Record<string, string> = {};
    for (const tier of TIERS) {
      for (const off of [false, true]) {
        const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
        expected[key] = 'rejected';
        const t = off ? foldOff(tier) : tier;
        const r = judge(t, path);
        got[key] =
          r.verdict === 'rejected'
            ? r.diag.includes(RULE)
              ? 'rejected'
              : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
            : `ACCEPTED: ${compileHex(t, path)}`;
      }
    }
    expect(got).toEqual(expected);
  }, 900_000);

  it('control compiles to one hex in all seven tiers: the same grid of bigint', () => {
    const path = write(src('bigint', '[[0n, 0n], [0n, 0n]]'));
    for (const off of [false, true]) {
      const got: Record<string, string> = {};
      let want = '';
      for (const tier of TIERS) {
        const t = off ? foldOff(tier) : tier;
        const hex = compileHex(t, path);
        if (want === '') want = hex;
        got[tier.id] = hex === want ? 'same' : `differs: ${hex}`;
      }
      expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      expect(want, `fold ${off ? 'off' : 'on'}`).toBe('519c');
    }
  }, 900_000);
});
