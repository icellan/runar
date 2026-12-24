import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0629 (CL-BUG-394, gaphunt-005) — a SmartContract property declared
 * without `readonly` (.runar.ts) or without `immutable` (.runar.sol) is
 * refused by every tier.
 *
 * The defect was Zig-only: parse_ts.zig and parse_sol.zig forced
 * `readonly = true` on every SmartContract property (parse_sol.zig also on
 * UnsafeSmartContract), so validate.zig's readonly rule never fired on those
 * surfaces. Measured at HEAD e97a9684b with the stale local Zig binary: the
 * .ts probe below compiled in Zig to `009c` and the .sol probe to `569c`,
 * while ts, go, rust, python, ruby and java refuse both.
 *
 * The rule. Every tier refuses each row, fold ON and fold OFF, with a
 * sentence containing "in SmartContract must be" (the tiers word the rest
 * differently: "must be readonly. Use StatefulSmartContract ...", "must be
 * declared readonly").
 *
 * What this proves: no tier compiles a stateless contract whose property is
 * not declared readonly on the `.runar.ts` and `.runar.sol` surfaces; the
 * controls (the keyword present) compile to one hex in all seven tiers.
 * What it does NOT prove: the other seven surfaces.
 *
 * Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
 * rebuilt from this source (CI pins Zig 0.16.0).
 */

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

const RULE = 'in SmartContract must be';

const ts = (mod: string) => `import { SmartContract, assert } from 'runar-lang';
class Mut1 extends SmartContract {
  ${mod}x: bigint;
  constructor(x: bigint) { super(x); this.x = x; }
  public unlock(a: bigint) { assert(a === this.x); }
}
`;

const sol = (mod: string) => `pragma runar ^0.1.0;
contract Mut1 is SmartContract {
    bigint ${mod}x = 6;
    function unlock(bigint a) public { require(a == x); }
}
`;

const BAD: { name: string; file: string; text: string }[] = [
  { name: '.runar.ts property without readonly (audit probe)', file: 'Mut1.runar.ts', text: ts('') },
  { name: '.runar.sol property without immutable (audit probe Mut1)', file: 'Mut1.runar.sol', text: sol('') },
];

const CONTROLS: { name: string; file: string; text: string; hex: string }[] = [
  { name: '.runar.ts readonly property', file: 'Mut1.runar.ts', text: ts('readonly '), hex: '009c' },
  { name: '.runar.sol immutable property', file: 'Mut1.runar.sol', text: sol('immutable '), hex: '569c' },
];

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0629-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
function write(file: string, text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, file);
  writeFileSync(path, text);
  return path;
}

describe('F-0629: a SmartContract property not declared readonly is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.file, c.text);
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
  }

  for (const c of CONTROLS) {
    it(`control compiles to one hex in all seven tiers: ${c.name}`, () => {
      const path = write(c.file, c.text);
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
        expect(want, `fold ${off ? 'off' : 'on'}`).toBe(c.hex);
      }
    }, 900_000);
  }
});
