import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0739 (CX-BUG-033) — a `.runar.ts` asm() arity is an exact integer no
// larger than 2147483647 in every tier.
//
// The defect. The TS parser narrowed an arity through `Number(...)`, so
// 9007199254740993 reached the AST (and the later diagnostic) as
// 9007199254740992. Probing the same input in every tier found a worse
// divergence in the RUST tier's TypeScript parser: `in_arity:
// 99999999999999999999` COMPILED, to the control's script (51), while the
// other six refused it. The Go and Zig tiers already refused any arity above
// 2147483647 at parse/validate ("out of range for a compile-time integer");
// TS and Rust now apply the same bound in their parsers with the sentence
// "asm() <field> is out of range for a compile-time integer (maximum
// 2147483647), got '<text>'". Python, Ruby and Java refuse these inputs
// later (stack lowering / int narrowing) and are unchanged.
//
// What this proves, per tier, fold ON and fold OFF: each oversized arity is
// refused, by a diagnostic and not a crash, and the control (in_arity 0)
// compiles to one hex in all seven, so the rows are not vacuous.
// What it does NOT prove: a shared sentence across all seven tiers (only the
// verdict is compared), or the asm() parsers of the other eight formats.
//
// Locally the Zig row runs whatever compilers/zig/zig-out/bin/runar-zig was
// last built; the Zig source is unchanged by this item.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const CRASH_RE = /panic:|Traceback \(most recent call last\)|Exception in thread|thread '.*' panicked|SIGABRT/;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0739-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'Anyone.runar.ts');
  writeFileSync(path, text);
  return path;
}

const contract = (fields: string) => `import { UnsafeSmartContract, asm } from 'runar-lang';

class Anyone extends UnsafeSmartContract {
  constructor() {
    super();
  }

  public unlock() {
    asm({ body: '51', ${fields} });
  }
}
`;

const BAD = [
  'in_arity: 2147483648, out_arity: 1',
  'in_arity: 9007199254740993, out_arity: 1',
  'in_arity: 99999999999999999999, out_arity: 1',
  'in_arity: 99999999999999999999n, out_arity: 1',
  'in_arity: 0, out_arity: 99999999999999999999',
];

describe('F-0739: asm() arity range in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('control: in_arity 0 compiles to one hex across tiers', () => {
    const path = write(contract('in_arity: 0, out_arity: 1'));
    for (const off of [false, true]) {
      const hexes = TIERS.map((tier) => compileHex(off ? foldOff(tier) : tier, path));
      expect(new Set(hexes).size, `fold ${off ? 'off' : 'on'}: ${hexes.join(' ')}`).toBe(1);
    }
  }, 900_000);

  for (const fields of BAD) {
    it(`refused: ${fields}`, () => {
      const path = write(contract(fields));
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
              ? CRASH_RE.test(r.diag)
                ? `CRASHED: ${r.diag.slice(0, 200)}`
                : 'rejected'
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }
});
