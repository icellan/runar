import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0738 (CX-BUG-031) — a `.runar.ts` type named like an inherited object
// member (`toString`, `constructor`, ...) is an unknown type in every tier.
//
// The defect (TypeScript tier only). The TS parser's alias table was a plain
// object indexed with a truthiness test, so `readonly k: toString` found
// Object.prototype.toString and the parser emitted that FUNCTION as the name
// of a primitive_type. The other six tiers keep their alias tables in maps.
// The TS table is now a Map.
//
// What this proves, per tier, fold ON and fold OFF: each such type is refused
// as an unsupported type whose diagnostic quotes the identifier (so the AST
// carried the string, not an inherited value, into the validator), and the
// real alias `Sha256Digest` compiles to one hex in all seven (control).
// What it does NOT prove: the pre-fix TS AST shape; that is pinned by
// packages/runar-compiler/src/__tests__/f0738-type-alias-own-property.test.ts.
// The TS CLI refused these sources before the change too, so this row guards
// parity, not the defect itself.
//
// Locally the Zig row runs whatever compilers/zig/zig-out/bin/runar-zig was
// last built; the Zig source is unchanged by this item.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const CRASH_RE = /panic:|Traceback \(most recent call last\)|Exception in thread|thread '.*' panicked|SIGABRT/;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0738-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'A.runar.ts');
  writeFileSync(path, text);
  return path;
}

const contract = (type: string) => `import { SmartContract, assert } from 'runar-lang';

export class A extends SmartContract {
  readonly k: ${type};

  constructor(k: ${type}) {
    super(k);
    this.k = k;
  }

  public unlock(x: ${type}) {
    assert(x === this.k);
  }
}
`;

describe('F-0738: inherited object member names are unknown types in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('control: the alias Sha256Digest compiles to one hex across tiers', () => {
    const path = write(contract('Sha256Digest'));
    for (const off of [false, true]) {
      const hexes = TIERS.map((tier) => compileHex(off ? foldOff(tier) : tier, path));
      expect(new Set(hexes).size, `fold ${off ? 'off' : 'on'}: ${hexes.join(' ')}`).toBe(1);
    }
  }, 900_000);

  for (const name of ['toString', 'constructor', 'hasOwnProperty']) {
    it(`refused as an unsupported type: ${name}`, () => {
      const path = write(contract(name));
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'unsupported type, named';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[key] =
            r.verdict !== 'rejected'
              ? `ACCEPTED: ${compileHex(t, path)}`
              : CRASH_RE.test(r.diag)
                ? `CRASHED: ${r.diag.slice(0, 200)}`
                : /unsupported type/i.test(r.diag) && r.diag.includes(`'${name}'`)
                  ? 'unsupported type, named'
                  : `other: ${r.diag.slice(0, 200)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }
});
