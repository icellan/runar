import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0738 round 2 (CX-BUG-031) — identifiers named like inherited object
// members (`constructor`, `toString`, ...) in `.runar.move`, `.runar.go` and
// `.runar.py` mean the same thing in every tier.
//
// The defect (TS tier only). The TS tier's Move, Go and Python parsers read
// lookup tables with `TABLE[name]` on plain objects, which also finds
// inherited members:
//   - .runar.move `let constructor = a + 1;` lexed `constructor` as a
//     keyword, so TS refused a program the other six tiers compile (8b009c);
//   - .runar.go `K constructor` and `runar.toString(x, c.K)`, and .runar.py
//     `toString(a)`, were refused by every tier, but TS named a JavaScript
//     function in the AST and in its diagnostic ("Unknown binary operator:
//     function toString() { [native code] }").
// Those parsers now read their tables' own entries only.
//
// What this proves, per tier, fold ON and fold OFF: the Move programs compile
// to one hex across all seven tiers; the Go and Python shapes are refused by
// all seven, and no tier's diagnostic contains "[native code]".
// What it does NOT prove: the other formats' tables (.sol, .rs, .zig, .rb)
// in the TS tier, which this change does not touch.
//
// Locally the Zig row runs whatever compilers/zig/zig-out/bin/runar-zig was
// last built; the Zig source is unchanged by this item.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const CRASH_RE = /panic:|Traceback \(most recent call last\)|Exception in thread|thread '.*' panicked|SIGABRT/;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0738b-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string, file: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, file);
  writeFileSync(path, text);
  return path;
}

const moveLet = (name: string) => `module A {
    use runar::types::{Int};

    struct A {
        target: Int,
    }

    public fun verify(contract: &A, a: Int) {
        let ${name} = a + 1;
        assert_eq!(${name}, contract.target);
    }
}
`;

const goField = `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\tK constructor \`runar:"readonly"\`
}

func (c *A) Unlock(x runar.Bigint) {
\trunar.Assert(x == 1)
}
`;

const goCall = `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func (c *A) Unlock(x runar.Bigint) {
\trunar.Assert(runar.toString(x, c.K))
}
`;

const pyCall = `from runar import SmartContract, Bigint, public, assert_

class A(SmartContract):
    k: Bigint

    def __init__(self, k: Bigint):
        super().__init__(k)
        self.k = k

    @public
    def unlock(self, a: Bigint):
        assert_(toString(a) == self.k)
`;

describe('F-0738 round 2: inherited-member identifiers agree across tiers', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const name of ['sum', 'constructor', 'toString', 'hasOwnProperty', 'valueOf', '__proto__']) {
    it(`.runar.move let ${name} compiles to one hex across tiers`, () => {
      const path = write(moveLet(name), 'A.runar.move');
      for (const off of [false, true]) {
        const hexes = TIERS.map((tier) => compileHex(off ? foldOff(tier) : tier, path));
        expect(new Set(hexes).size, `fold ${off ? 'off' : 'on'}: ${hexes.join(' ')}`).toBe(1);
      }
    }, 900_000);
  }

  for (const [name, text, file] of [
    ['.runar.go field type constructor', goField, 'A.runar.go'],
    ['.runar.go runar.toString(x, c.K)', goCall, 'A.runar.go'],
    ['.runar.py toString(a)', pyCall, 'A.runar.py'],
  ] as const) {
    it(`refused without naming a JavaScript function: ${name}`, () => {
      const path = write(text, file);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[key] =
            r.verdict !== 'rejected'
              ? `ACCEPTED: ${compileHex(t, path)}`
              : CRASH_RE.test(r.diag)
                ? `CRASHED: ${r.diag.slice(0, 200)}`
                : r.diag.includes('[native code]')
                  ? `NATIVE FUNCTION NAMED: ${r.diag.slice(0, 200)}`
                  : 'rejected';
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }
});
