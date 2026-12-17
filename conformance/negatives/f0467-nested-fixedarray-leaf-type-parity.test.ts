import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0467 (CL-BUG-405) — a value of the wrong type written into, or passed
// to addOutput for, a slot of a NESTED FixedArray state property is refused
// by every tier.
//
// The defect, Zig-only, in compilers/zig/src/passes/typecheck.zig: the
// parsers record the leaf type of `FixedArray<FixedArray<T, M>, N>`
// (`fixed_array_leaf`), but the two sites that need it never read it.
// `collectStateSlots` typed every nested slot `.unknown`, so the per-slot
// addOutput type check skipped them, and the index-write arm only checked a
// single-level `this.<prop>[i] = v`. NestOut (`addOutput(1000n, b, 0n, 0n,
// 0n)` with `b: ByteString` on a bigint grid) and NestW (`this.g[0][1] = b`)
// compiled in Zig; the six peer tiers refuse both with the sentences below.
//
// What this proves, per tier, fold ON and fold OFF: both shapes, and their
// mirror images on a ByteString grid (a bigint written into, or passed for, a
// ByteString slot), are refused by all seven tiers, each with the same
// diagnostic sentence, so the rule follows the declared leaf type; the
// controls NestCtl / NestCtlBytes (well-typed values) compile to one hex in
// all seven tiers.
// What it does NOT prove: nesting deeper than two levels (the Zig AST
// records no leaf type there; it stays permissive, and three-level grids
// diverge in Zig for other reasons, reported separately), or a nested grid
// in a `.runar.java` source (the Zig Java parser records no nested length or
// leaf; the Java surface has no working FixedArray spelling).
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0467-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string, fileName: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, fileName);
  writeFileSync(path, text);
  return path;
}

const INIT = { bigint: '[[0n, 0n], [0n, 0n]]', ByteString: "[[toByteString('00'), toByteString('00')], [toByteString('00'), toByteString('00')]]" };
const grid = (name: string, body: string, leaf: 'bigint' | 'ByteString' = 'bigint') => `import { StatefulSmartContract, assert, toByteString } from 'runar-lang';
import type { ByteString, FixedArray } from 'runar-lang';
class ${name} extends StatefulSmartContract {
  g: FixedArray<FixedArray<${leaf}, 2>, 2> = ${INIT[leaf]};
  constructor() { super(); }
  public set(b: ByteString, v: bigint) {
    ${body}
    assert(v > 0n);
  }
}
`;

const BAD = [
  {
    name: 'NestOut: addOutput(1000n, b, 0n, 0n, 0n)',
    file: 'NestOut.runar.ts',
    text: grid('NestOut', 'this.addOutput(1000n, b, 0n, 0n, 0n);'),
    diag: "addOutput() argument 2 (g__0__0) must be 'bigint', got 'ByteString'",
  },
  {
    name: 'NestW: this.g[0][1] = b',
    file: 'NestW.runar.ts',
    // The addOutput keeps the contract spendable, so the type error is the
    // only diagnostic (without it the peers stop at the no-exit rule first).
    text: grid('NestW', 'this.g[0][1] = b;\n    this.addOutput(1000n, v, 0n, 0n, 0n);'),
    diag: "type 'ByteString' is not assignable to type 'bigint'",
  },
  // Review round 2: the rule follows the DECLARED leaf type, not bigint.
  {
    name: 'ByteString grid: this.g[0][1] = v (bigint)',
    file: 'NestWBytes.runar.ts',
    text: grid('NestWBytes', 'this.g[0][1] = v;\n    this.addOutput(1000n, b, b, b, b);', 'ByteString'),
    diag: "type 'bigint' is not assignable to type 'ByteString'",
  },
  {
    name: 'ByteString grid: addOutput(1000n, v, b, b, b)',
    file: 'NestOutBytes.runar.ts',
    text: grid('NestOutBytes', 'this.addOutput(1000n, v, b, b, b);', 'ByteString'),
    diag: "addOutput() argument 2 (g__0__0) must be 'ByteString', got 'bigint'",
  },
];

describe('F-0467: a wrong-typed value in a nested FixedArray state slot is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.text, c.file);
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
              ? r.diag.toLowerCase().includes(c.diag.toLowerCase())
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-400).replace(/\s+/g, ' ')}`
              : `ACCEPTED: ${compileHex(t, path).slice(0, 64)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const [ctlName, ctlText] of [
    ['NestCtl (bigint values)', grid('NestCtl', 'this.g[0][1] = v;\n    this.addOutput(1000n, v, 0n, 0n, 0n);')],
    ['NestCtlBytes (ByteString grid, ByteString values)', grid('NestCtlBytes', 'this.g[0][1] = b;\n    this.addOutput(1000n, b, b, b, b);', 'ByteString')],
  ] as const) {
  it(`control compiles to one hex in all seven tiers: ${ctlName}`, () => {
    const path = write(ctlText, `${ctlName.split(' ')[0]}.runar.ts`);
    for (const off of [false, true]) {
      const got: Record<string, string> = {};
      let want = '';
      for (const tier of TIERS) {
        const t = off ? foldOff(tier) : tier;
        const hex = compileHex(t, path);
        if (want === '') want = hex;
        got[tier.id] = hex === want ? 'same' : `differs: ${hex.slice(0, 64)}`;
      }
      expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
    }
  }, 900_000);
  }
});
