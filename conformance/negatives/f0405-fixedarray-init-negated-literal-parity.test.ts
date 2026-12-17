import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0405 (CL-BUG-061, compiler-pipeline-b-098) — the N-133 FixedArray
// initializer element-type check refuses a negated bigint literal, and an
// oversize bigint literal, in a boolean or ByteString slot.
//
// The defect, in every tier's expand-fixed-arrays pass: `familyOfLiteral`
// knew only the bare BigIntLiteral node, while the validator's own literal
// rule (`isLiteralExpression`) also admits `-<bigint literal>`. A negated
// element therefore had no family, the check declined to judge it, and
// `FixedArray<boolean, 2> = [-1n, true]` compiled in all seven tiers (`4f`,
// OP_1NEGATE, so `this.flags[0]` read as true), as did a ByteString slot
// holding `-5n` (the script pushed the byte 0x85 as the "ByteString"). The
// scalar form `readonly flag: boolean = -1n` was already refused by typecheck.
// Zig had a second gap of the same kind: an integer literal too large for i64
// parses as `.literal_bigint`, which its family function also did not know, so
// `FixedArray<ByteString, 2> = [99999999999999999999999n, ...]` compiled in
// Zig while the six peers refused it.
//
// What this proves, per tier, fold ON and fold OFF: a negated bigint literal
// in a boolean slot, in a ByteString slot (readonly and stateful), in a
// `.runar.py` boolean array, and an oversize bigint literal in a ByteString
// slot are refused with the N-133 sentence; negated literals in bigint slots
// (flat and nested) still compile, to one hex across all seven tiers.
// What it does NOT prove: anything about ANF lowering's handling of an
// initializer it cannot extract (left as is), or surfaces other than
// `.runar.ts` and `.runar.py`.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0405-'));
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

const diag = (prop: string, i: number, declared: string) =>
  `Property '${prop}' initializer element ${i} is a bigint literal, but the FixedArray element type is '${declared}'`;

const BAD = [
  {
    name: 'FixedArray<boolean, 2> = [-1n, true]',
    file: 'NegBool.runar.ts',
    text: `import { SmartContract, assert, FixedArray } from 'runar-lang';
export class NegBool extends SmartContract {
  readonly flags: FixedArray<boolean, 2> = [-1n, true];
  constructor() { super(); }
  public go() { assert(this.flags[0]); }
}
`,
    diag: diag('flags', 0, 'boolean'),
  },
  {
    name: 'FixedArray<ByteString, 2> = [-5n, toByteString(ab)]',
    file: 'NegBytes.runar.ts',
    text: `import { SmartContract, assert, FixedArray, toByteString } from 'runar-lang';
import type { ByteString } from 'runar-lang';
export class NegBytes extends SmartContract {
  readonly h: FixedArray<ByteString, 2> = [-5n, toByteString('ab')];
  constructor() { super(); }
  public go(x: ByteString) { assert(this.h[0] === x); }
}
`,
    diag: diag('h', 0, 'ByteString'),
  },
  {
    name: 'stateful FixedArray<ByteString, 2> = [toByteString(ab), -1n]',
    file: 'NegState.runar.ts',
    text: `import { StatefulSmartContract, assert, FixedArray, toByteString } from 'runar-lang';
import type { ByteString } from 'runar-lang';
export class NegState extends StatefulSmartContract {
  h: FixedArray<ByteString, 2> = [toByteString('ab'), -1n];
  constructor() { super(); }
  public go(x: ByteString) { this.h[0] = x; assert(true); }
}
`,
    diag: diag('h', 1, 'ByteString'),
  },
  {
    name: '.runar.py FixedArray[Bool, 2] = [-1, True]',
    file: 'NegPy.runar.py',
    text: `from runar import SmartContract, Bool, FixedArray, Readonly, public, assert_

class NegPy(SmartContract):
    flags: Readonly[FixedArray[Bool, 2]] = [-1, True]

    def __init__(self):
        super().__init__()

    @public
    def go(self):
        assert_(self.flags[0])
`,
    diag: diag('flags', 0, 'boolean'),
  },
  {
    // The Zig-only member: an integer literal past i64 is `.literal_bigint`.
    name: 'FixedArray<ByteString, 2> = [99999999999999999999999n, toByteString(ab)]',
    file: 'BigBytes.runar.ts',
    text: `import { SmartContract, assert, FixedArray, toByteString } from 'runar-lang';
import type { ByteString } from 'runar-lang';
export class BigBytes extends SmartContract {
  readonly h: FixedArray<ByteString, 2> = [99999999999999999999999n, toByteString('ab')];
  constructor() { super(); }
  public go(x: ByteString) { assert(this.h[0] === x); }
}
`,
    diag: diag('h', 0, 'ByteString'),
  },
];

const CONTROLS = [
  [
    'NegCtl (bigint slots, negated literal)',
    'NegCtl.runar.ts',
    `import { SmartContract, assert, FixedArray } from 'runar-lang';
export class NegCtl extends SmartContract {
  readonly a: FixedArray<bigint, 2> = [-1n, 3n];
  constructor() { super(); }
  public go(x: bigint) { assert(this.a[0] === x); }
}
`,
  ],
  [
    'NegGridCtl (nested bigint grid, negated literals)',
    'NegGridCtl.runar.ts',
    `import { SmartContract, assert, FixedArray } from 'runar-lang';
export class NegGridCtl extends SmartContract {
  readonly g: FixedArray<FixedArray<bigint, 2>, 2> = [[-1n, 2n], [3n, -4n]];
  constructor() { super(); }
  public go(x: bigint) { assert(this.g[1][1] === x); }
}
`,
  ],
] as const;

describe('F-0405: a negated or oversize bigint literal in a non-bigint FixedArray initializer slot is refused by every tier', () => {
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

  for (const [ctlName, file, text] of CONTROLS) {
    it(`control compiles to one hex in all seven tiers: ${ctlName}`, () => {
      const path = write(text, file);
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        let want = '';
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const hex = compileHex(t, path);
          if (want === '') want = hex;
          got[tier.id] = hex === want ? 'same' : `differs: ${hex.slice(0, 64)}`;
        }
        expect(want, `fold ${off ? 'off' : 'on'}: empty hex`).not.toBe('');
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      }
    }, 900_000);
  }
});
