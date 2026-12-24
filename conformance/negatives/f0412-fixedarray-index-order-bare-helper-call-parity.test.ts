import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0412 (CL-BUG-089, compiler-pipeline-b-097) — the N-048 FixedArray
// evaluation-order guard counts a BARE-IDENTIFIER call to a private method
// (`bump()`, not `this.bump()`) as a side effect, as it already did for the
// `this.` form.
//
// The defect, in every tier's expand-fixed-arrays pass: a call was treated as
// side-effect-free whenever its callee was a bare identifier, on the theory
// that a bare identifier names a builtin. ANF lowering, however, resolves a
// bare `name(...)` to the private method `name` when one exists, and that
// helper can write state. So in `const v = bump() + this.arr[this.k + 0n]`
// every tier hoisted `__idx_0 = this.k + 0` above the call that increments
// `k` (Go IR: `t10 load_prop k; __idx_0 = @ref:t12; t14 method_call bump`),
// reading arr[old k] where the source reads arr[new k]. In the write form
// `this.arr[this.k] = bump()` (a pure index), the value is hoisted to
// `__val_K` ahead of the dispatch that reads `this.k`, so the write landed in
// arr[new k] where the source targets arr[old k]. All seven
// tiers accepted both and agreed byte for byte, while the `this.bump()`
// spelling of the same program was refused by all seven.
//
// What this proves, per tier, fold ON and fold OFF: the read and write forms
// with a bare call to a state-writing private helper are refused with the
// N-048 diagnostic; a bare BUILTIN call next to a computed index (`abs(x) +
// this.arr[this.k + 0n]`) and a bare private call in its own statement still
// compile, to one hex across all seven tiers.
// The same read form is also pinned on the `.runar.move` surface, whose
// helpers are called bare by design.
// What it does NOT prove: anything about surfaces other than `.runar.ts` and
// `.runar.move`;
// and the guard stays syntactic, so a bare call to a PURE private helper next
// to a computed index is now refused too, exactly as `this.helper()` already
// was.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0412-'));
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

const DIAG = 'FixedArray index would be evaluated out of source order';

const contract = (name: string, body: string) => `import { StatefulSmartContract, assert, FixedArray, abs } from 'runar-lang';
export class ${name} extends StatefulSmartContract {
  k: bigint = 0n;
  arr: FixedArray<bigint, 2> = [5n, 7n];
  constructor() { super(); }
  private bump(): bigint { this.k = this.k + 1n; return 0n; }
  public go(want: bigint) {
    ${body}
  }
}
`;

const BAD = [
  {
    name: 'read: const v = bump() + this.arr[this.k + 0n]',
    file: 'Hb.runar.ts',
    text: contract('Hb', 'const v = bump() + this.arr[this.k + 0n];\n    assert(v === want);'),
  },
  {
    name: 'write: this.arr[this.k] = bump()',
    file: 'Hw.runar.ts',
    text: contract('Hw', 'this.arr[this.k] = bump();\n    assert(want > 0n);'),
  },
  {
    // The Move surface calls its helpers bare (`fun bump()` is called as
    // `bump()`), so there this is the ordinary spelling, not a corner case.
    name: '.runar.move read: let v = bump() + self.arr[self.k + 0]',
    file: 'Mv.runar.move',
    text: `module Mv {
    use runar::StatefulSmartContract;

    resource struct Mv {
        k: &mut bigint = 0,
        arr: &mut FixedArray<bigint, 2> = [5, 7],
    }

    fun bump(): bigint {
        self.k = self.k + 1;
        return 0;
    }

    public fun go(want: bigint) {
        let v: bigint = bump() + self.arr[self.k + 0];
        assert!(v == want, 0);
    }
}
`,
  },
];

const CONTROLS = [
  [
    'bare builtin next to a computed index',
    'BuiltinCtl.runar.ts',
    contract('BuiltinCtl', 'const v = abs(want) + this.arr[this.k + 0n];\n    assert(v > 0n);'),
  ],
  [
    'bare private call in its own statement',
    'SplitCtl.runar.ts',
    contract('SplitCtl', 'const b = bump();\n    const v = b + this.arr[this.k + 0n];\n    assert(v === want);'),
  ],
] as const;

describe('F-0412: a bare-identifier call to a private helper is an effect for the N-048 index-order guard in every tier', () => {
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
              ? r.diag.toLowerCase().includes(DIAG.toLowerCase())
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
