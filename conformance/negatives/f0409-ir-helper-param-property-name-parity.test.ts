import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { buildIrTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0409 (CL-BUG-067) -- an `--ir` private method whose parameter has the
 * name of a property is refused by every tier.
 *
 * Every frontend binds such a helper parameter as `<name>@local` (N-016,
 * `localName` in 04-anf-lower.ts), because stack lowering resolves
 * `load_prop <name>` and `load_param <name>` BY NAME: an inlined helper's
 * argument pushed under the property's own name is what `this.<name>` then
 * reads. Hand-written IR skips that rename. Measured at 4411dbb1f on the
 * frontend ANF of `HPMut` with `count@local` renamed back to `count`:
 * all seven tiers compiled it, to one script, in which `this.count + count`
 * reads the helper's argument twice (`OP_DUP` where the source has
 * `OP_OVER`), so the committed state is 2d instead of count + d.
 *
 * The rule is the frontends' own, applied at the `--ir` boundary: a
 * parameter of a private method (not the constructor) may not share a
 * property's name, readonly or mutable, with one shared sentence:
 *
 *   IR validation: method '<m>': parameter '<p>' has the name of a property;
 *   stack lowering resolves this.<p> by name and would read the argument, so
 *   the frontends bind it as '<p>@local'
 *
 * The reviewer's second shape (a helper parameter named like a PUBLIC
 * parameter that collides with a mutable property, read through
 * `renamedParams`) was already refused by every tier at 4411dbb1f ("method
 * parameter 'count' is not on the stack"); it is also caught by this rule now.
 * This is the REFUSE variant only: scoping helper slots by identity instead of
 * by name is the open architectural decision (X-0016/X-0017) and not made here.
 *
 * WHAT THIS PROVES: with folding off and on, all seven tiers refuse the three
 * shapes with the shared sentence, and the frontend ANF of the same contracts
 * (where the parameter is `<p>@local`, or has another name) still compiles to
 * one hex across tiers.
 *
 * WHAT IT DOES NOT PROVE: the source path (unchanged: no frontend emits the
 * shape). Locally the Zig rows stay red until `runar-zig` is rebuilt from
 * source on Zig 0.16 (CI does).
 */

const foldOn = (t: Tier): Tier => ({
  ...t,
  argsFor: (p) => t.argsFor(p).filter((a) => a !== '--disable-constant-folding'),
});
const IR_TIERS = buildIrTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0409-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'probe.ir.json');
  writeFileSync(path, text);
  return path;
}

type Ir = { methods: Array<{ name: string; params: Array<{ name: string }> }> };

function irOf(source: string, fileName: string): Ir {
  const r = compile(source, { fileName, disableConstantFolding: true });
  if (!r.success || !r.anf) throw new Error(`${fileName}: ${r.diagnostics.map((d) => d.message).join('; ')}`);
  return JSON.parse(
    JSON.stringify(r.anf, (k, v: unknown) => {
      if (k === 'sourceLoc') return undefined;
      if (typeof v === 'bigint') return Number(v);
      return v;
    }),
  ) as Ir;
}

/** `ir` with every occurrence of `from` inside helper `h` (params, operands, @ref:) renamed to `to`. */
function renameInHelper(ir: Ir, from: string, to: string): string {
  const out = JSON.parse(JSON.stringify(ir)) as Ir;
  const i = out.methods.findIndex((m) => m.name === 'h');
  expect(i, 'the contract has a helper h').toBeGreaterThanOrEqual(0);
  const before = JSON.stringify(out.methods[i]);
  const after = before
    .split(`"${from}"`)
    .join(`"${to}"`)
    .split(`"@ref:${from}"`)
    .join(`"@ref:${to}"`);
  expect(after, `helper h mentions ${from}`).not.toBe(before);
  out.methods[i] = JSON.parse(after);
  return JSON.stringify(out);
}

const HP_MUT = `import { StatefulSmartContract, assert } from 'runar-lang';
export class HPMut extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  private h(count: bigint): bigint { return this.count + count; }
  public inc(d: bigint) { this.count = this.h(d); assert(true); }
}`;

const HP_PARAM = `import { StatefulSmartContract, assert } from 'runar-lang';
export class HPParam extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  private h(c: bigint): bigint { return c + 1n; }
  public inc(count: bigint, d: bigint) { this.count = this.h(d) + count; assert(true); }
}`;

const HP_RO = `import { SmartContract, assert } from 'runar-lang';
export class HPRo extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  private h(k: bigint): bigint { return this.k + k; }
  public unlock(d: bigint, want: bigint) { assert(this.h(d) === want); }
}`;

const CASES: Array<{ name: string; param: string; src: () => Ir; bad: (ir: Ir) => string }> = [
  {
    name: 'helper parameter named like a mutable property (HPMut)',
    param: 'count',
    src: () => irOf(HP_MUT, 'HPMut.runar.ts'),
    bad: (ir) => renameInHelper(ir, 'count@local', 'count'),
  },
  {
    name: 'helper parameter named like a public parameter that collides with a mutable property (HPParam)',
    param: 'count',
    src: () => irOf(HP_PARAM, 'HPParam.runar.ts'),
    bad: (ir) => renameInHelper(ir, 'c', 'count'),
  },
  {
    name: 'helper parameter named like a readonly property (HPRo)',
    param: 'k',
    src: () => irOf(HP_RO, 'HPRo.runar.ts'),
    bad: (ir) => renameInHelper(ir, 'k@local', 'k'),
  },
];

const SENTENCE = (m: string, p: string): string =>
  `IR validation: method '${m}': parameter '${p}' has the name of a property; ` +
  `stack lowering resolves this.${p} by name and would read the argument, so the frontends bind it as '${p}@local'`;

describe('F-0409: an --ir helper parameter named like a property is refused by every tier', () => {
  it('has all seven IR tiers', () => {
    expect(IR_TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of CASES) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.bad(c.src()));
      const want = SENTENCE('h', c.param);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const on of [false, true]) {
        for (const tier of IR_TIERS) {
          const key = `${tier.id}/fold-${on ? 'on' : 'off'}`;
          const r = judge(on ? foldOn(tier) : tier, path);
          got[key] =
            r.verdict === 'rejected'
              ? r.diag.includes(want)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-200)}`
              : `ACCEPTED: ${r.diag.slice(0, 40)}`;
          expected[key] = 'rejected';
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);

    it(`control, accepted with one hex: the frontend ANF of ${c.name.split('(')[1]!.replace(')', '')}`, () => {
      const path = write(JSON.stringify(c.src()));
      const got: Record<string, string> = {};
      for (const tier of IR_TIERS) got[tier.id] = compileHex(tier, path);
      expect(new Set(Object.values(got)).size, JSON.stringify(got)).toBe(1);
    }, 900_000);
  }
});

/** `ir` with binding / loop variable `from` of method `method` (and its reads) renamed to `to`. */
function renameLocal(ir: Ir, method: string, from: string, to: string): string {
  const out = JSON.parse(JSON.stringify(ir)) as Ir;
  const i = out.methods.findIndex((m) => m.name === method);
  const before = JSON.stringify(out.methods[i]);
  const after = before.split(`"${from}"`).join(`"${to}"`).split(`"@ref:${from}"`).join(`"@ref:${to}"`);
  expect(after, `${method} mentions ${from}`).not.toBe(before);
  out.methods[i] = JSON.parse(after);
  return JSON.stringify(out);
}

const LOCALS = `import { StatefulSmartContract, assert } from 'runar-lang';
export class Locals extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  private h(x: bigint): bigint { const y = x + 1n; return y * 2n; }
  public go(x: bigint) {
    const k = x + 5n;
    for (let i = 0n; i < 2n; i++) { assert(this.count + i > 0n); }
    this.count = this.count + k + this.h(x);
  }
}`;

describe('F-0987: an --ir binding or loop variable named like a property is refused by every tier', () => {
  const sentence = (m: string, what: string): string =>
    `IR validation: method '${m}': ${what} 'count' has the name of a property; ` +
    `stack lowering resolves this.count by name and would read the ${what}, so the frontends bind it as 'count@local'`;
  const cases: Array<[string, string, string]> = [
    ['go', 'k', 'binding'],
    ['go', 'i', 'loop variable'],
    ['h', 'y', 'binding'],
  ];
  for (const [method, from, what] of cases) {
    it(`refused: ${what} ${from} of ${method} renamed to count`, () => {
      const path = write(renameLocal(irOf(LOCALS, 'Locals.runar.ts'), method, from, 'count'));
      for (const tier of IR_TIERS) {
        const r = judge(tier, path);
        expect(r.verdict, `${tier.id}: ${r.diag.slice(0, 80)}`).toBe('rejected');
        expect(r.diag, tier.id).toContain(sentence(method, what));
      }
    }, 900_000);

    it(`control: ${what} ${from} of ${method} renamed to count@local keeps the script`, () => {
      const ir = irOf(LOCALS, 'Locals.runar.ts');
      const renamed = write(renameLocal(ir, method, from, 'count@local'));
      const plain = write(JSON.stringify(ir));
      for (const tier of IR_TIERS) expect(compileHex(tier, renamed), tier.id).toBe(compileHex(tier, plain));
    }, 900_000);
  }
});
