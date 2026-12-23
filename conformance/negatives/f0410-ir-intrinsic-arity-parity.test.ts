import { afterAll, describe, it, expect } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { REPO, buildIrTiers, compileHex, judge, missingTierIds, type Tier } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0410 (CL-BUG-068) -- `--ir` calls to the compiler's own intrinsics were not
 * arity-checked.
 *
 * Every loader compares the argument count of a builtin `call` with the
 * frontend's signature table. Three names the stack lowerers dispatch on are
 * not in that table, because no source program may call them:
 * `computeStateOutput` (3), `computeStateOutputHash` (2) and `__array_access`
 * (2, the lowering of `bytes[i]`). Measured before the fix, on the
 * stateful-counter golden with one extra call in `increment`:
 *
 *   - surplus arguments compiled. The surplus reference still pulls its value
 *     to the top of the stack, so the script differs from the honest one and
 *     tiers disagree about the program: Ruby alone refused
 *     computeStateOutput/4, Rust alone refused __array_access/3;
 *   - too few arguments ended in a raw index error ("index out of range [2]
 *     with length 2", "Value 'undefined' not found on stack").
 *
 * What this proves, fold ON and fold OFF: each `--ir` CLI refuses a wrong count
 * for these names, in either direction and also inside an `if` arm, with the
 * same arity sentence it uses for a builtin; a surplus argument to a listed
 * builtin (ecPointX) is refused the same way; a `method_call` spelling is
 * refused by F-0173's rule; `buildStateOutput`, `getStateScript` and
 * `deserializeState`, which only Zig used to lower as calls, are refused at any
 * count; and the right counts still compile to one hex.
 * What it does NOT prove: anything about in-process entry points that skip the
 * loader, or that every tier supports `__array_access` (Ruby, Java and Zig
 * refuse it at any count, so it has no cross-tier positive control here).
 */

const DIR = mkdtempSync(join(tmpdir(), 'f0410-'));
afterAll(() => rmSync(DIR, { recursive: true, force: true }));

type Binding = { name: string; value: Record<string, unknown> };
type Ir = { methods: Array<{ name: string; params: Array<{ name: string; type: string }>; body: Binding[] }> };

const GOLDEN = readFileSync(join(REPO, 'conformance/tests/stateful-counter/expected-ir.json'), 'utf8');

/** `increment` with extra bindings spliced in just before its state write. */
function withCall(value: Record<string, unknown>, nested = false): Ir {
  const ir = JSON.parse(GOLDEN) as Ir;
  const m = ir.methods.find((x) => x.name === 'increment')!;
  const at = m.body.findIndex((b) => b.value.kind === 'update_prop');
  expect(at, 'the golden still writes state').toBeGreaterThan(0);
  const use: Binding[] = [
    { name: 'zCall', value },
    { name: 'zLen', value: { kind: 'call', func: 'len', args: ['zCall'] } },
    { name: 'zMin', value: { kind: 'load_const', value: 0 } },
    { name: 'zCmp', value: { kind: 'bin_op', op: '>', left: 'zLen', right: 'zMin' } },
    { name: 'zAssert', value: { kind: 'assert', value: 'zCmp' } },
  ];
  const load: Binding[] = [
    { name: 'zPre', value: { kind: 'load_param', name: 'txPreimage' } },
    { name: 'zState', value: { kind: 'get_state_script' } },
    { name: 'zAmt', value: { kind: 'load_param', name: '_newAmount' } },
  ];
  const body: Binding[] = nested
    ? [
        { name: 'zZero', value: { kind: 'load_const', value: 0 } },
        { name: 'zCond', value: { kind: 'bin_op', op: '>', left: 'zAmt', right: 'zZero' } },
        { name: 'zIf', value: { kind: 'if', cond: 'zCond', then: use, else: [] } },
      ]
    : use;
  m.body.splice(at, 0, ...load, ...body);
  return ir;
}


const [zPre, zState, zAmt] = ['zPre', 'zState', 'zAmt'];
const call = (func: string, args: string[]) => ({ kind: 'call', func, args });

let n = 0;
function write(ir: unknown): string {
  const p = join(DIR, `p${n++}.ir.json`);
  writeFileSync(p, JSON.stringify(ir));
  return p;
}

const ALL = buildIrTiers();
const TIERS = ALL.filter((t) => t.cmd !== null);
const foldOn = (t: Tier): Tier => ({
  ...t,
  argsFor: (p) => t.argsFor(p).filter((a) => a !== '--disable-constant-folding'),
});

function refusals(path: string, want: RegExp): Record<string, string> {
  const got: Record<string, string> = {};
  for (const on of [false, true]) {
    for (const tier of TIERS) {
      const r = judge(on ? foldOn(tier) : tier, path);
      got[`${tier.id}/fold-${on ? 'on' : 'off'}`] =
        r.verdict !== 'rejected'
          ? 'ACCEPTED'
          : want.test(r.diag)
            ? 'refused'
            : `refused with wrong diagnostic: ${r.diag.slice(-200)}`;
    }
  }
  return got;
}
const allRefused = () =>
  Object.fromEntries([false, true].flatMap((on) => TIERS.map((t) => [`${t.id}/fold-${on ? 'on' : 'off'}`, 'refused'])));

/** Rust says "it takes exactly 3", the others "it takes 3". */
const arity = (func: string, got: number, takes: number) =>
  new RegExp(`calls ${func}\\(\\) with ${got} argument\\(s\\); it takes (exactly )?${takes}`);

describe('F-0410: a wrong argument count to a compiler intrinsic is refused on --ir', () => {
  it('the matrix is complete', () => {
    expect(TIERS.length).toBeGreaterThan(0);
    if (isCiEnv(process.env)) expect(missingTierIds(ALL)).toEqual([]);
  });

  const BAD: Array<{ func: string; takes: number; args: string[] }> = [
    { func: 'computeStateOutput', takes: 3, args: [] },
    { func: 'computeStateOutput', takes: 3, args: [zPre, zState] },
    { func: 'computeStateOutput', takes: 3, args: [zPre, zState, zAmt, zAmt] },
    { func: 'computeStateOutputHash', takes: 2, args: [] },
    { func: 'computeStateOutputHash', takes: 2, args: [zPre] },
    { func: 'computeStateOutputHash', takes: 2, args: [zPre, zState, zAmt] },
    { func: '__array_access', takes: 2, args: [zState] },
    { func: '__array_access', takes: 2, args: [zState, zAmt, zAmt] },
    { func: 'ecPointX', takes: 1, args: [zState, zPre] },
  ];
  for (const c of BAD) {
    it(`refused: ${c.func} with ${c.args.length} argument(s)`, () => {
      const path = write(withCall(call(c.func, c.args)));
      expect(refusals(path, arity(c.func, c.args.length, c.takes))).toEqual(allRefused());
    }, 900_000);
  }

  it('refused inside an if arm', () => {
    const path = write(withCall(call('computeStateOutput', [zPre, zState, zAmt, zAmt]), true));
    expect(refusals(path, arity('computeStateOutput', 4, 3))).toEqual(allRefused());
  }, 900_000);

  for (const [func, args] of [['ecPointX', [zState, zPre]], ['computeStateOutput', []]] as const) {
    it(`refused as a method_call: ${func}`, () => {
      const path = write(withCall({ kind: 'method_call', object: 'this', method: func, args: [...args] }));
      const want = new RegExp(`method_call '${func}' does not name a private method`);
      expect(refusals(path, want)).toEqual(allRefused());
    }, 900_000);
  }

  // Review finding Z1: Zig alone lowered these three as calls. No tier's
  // frontend emits them that way, so each is an unknown name at any count.
  // Zig's InvalidBuiltin carries no function name.
  for (const [func, args] of [
    ['buildStateOutput', [zPre, zState, zAmt]],
    ['buildStateOutput', [zPre, zState, zAmt, zAmt]],
    ['getStateScript', []],
    ['getStateScript', [zPre, zAmt]],
    ['deserializeState', [zPre]],
    ['deserializeState', [zPre, zState, zAmt]],
  ] as const) {
    it(`refused as an unknown call name: ${func} with ${args.length} argument(s)`, () => {
      const path = write(withCall(call(func, [...args])));
      const want = new RegExp(`unknown (builtin function|builtin|function)\\W{1,3}${func}\\b|InvalidBuiltin`, 'i');
      expect(refusals(path, want)).toEqual(allRefused());
    }, 900_000);
  }

  for (const [func, args] of [
    ['computeStateOutput', [zPre, zState, zAmt]],
    ['computeStateOutputHash', [zPre, zState]],
  ] as const) {
    it(`control: ${func} with ${args.length} arguments compiles to one hex`, () => {
      const path = write(withCall(call(func, [...args])));
      for (const on of [false, true]) {
        const hexes = new Set(TIERS.map((t) => compileHex(on ? foldOn(t) : t, path)));
        expect(hexes.size, `fold ${on ? 'on' : 'off'}`).toBe(1);
        expect([...hexes][0]!.length).toBeGreaterThan(0);
      }
    }, 900_000);
  }
});
