import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import { compile } from 'runar-compiler';
import {
  CONSENSUS_SPEND_CONTEXT,
  newConsensusSpend,
} from '../../packages/runar-testing/src/consensus-spend.js';
import { Tier, buildSourceTiers, compileHex, judge } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0253 -- the operand an `asm()` span pops is not dead code.
 *
 * A span with `in_arity` above 0 pops the top slots of the stack, whatever
 * bindings hold them; its `raw_script` node names none of them. DCE therefore
 * saw `const v = x - 1n;` in front of such a span as unreferenced, and deleted
 * it as soon as an EC rewrite anywhere in the contract armed the pass. The span
 * then read `x`: a contract that must reject x = 1 accepted it. The constant
 * folder did the same by dropping the read that kept an operand on the stack.
 *
 * All seven tiers now compile a method that reaches such a span as written: no
 * folding, no EC rewrite, no DCE.
 *
 * What this proves, per available tier, fold OFF and ON, with no EC call, with
 * a rewritten one in another method and with one in the same method: the script
 * accepts and rejects what the source says, on `@bsv/sdk` Spend under consensus
 * rules. The expected verdicts are derived by hand from the source. Folding does
 * not change these scripts, and every tier emits the bytes of the TS tier, also
 * when the span or the code it depends on is two calls away.
 *
 * What it does NOT prove: that a span's declared arity is true, or that its
 * body does not read below it (OP_PICK, OP_DEPTH). Both are trusted. Nor that a
 * span that pops TWO OR MORE slots after a call to a private helper finds one
 * per local: it does not. In `v = this.k(x); u = x + 3n; asm(OP_ADD, 2 in)` a
 * second copy of `u` sits above `v`, with and without the optimizers, in all
 * tiers. That is a separate defect.
 */

const P = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8';

interface Shape {
  id: string;
  name: string;
  /** Private methods. */
  priv?: string;
  body: string;
  /** [x, y] tuples. */
  accept: [bigint, bigint][];
  reject: [bigint, bigint][];
}

const SHAPES: Shape[] = [
  {
    id: 'Top',
    name: 'one operand; the script result is x - 1',
    body: `const v: bigint = x - 1n; asm({ body: '61', in_arity: 1, out_arity: 1 });`,
    accept: [[0n, 0n], [2n, 0n]],
    reject: [[1n, 0n], [1n, 5n]],
  },
  {
    id: 'Two',
    name: 'two operands; the script result is (x + 1) + (y + 1)',
    body: `const u: bigint = x + 1n; const v: bigint = y + 1n; asm({ body: '93', in_arity: 2, out_arity: 1 });`,
    accept: [[1n, -1n], [0n, 0n], [3n, -3n]],
    reject: [[-1n, -1n], [1n, -3n]],
  },
  {
    id: 'Folded',
    name: 'a folded operand on top of a parameter; the script result is y + (2 - 1)',
    body: `const d: bigint = 2n - 1n; asm({ body: '93', in_arity: 2, out_arity: 1 });`,
    accept: [[0n, 0n], [7n, 1n], [-1n, 3n]],
    reject: [[0n, -1n], [5n, -1n]],
  },
  {
    id: 'Verify',
    name: 'OP_VERIFY on x - 1, then an assert',
    body: `const v: bigint = x - 1n; asm({ body: '69', in_arity: 1, out_arity: 0 }); assert(y === 4n);`,
    accept: [[0n, 4n], [2n, 4n]],
    reject: [[1n, 4n], [0n, 5n]],
  },
  {
    id: 'Arm',
    name: 'OP_VERIFY on x - 7 in an if arm',
    body: `if (x > 5n) { const v: bigint = x - 7n; asm({ body: '69', in_arity: 1, out_arity: 0 }); } assert(y === 4n);`,
    accept: [[6n, 4n], [8n, 4n], [0n, 4n]],
    reject: [[7n, 4n], [6n, 3n]],
  },
  {
    id: 'Loop',
    name: 'OP_VERIFY on y - i in each lap of a loop',
    body: `for (let i: bigint = 0n; i < 3n; i++) { const v: bigint = y - i; asm({ body: '69', in_arity: 1, out_arity: 0 }); } assert(x === 4n);`,
    accept: [[4n, 3n], [4n, -1n]],
    reject: [[4n, 0n], [4n, 1n], [4n, 2n], [3n, 3n]],
  },
  {
    id: 'Helper',
    name: 'the span sits in a private helper, OP_VERIFY on x - 1',
    priv: `private h(q: bigint): void { const v: bigint = q - 1n; asm({ body: '69', in_arity: 1, out_arity: 0 }); }`,
    body: `this.h(x); assert(y === 4n);`,
    accept: [[0n, 4n], [2n, 4n]],
    reject: [[1n, 4n], [2n, 5n]],
  },
  {
    id: 'Callee',
    name: 'the span pops the result of a helper that folds and has dead code: 2x',
    priv: `private k(q: bigint): bigint { const w: bigint = q + (4n - 9n); return q * 2n; }`,
    body: `const v: bigint = this.k(x); asm({ body: '61', in_arity: 1, out_arity: 1 });`,
    accept: [[-1n, 0n], [1n, 0n]],
    reject: [[0n, 0n], [0n, 7n]],
  },
  {
    id: 'CallerDeep',
    name: 'the span is two calls down and the caller has a folded, dead local: OP_VERIFY on x - 1',
    priv: `private h2(q: bigint): void { const v: bigint = q - 1n; asm({ body: '69', in_arity: 1, out_arity: 0 }); }
  private h1(q: bigint): void { this.h2(q); }`,
    body: `const w: bigint = y + (4n - 9n); this.h1(x); assert(y === 4n);`,
    accept: [[0n, 4n], [2n, 4n]],
    reject: [[1n, 4n], [2n, 5n]],
  },
  {
    id: 'CalleeDeep',
    name: 'the span pops a result computed two calls down, where a local is folded and dead: 2x',
    priv: `private k2(q: bigint): bigint { const w: bigint = q + (4n - 9n); return q * 2n; }
  private k1(q: bigint): bigint { return this.k2(q); }`,
    body: `const v: bigint = this.k1(x); asm({ body: '61', in_arity: 1, out_arity: 1 });`,
    accept: [[-1n, 0n], [1n, 0n]],
    reject: [[0n, 0n], [0n, 7n]],
  },
  {
    id: 'NestedCall',
    name: 'the span helper is called in an if arm and in a loop, next to a folded, dead local',
    priv: `private h(q: bigint): void { const v: bigint = q - 1n; asm({ body: '69', in_arity: 1, out_arity: 0 }); }`,
    body: `const w: bigint = y + (4n - 9n); if (x > 5n) { this.h(y); } for (let i: bigint = 0n; i < 2n; i++) { this.h(x + i); } assert(y < 5n);`,
    accept: [[2n, 1n], [7n, 3n], [7n, 0n]],
    reject: [[7n, 1n], [1n, 3n], [0n, 3n], [2n, 5n]],
  },
];

type Ec = 'none' | 'other' | 'same';
const EC_VARIANTS: { key: Ec; label: string }[] = [
  { key: 'none', label: 'no EC call' },
  { key: 'other', label: 'an EC rewrite in another method' },
  { key: 'same', label: 'an EC rewrite in the same method' },
];
const EC_LINE = `assert(ecNegate(ecNegate(p)) === p);`; // rewritten to p === p

const source = (s: Shape, ec: Ec): string =>
  `import { UnsafeSmartContract, assert, asm, ecNegate } from 'runar-lang';
import type { Point } from 'runar-lang';
class ${s.id} extends UnsafeSmartContract {
  constructor() { super(); }
  ${s.priv ?? ''}
  public m(${ec === 'same' ? 'p: Point, ' : ''}x: bigint, y: bigint) {
    ${ec === 'same' ? EC_LINE : ''}
    ${s.body}
  }
  ${ec === 'other' ? `public other(p: Point) { ${EC_LINE} }` : ''}
}
`;

/** Minimal push of a small script number. */
function pushNum(n: bigint): string {
  if (n === 0n) return '00';
  if (n === -1n) return '4f';
  if (n > 0n && n <= 16n) return (0x50 + Number(n)).toString(16);
  if (n < 0n && n > -128n) return '01' + (0x80 + Number(-n)).toString(16);
  throw new Error('pushNum only handles -127..16');
}

/** `@bsv/sdk` Spend under consensus rules; a thrown validation error is a failed spend. */
function accepts(lockingHex: string, unlockingHex: string): boolean {
  try {
    return newConsensusSpend({
      ...CONSENSUS_SPEND_CONTEXT,
      lockingScript: LockingScript.fromHex(lockingHex),
      unlockingScript: UnlockingScript.fromHex(unlockingHex),
      otherInputs: [],
      outputs: [],
    }).validate();
  } catch {
    return false;
  }
}

/** The vectors on which the script and the source disagree. */
function disagreements(hex: string, s: Shape, ec: Ec): string[] {
  const out: string[] = [];
  const check = (vs: [bigint, bigint][], want: boolean): void => {
    for (const [x, y] of vs) {
      const unlock = (ec === 'same' ? `40${P}` : '') + pushNum(x) + pushNum(y) + (ec === 'other' ? '00' : '');
      if (accepts(hex, unlock) !== want) out.push(`x=${x} y=${y}: must ${want ? 'accept' : 'reject'}`);
    }
  };
  check(s.accept, true);
  check(s.reject, false);
  return out;
}

function tsCompile(text: string, name: string, disableConstantFolding: boolean): string {
  const r = compile(text, { fileName: `${name}.runar.ts`, disableConstantFolding });
  if (!r.success || !r.scriptHex) throw new Error(r.diagnostics.map((d) => d.message).join('; '));
  return r.scriptHex;
}
const tsHex = (s: Shape): string => tsCompile(source(s, 'none'), s.id, true);

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const MODES: { label: string; tier: (t: Tier) => Tier }[] = [
  { label: 'fold OFF', tier: foldOff },
  { label: 'fold ON', tier: (t) => t },
];

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0253-asm-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
const write = (name: string, text: string): string => {
  const p = join(dir, `${name}.runar.ts`);
  writeFileSync(p, text);
  return p;
};

describe('F-0253 an asm() span pops the operands the source put there -- seven tiers, executed on @bsv/sdk', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TIERS.find((t) => t.id === 'ts')).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  it('the script every tier emitted before the fix contradicts the source', () => {
    // What method `m` of `Top` compiled to with the rewrite in another method:
    // the subtraction is gone, and the span (OP_NOP) reads y.
    expect(disagreements('6177', SHAPES[0]!, 'none')).toEqual([
      'x=0 y=0: must accept',
      'x=2 y=0: must accept',
      'x=1 y=5: must reject',
    ]);
  });

  for (const s of SHAPES) {
    for (const ec of EC_VARIANTS) {
      for (const mode of MODES) {
        describe(`${s.name}; ${ec.label} (${mode.label})`, () => {
          for (const tier of TIERS) {
            it(`${tier.id} emits bytes that execute as the source`, () => {
              const hex = compileHex(mode.tier(tier), write(s.id, source(s, ec.key)));
              expect(disagreements(hex, s, ec.key)).toEqual([]);
            }, 240_000);
          }
        });
      }
    }
  }

  describe('the folder does not touch a method such a span is in, nor a helper it calls', () => {
    for (const tier of TIERS) {
      it(`${tier.id} emits the same bytes with folding ON and OFF`, () => {
        for (const s of SHAPES) {
          const file = write(s.id, source(s, 'none'));
          const hex = compileHex(foldOff(tier), file);
          expect(compileHex(tier, file), s.id).toBe(hex);
          expect(hex, `${s.id}: same bytes as TS`).toBe(tsHex(s));
        }
      }, 240_000);
    }
  });

  // `n` only shares `k` with the method of the span. `k` stays as written in
  // both; `n` itself is still folded, and the same way in every tier.
  describe('another caller of a helper the span method uses', () => {
    const shared = `import { UnsafeSmartContract, assert, asm } from 'runar-lang';
class Shared extends UnsafeSmartContract {
  constructor() { super(); }
  private k(q: bigint): bigint { const w: bigint = q + (4n - 9n); return q * 2n; }
  public m(x: bigint) { const v: bigint = this.k(x); asm({ body: '61', in_arity: 1, out_arity: 1 }); }
  public n(x: bigint) { const r: bigint = this.k(x); assert(r === 2n * 3n); }
}
`;
    for (const mode of MODES) {
      for (const tier of TIERS) {
        it(`${tier.id} emits the bytes of TS, and they execute as the source (${mode.label})`, () => {
          const hex = compileHex(mode.tier(tier), write('Shared', shared));
          expect(hex).toBe(tsCompile(shared, 'Shared', mode.label === 'fold OFF'));
          for (const [unlock, ok] of [['5100', true], ['0000', false], ['5351', true], ['5251', false]] as const) {
            expect(accepts(hex, unlock), unlock).toBe(ok);
          }
        }, 240_000);
      }
    }
  });

  // The span consumes `d`, so a later read of `d` has nothing to read. Fold ON
  // used to fold that read away, drop `d`, and let the span pop `x`.
  for (const mode of MODES) {
    describe(`an operand read again after the span that consumed it (${mode.label})`, () => {
      for (const tier of TIERS) {
        it(`${tier.id} refuses it`, () => {
          const file = write('Reread', source({
            id: 'Reread', name: '', accept: [], reject: [],
            body: `const d: bigint = 2n; asm({ body: '61', in_arity: 1, out_arity: 1 }); const e: bigint = d * 3n; assert(e === 6n);`,
          }, 'none'));
          const { verdict, diag } = judge(mode.tier(tier), file);
          expect(verdict).toBe('rejected');
          expect(diag).toMatch(/not (found )?on (the )?stack|ValueNotFound|StackUnderflow/i);
        }, 240_000);
      }
    });
  }

  // `ecMulGen(0n)` unrewritten is over 400 KB.
  describe('a span that pops nothing leaves the optimizers on', () => {
    for (const tier of TIERS) {
      it(`${tier.id} still rewrites the EC call`, () => {
        const file = write('Push', `import { UnsafeSmartContract, assert, asm, ecMulGen, ecPointX } from 'runar-lang';
class Push extends UnsafeSmartContract {
  constructor() { super(); }
  public m() { assert(ecPointX(ecMulGen(0n)) === 0n); asm({ body: '51', in_arity: 0, out_arity: 1 }); }
}
`);
        const hex = compileHex(tier, file);
        expect(hex.length / 2).toBeLessThan(2_000);
        expect(accepts(hex, '')).toBe(true);
      }, 240_000);
    }
  });
});
