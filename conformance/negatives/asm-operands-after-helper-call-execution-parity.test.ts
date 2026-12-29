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
import { Tier, buildSourceTiers, compileHex } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * An `asm()` span that pops two or more slots finds one slot per local, also
 * after a call to a private method.
 *
 * Two things put extra slots between the operands. Inlining a private method
 * replaced the caller's set of own bindings with the method's and never put it
 * back, so every later `const` of the caller was a copy with its original left
 * under it. And what the private method did not read (a parameter, a local)
 * stayed on the stack below its result. `v = this.k(x); u = x + 3n;` followed
 * by a span of OP_ADD computed u + u, and accepted x = -1, which the source
 * rejects.
 *
 * What this proves, per available tier, fold OFF and ON: for calls before,
 * between and after the operands, nested calls, calls that return nothing,
 * several returns, leftovers in the called method, and the span in an arm, in a
 * loop and in a private method, the script accepts and rejects what the source
 * says, on `@bsv/sdk` Spend under consensus rules. The same holds for the output
 * of a span in a called method, also when it comes through a further call, an
 * arm or a loop. Every tier emits the bytes of the TS tier. The expected values
 * are derived by hand from the source. Two shapes are refused: an arm that leaves
 * a span output below a later value, and a call or `if` whose value nothing reads.
 *
 * What it does NOT prove: that a span's declared arity is true. Nor that a
 * plain copy holds a slot of its own: `const v = u;` renames `u` when nothing
 * reads `u` again, with and without a call. The last test pins that. Nor
 * anything about a local that a loop body never reads: it holds a slot per lap.
 */

type N = bigint;
interface Shape {
  name: string;
  body: string;
  /** What `e` must equal for this `x`. */
  want: (x: N) => N;
}

const HELPERS = `
  private dbl(q: bigint): bigint { return q * 2n; }
  private waste(q: bigint, r: bigint): bigint { const w: bigint = q + 9n; return q * 3n; }
  private fixed(q: bigint): bigint { return 7n; }
  private pick(q: bigint): bigint { if (q > 3n) { return q * 2n; } return q + 20n; }
  private sum(q: bigint): bigint { let r: bigint = 0n; for (let i: bigint = 0n; i < 3n; i++) { r = r + q; } return r; }
  private nest(q: bigint): bigint { const a: bigint = this.waste(q, q); const b: bigint = q + 3n; const c: bigint = this.dbl(b); return a - c; }
  private chk(q: bigint): void { const w: bigint = q + 1n; assert(q < 100n); }
  private two(q: bigint): void { const w: bigint = q + 9n; const a: bigint = q + 1n; asm({ body: '76', in_arity: 1, out_arity: 2 }); }
  private inc(q: bigint): void { const w: bigint = q + 9n; const a: bigint = q + 0n; asm({ body: '8b', in_arity: 1, out_arity: 1 }); }
  private incNested(q: bigint): void { const w: bigint = q + 7n; this.inc(q); this.chk(q); }
  private incArm(q: bigint): void { const b: bigint = q + 0n; if (q > 3n) { const a: bigint = b + 0n; asm({ body: '8b', in_arity: 1, out_arity: 1 }); } else { const a: bigint = b + 0n; asm({ body: '8b', in_arity: 1, out_arity: 1 }); } this.chk(q); }
  private incArmCall(q: bigint): void { if (q > 3n) { this.inc(q); } else { if (q > 1n) { this.incNested(q); } else { this.incArm(q); } } this.chk(q); }
  private incLoopCall(q: bigint): void { for (let i: bigint = 0n; i < 1n; i++) { this.inc(q); } this.chk(q); }
  private span(q: bigint, y: bigint): void { const e: bigint = y + 0n; const u: bigint = this.waste(q, q); this.chk(q); const v: bigint = q + 3n; asm({ body: '949d', in_arity: 3, out_arity: 0 }); }`;

/** e === u - v, as the script result: OP_SUB OP_NUMEQUAL on the top three slots. */
const SUB = `asm({ body: '949c', in_arity: 3, out_arity: 1 });`;
/** The same, verified in place: OP_SUB OP_NUMEQUALVERIFY. */
const SUB_VERIFY = `asm({ body: '949d', in_arity: 3, out_arity: 0 });`;
const E = 'const e: bigint = y + 0n;';

const pick = (q: N): N => (q > 3n ? q * 2n : q + 20n);
const nest = (q: N): N => q * 3n - (q + 3n) * 2n;

const SHAPES: Shape[] = [
  { name: 'a call, then a local', body: `${E} const u: bigint = this.dbl(x); const v: bigint = x + 3n; ${SUB}`, want: (x) => x * 2n - (x + 3n) },
  { name: 'a local, then a call', body: `${E} const u: bigint = x + 3n; const v: bigint = this.dbl(x); ${SUB}`, want: (x) => x + 3n - x * 2n },
  { name: 'a call before all operands', body: `const c: bigint = this.dbl(x); ${E} const u: bigint = c + 1n; const v: bigint = x + 3n; ${SUB}`, want: (x) => x * 2n + 1n - (x + 3n) },
  { name: 'an unread parameter and local in the called method', body: `${E} const u: bigint = this.waste(x, x + 1n); const v: bigint = x + 3n; ${SUB}`, want: (x) => x * 3n - (x + 3n) },
  { name: 'the same method called twice', body: `${E} const u: bigint = this.waste(x, x); const v: bigint = this.waste(x + 1n, x); ${SUB}`, want: (x) => x * 3n - (x + 1n) * 3n },
  { name: 'a method that reads none of its parameters', body: `${E} const u: bigint = this.fixed(x); const v: bigint = x + 3n; ${SUB}`, want: (x) => 7n - (x + 3n) },
  { name: 'a method with two returns', body: `${E} const u: bigint = this.pick(x); const v: bigint = this.pick(x + 2n); ${SUB}`, want: (x) => pick(x) - pick(x + 2n) },
  { name: 'a method with a loop', body: `${E} const u: bigint = this.sum(x); const v: bigint = x + 3n; ${SUB}`, want: (x) => x * 3n - (x + 3n) },
  { name: 'calls two deep', body: `${E} const u: bigint = this.nest(x); const v: bigint = x + 3n; ${SUB}`, want: (x) => nest(x) - (x + 3n) },
  { name: 'a call as the argument of a call', body: `${E} const u: bigint = this.waste(this.nest(x), x); const v: bigint = this.dbl(this.dbl(x)); ${SUB}`, want: (x) => nest(x) * 3n - x * 4n },
  { name: 'calls inside operand expressions', body: `${E} const u: bigint = 1n + this.waste(x, x); const v: bigint = this.nest(x) - this.dbl(x); ${SUB}`, want: (x) => 1n + x * 3n - (nest(x) - x * 2n) },
  { name: 'a call that returns nothing between the operands', body: `${E} const u: bigint = x + 3n; this.chk(x); const v: bigint = x * 5n; ${SUB}`, want: (x) => x + 3n - x * 5n },
  { name: 'a call that returns nothing after the operands', body: `${E} const u: bigint = x + 3n; const v: bigint = x * 5n; this.chk(x); ${SUB}`, want: (x) => x + 3n - x * 5n },
  { name: 'the span in an if arm', body: `if (x > 1n) { ${E} const u: bigint = this.waste(x, x); const v: bigint = x + 3n; ${SUB_VERIFY} } else { assert(y === 0n); } assert(x < 50n);`, want: (x) => (x > 1n ? x * 3n - (x + 3n) : 0n) },
  { name: 'the span in a loop', body: `for (let i: bigint = 0n; i < 2n; i++) { const e: bigint = y + i; const u: bigint = this.waste(x + i, i); const v: bigint = this.dbl(x + i); ${SUB_VERIFY} } assert(x < 50n);`, want: (x) => x },
  { name: 'the span in a private method', body: `const z: bigint = this.dbl(x); this.span(z, y); assert(x < 50n);`, want: (x) => x * 6n - (x * 2n + 3n) },
  { name: 'the outputs of a span in the called method stay', body: `${E} this.two(x); const v: bigint = this.waste(x, x); asm({ body: '94939c', in_arity: 4, out_arity: 1 });`, want: (x) => (x + 1n) * 2n - x * 3n },
  // The span output is one operand; `d` below it is what a span reads if the output is lost.
  ...[
    ['the last statement of the called method', 'inc'],
    ['the last statement of a method two calls down', 'incNested'],
    ['in both arms of an if of the called method', 'incArm'],
    ['behind calls in nested arms', 'incArmCall'],
    ['behind a call in a loop', 'incLoopCall'],
  ].map(([where, m]) => ({
    name: `a span output kept: ${where}`,
    body: `const d: bigint = x + 5n; ${E} this.${m}(x); const v: bigint = this.dbl(x); ${SUB}`,
    want: (x: N) => x + 1n - x * 2n,
  })),
];
const SOURCE = `import { UnsafeSmartContract, assert, asm } from 'runar-lang';
class AfterCall extends UnsafeSmartContract {
  constructor() { super(); }
${HELPERS}
${SHAPES.map((s, i) => `  public m${i}(x: bigint, y: bigint) { ${s.body} }`).join('\n')}
}
`;

/** Minimal push of a small script number. */
function pushNum(n: bigint): string {
  if (n === 0n) return '00';
  if (n === -1n) return '4f';
  if (n > 0n && n <= 16n) return (0x50 + Number(n)).toString(16);
  if (n > 0n && n < 128n) return '01' + Number(n).toString(16).padStart(2, '0');
  if (n < 0n && n > -128n) return '01' + (0x80 + Number(-n)).toString(16);
  throw new Error('pushNum only handles -127..127');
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

/** The spends on which the script and the source disagree. */
function disagreements(hex: string): string[] {
  const out: string[] = [];
  SHAPES.forEach((s, i) => {
    for (const x of [-3n, 0n, 2n, 4n, 5n]) {
      const want = s.want(x);
      for (const y of [want - 1n, want, want + 1n]) {
        const unlock = pushNum(x) + pushNum(y) + pushNum(BigInt(i));
        if (accepts(hex, unlock) !== (y === want)) {
          out.push(`${s.name}: x=${x} y=${y} must ${y === want ? 'accept' : 'reject'}`);
        }
      }
    }
  });
  return out;
}

function tsCompile(text: string, name: string, disableConstantFolding: boolean): string {
  const r = compile(text, { fileName: `${name}.runar.ts`, disableConstantFolding });
  if (!r.success || !r.scriptHex) throw new Error(r.diagnostics.map((d) => d.message).join('; '));
  return r.scriptHex;
}

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const MODES: { label: string; off: boolean; tier: (t: Tier) => Tier }[] = [
  { label: 'fold OFF', off: true, tier: foldOff },
  { label: 'fold ON', off: false, tier: (t) => t },
];

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'asm-after-call-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
const write = (name: string, text: string): string => {
  const p = join(dir, `${name}.runar.ts`);
  writeFileSync(p, text);
  return p;
};

describe('the operands of an asm() span after a call to a private method -- seven tiers, executed on @bsv/sdk', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TIERS.find((t) => t.id === 'ts')).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  it('the script every tier emitted before the fix contradicts the source', () => {
    // `const v = this.k(x); const u = x + 3n; asm(OP_ADD)` with k(q) = 2q. The
    // source says 3x + 3: false for x = -1 only.
    const before = '7852957b539376937777';
    expect(accepts(before, '4f00')).toBe(true);
    expect(accepts(before, '018300')).toBe(false);
  });

  for (const mode of MODES) {
    for (const tier of TIERS) {
      it(`${tier.id} emits the bytes of TS, and they execute as the source (${mode.label})`, () => {
        const hex = compileHex(mode.tier(tier), write('AfterCall', SOURCE));
        expect(disagreements(hex)).toEqual([]);
        expect(hex).toBe(tsCompile(SOURCE, 'AfterCall', mode.off));
      }, 240_000);
    }
  }

  // An `if` leaves at most one value, so these outputs would be lost.
  describe('a span output below a later value of an if arm is refused', () => {
    const one = (v: string): string => `const ${v}: bigint = x + 0n; asm({ body: '8b', in_arity: 1, out_arity: 1 });`;
    const src = (arm: string, other: string): string => `import { UnsafeSmartContract, asm } from 'runar-lang';
class Lost extends UnsafeSmartContract {
  constructor() { super(); }
  public m(x: bigint, y: bigint) {
    const d: bigint = x + 5n; const e: bigint = y + 0n;
    if (x > 3n) { ${arm} } else { ${other} }
    asm({ body: '949c', in_arity: 3, out_arity: 1 });
  }
}
`;
    for (const tier of TIERS) {
      it(`${tier.id}: two outputs, and an output before a local`, () => {
        const two = write('Lost', src(`${one('a')} ${one('b')}`, `${one('f')} ${one('g')}`));
        expect(() => compileHex(tier, two)).toThrow(/leaves an output below a later value of that arm/);
        const local = write('Lost', src(`${one('a')} const w: bigint = x + 9n;`, one('b')));
        expect(() => compileHex(tier, local)).toThrow(/leaves an output below a later value of that arm/);
      }, 240_000);
    }
  });

  // In ANF a returned local and an unread last local are the same, so the span
  // could pop a value the source does not mean. `const v = this.f(x);` is the
  // way to pass it (the shapes above).
  describe('a call or an if whose value nothing reads is refused', () => {
    const src = (stmt: string): string => `import { UnsafeSmartContract, assert, asm } from 'runar-lang';
class Unread extends UnsafeSmartContract {
  constructor() { super(); }
  private dbl(q: bigint): bigint { return q * 2n; }
  private tail(q: bigint): void { assert(q < 100n); const w: bigint = q + 9n; }
  private mid(q: bigint): void { this.tail(q); assert(q < 90n); }
  public m(x: bigint, y: bigint) {
    const d: bigint = x + 5n; const e: bigint = y + 0n; const u: bigint = x + 3n;
    ${stmt}
    const v: bigint = this.dbl(x); ${SUB}
  }
}
`;
    const STATEMENTS = [
      'this.dbl(x);',
      'this.tail(x);',
      'this.mid(x);',
      'if (x > 3n) { const w: bigint = x + 9n; } else { const z: bigint = x + 8n; }',
      'if (x > 3n) { this.tail(x); }',
      'for (let i: bigint = 0n; i < 2n; i++) { this.tail(x + i); }',
    ];
    for (const tier of TIERS) {
      it(`${tier.id}: ${STATEMENTS.length} statements`, () => {
        for (const stmt of STATEMENTS) {
          expect(() => compileHex(tier, write('Unread', src(stmt))), stmt).toThrow(
            /nothing reads the value that a call or an `if` leaves here/,
          );
        }
        // The same method without such a statement compiles.
        expect(compileHex(tier, write('Unread', src('')))).toMatch(/^[0-9a-f]+$/);
      }, 240_000);
    }
  });

  // The same three locals, once with the product inline and once in a method.
  describe('a call and the same expression written inline give one stack', () => {
    const src = (product: string): string => `import { UnsafeSmartContract, asm } from 'runar-lang';
class Same extends UnsafeSmartContract {
  constructor() { super(); }
  private dbl(q: bigint): bigint { return q * 2n; }
  public m(x: bigint, y: bigint) {
    const d: bigint = x + 7n; const u: bigint = ${product}; const v: bigint = u;
    asm({ body: '9c', in_arity: 2, out_arity: 1 });
  }
}
`;
    for (const tier of TIERS) {
      it(`${tier.id}: a plain copy renames the slot, so the span compares d with v`, () => {
        const hex = compileHex(foldOff(tier), write('Same', src('this.dbl(x)')));
        expect(hex).toBe(compileHex(foldOff(tier), write('Same', src('x * 2n'))));
        expect(accepts(hex, '5700')).toBe(true); // x = 7: 14 === 14
        expect(accepts(hex, '5600')).toBe(false); // x = 6: 13 !== 12
      }, 240_000);
    }
  });
});
