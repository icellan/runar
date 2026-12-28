import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import { CONSENSUS_SPEND_CONTEXT, newConsensusSpend } from '../../packages/runar-testing/src/consensus-spend.js';
import { buildSourceTiers, compileHex, judge } from './tier-harness.js';

/**
 * A bare `super(...)` in a method evaluates its arguments, drops them, and leaves
 * no value. The Zig tier recorded a stack slot for its result that no opcode
 * produces, so every later stack position was one off:
 *
 *     public go(a: bigint, b: bigint, c: bigint) { super(); assert(b === this.h); }
 *
 * gave 7b009c777777 in Zig (compares `a`, then one OP_NIP too many) and
 * 7c009c7777 in the six others.
 *
 * What this proves: the seven tiers emit one script for each source in SPENDS, and
 * under consensus rules (`@bsv/sdk` Spend) it accepts exactly the arguments in 0..7
 * that the source accepts. The scripts Zig emitted before refuse arguments that the
 * source accepts, and with one or two extra items below the arguments they accept
 * arguments that the source refuses: the comparison reads the wrong item.
 *
 * What it does NOT prove: the stateful script is compared across the tiers and not
 * executed.
 *
 * The Zig rows need compilers/zig/zig-out/bin/runar-zig built from this source
 * (CI pins Zig 0.16.0).
 */

const TIERS = buildSourceTiers();
const all = <T>(v: T) => Object.fromEntries(TIERS.map((t) => [t.id, v]));

let dir = '';
let n = 0;
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'super-call-')); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

const write = (text: string) => {
  const file = join(mkdtempSync(join(dir, `c${n++}-`)), 'P.runar.ts');
  writeFileSync(file, text);
  return file;
};
const stateless = (members: string) => write(`import { SmartContract, assert } from 'runar-lang';
class P extends SmartContract {
  readonly h: bigint;
  constructor(h: bigint) { super(h); this.h = h; }
  ${members}
}
`);

/** `--hex` leaves OP_0 for the constructor argument, so the script runs with h = 0. */
const accepts = (hex: string, args: number[]): boolean => {
  try {
    return newConsensusSpend({
      ...CONSENSUS_SPEND_CONTEXT,
      lockingScript: LockingScript.fromHex(hex),
      unlockingScript: UnlockingScript.fromHex(args.map((a) => (a === 0 ? '00' : (0x50 + a).toString(16))).join('')),
      otherInputs: [],
      outputs: [],
    }).validate();
  } catch {
    return false; // a thrown validation error is a failed spend
  }
};
const tuples = (k: number): number[][] =>
  k === 0 ? [[]] : tuples(k - 1).flatMap((t) => [0, 1, 2, 3, 4, 5, 6, 7].map((v) => [...t, v]));

/**
 * `zigBefore`: the script the Zig tier emitted with the extra slot, and a witness
 * with extra items first, whose last `arity` items the source refuses.
 */
const SPENDS: { name: string; members: string; arity: number; ok: (...a: number[]) => boolean; zigBefore: [string, number[]] }[] = [
  { name: 'super(x)', members: 'public go(x: bigint) { super(x); assert(x === this.h); }', arity: 1, ok: (x) => x === 0, zigBefore: ['767b009c7777', [0, 3]] },
  { name: 'super()', members: 'public go(a: bigint, b: bigint, c: bigint) { super(); assert(b === this.h); }', arity: 3, ok: (_a, b) => b === 0, zigBefore: ['7b009c777777', [0, 0, 3, 0]] },
  { name: 'super(a) in an if', members: 'public go(a: bigint, b: bigint) { if (a > 1n) { super(a); } assert(b === this.h); }', arity: 2, ok: (_a, b) => b === 0, zigBefore: ['7851a0637c77677700687c009c77', [0, 2, 3]] },
  { name: 'super(a) in a loop', members: 'public go(a: bigint, b: bigint) { for (let i = 0n; i < 2n; i++) { super(a); } assert(b === this.h); }', arity: 2, ok: (_a, b) => b === 0, zigBefore: ['0052797b7551547a7b75547a009c77777777', [0, 0, 0, 3]] },
  {
    name: 'super(n) in a helper',
    members: 'private chk(n: bigint) { super(n); assert(n > 1n); } public go(a: bigint, b: bigint) { this.chk(a); assert(b === this.h); }',
    arity: 2, ok: (a, b) => a > 1 && b === 0, zigBefore: ['7c767b51a0697b009c7777', [0, 0, 3]],
  },
  { name: 'two calls', members: 'public go(a: bigint, b: bigint) { super(a + 1n); super(b); assert(a > 1n); assert(b === this.h); }', arity: 2, ok: (a, b) => a > 1 && b === 0, zigBefore: ['788b5279557a51a069547a009c77777777', [2, 0, 0, 3]] },
];

describe('a bare super(...) in a method (seven tiers)', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of SPENDS) {
    it(`one script, which accepts what the source accepts: ${c.name}`, () => {
      const file = stateless(c.members);
      const hex = Object.fromEntries(TIERS.map((t) => [t.id, compileHex(t, file)]));
      expect(hex).toEqual(all(hex.ts));
      for (const args of tuples(c.arity)) {
        expect({ args, accepted: accepts(hex.ts!, args) }).toEqual({ args, accepted: c.ok(...args) });
      }
    }, 900_000);

    it(`the Zig script before the fix checked the wrong item: ${c.name}`, () => {
      const [hex, extra] = c.zigBefore;
      expect(tuples(c.arity).some((args) => c.ok(...args) && !accepts(hex, args))).toBe(true);
      expect(c.ok(...extra.slice(-c.arity))).toBe(false);
      expect(accepts(hex, extra)).toBe(true);
    });
  }

  it('one script: super(x) in a stateful method', () => {
    const file = write(`import { StatefulSmartContract, assert } from 'runar-lang';
class P extends StatefulSmartContract {
  readonly h: bigint;
  c: bigint;
  constructor(h: bigint, c: bigint) { super(h, c); this.h = h; this.c = c; }
  public go(x: bigint) { super(x); this.c = this.c + x; assert(x > this.h); }
}
`);
    const hex = Object.fromEntries(TIERS.map((t) => [t.id, compileHex(t, file)]));
    expect(hex).toEqual(all(hex.ts));
  }, 900_000);

  it('refused: the result of super(...) is used', () => {
    const file = stateless('public go(a: bigint, b: bigint) { const q = super(a); assert(b === this.h); }');
    expect(Object.fromEntries(TIERS.map((t) => [t.id, judge(t, file).verdict]))).toEqual(all('rejected'));
  }, 900_000);
});
