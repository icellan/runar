import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import { CONSENSUS_SPEND_CONTEXT, newConsensusSpend } from '../../packages/runar-testing/src/consensus-spend.js';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { buildSourceTiers, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0548: `@mod(a, b)` in `.runar.zig` is Zig's floored modulus: the result has
 * the sign of `b`. It lowers to `((a % b) + b) % b`, with `%` as OP_MOD.
 *
 * Proves: the seven CLIs emit one script per shape, with constant folding on
 * and off; and on @bsv/sdk Spend that script accepts exactly the result Zig
 * 0.16.0 prints for `@mod(a, b)` with i64 operands (`ROWS`), refuses the
 * truncated one where the two differ, and fails for `b = 0`.
 * Also proves: nested `@mod`s do not blow up the compiler, in the divisor
 * (refused) or in the dividend.
 */

/** [a, b, @mod(a, b)], printed by a Zig 0.16.0 program with runtime operands. */
const ROWS: Array<[number, number, number]> = [
  [7, 3, 1], [-7, 3, 2], [6, 3, 0], [-6, 3, 0], [0, 3, 0], [1, 3, 1], [-1, 3, 2],
  [7, -3, -2], [-7, -3, -1], [6, -3, 0], [-6, -3, 0], [0, -3, 0], [1, -3, -2], [-1, -3, -1],
];

const source = (expr: string): string => `const runar = @import("runar");
pub const M = struct {
    pub const Contract = runar.SmartContract;
    p: i64,
    pub fn init(p: i64) M { return .{ .p = p }; }
    fn plus(self: *const M, x: i64) i64 { return x + self.p; }
    pub fn unlock(self: *const M, a: i64, b: i64, want: i64) void { runar.assert(${expr} == want); }
};
`;

/** Other operand shapes with p = 5: [name, expression, a, b, want]. */
const SHAPES: Array<[string, string, number, number, number]> = [
  ...ROWS.filter(([a]) => Math.abs(a) === 7).map(([a, b, want]): [string, string, number, number, number] =>
    [`literals ${a}, ${b}`, `@mod(${a}, ${b})`, 1, 1, want]),
  ['a divisor that is an expression', '@mod(a, b + 1)', -7, 2, 2],
  ['a property divisor', '@mod(a, self.p)', -7, 1, 3],
  ['a dividend that is a helper call', '@mod(self.plus(a), b)', -12, 3, 2],
  ['@mod of @mod', '@mod(@mod(a, 5), b)', -7, 2, 1],
  ['@mod as an operand', '1 - @mod(a, b) * 2', -7, 3, -3],
];

const TIERS = buildSourceTiers();
const FOLD_OFF: Tier[] = TIERS.map((t) => ({ ...t, argsFor: (s: string) => [...t.argsFor(s), '--disable-constant-folding'] }));

let dir = '';
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'f0548-mod-')); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

/** The script with p = 5, after a check that every tier emits the same bytes for `src`. */
function script(tiers: Tier[], src: string): string {
  const path = join(mkdtempSync(join(dir, 'm-')), 'M.runar.zig');
  writeFileSync(path, src);
  const options = { fileName: 'M.runar.zig', disableConstantFolding: tiers === FOLD_OFF };
  const hex = compile(src, options).artifact!.script;
  expect(Object.fromEntries(tiers.map((t) => [t.id, compileHex(t, path)])))
    .toEqual(Object.fromEntries(tiers.map((t) => [t.id, hex])));
  return compile(src, { ...options, constructorArgs: { p: 5n } }).artifact!.script;
}

/** Minimal push of a number in -128 < n < 128. */
function push(n: number): string {
  if (n === 0) return '00';
  if (n === -1) return '4f';
  if (n >= 1 && n <= 16) return (0x50 + n).toString(16);
  return `01${(Math.abs(n) | (n < 0 ? 0x80 : 0)).toString(16).padStart(2, '0')}`;
}

function spends(lock: string, a: number, b: number, want: number): boolean {
  try {
    return newConsensusSpend({
      ...CONSENSUS_SPEND_CONTEXT,
      lockingScript: LockingScript.fromHex(lock),
      unlockingScript: UnlockingScript.fromHex(push(a) + push(b) + push(want)),
      otherInputs: [],
      outputs: [],
    }).validate();
  } catch (e) {
    if (e instanceof Error && /^Script evaluation error/.test(e.message)) return false;
    throw e;
  }
}

describe('F-0548: .runar.zig @mod is floored', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const [mode, tiers] of [['fold-on', TIERS], ['fold-off', FOLD_OFF]] as const) {
    it(`${mode}: runtime operands`, () => {
      const lock = script(tiers, source('@mod(a, b)'));
      for (const [a, b, want] of ROWS) {
        expect(spends(lock, a, b, want), `@mod(${a}, ${b}) == ${want}`).toBe(true);
        const truncated = a % b;
        if (truncated !== want) expect(spends(lock, a, b, truncated), `@mod(${a}, ${b}) == ${truncated}`).toBe(false);
        expect(spends(lock, a, b, want + 1), `@mod(${a}, ${b}) == ${want + 1}`).toBe(false);
      }
      expect(spends(lock, 7, 0, 0), '@mod(7, 0)').toBe(false);
    }, 900_000);

    for (const [name, expr, a, b, want] of SHAPES) {
      it(`${mode}: ${name}`, () => {
        const lock = script(tiers, source(expr));
        expect(spends(lock, a, b, want)).toBe(true);
        for (const other of [want - 1, want + 1, want - 3, want + 3]) expect(spends(lock, a, b, other)).toBe(false);
      }, 900_000);
    }
  }

  // A copied divisor triples the tree per level, so a refused one must not be
  // copied: 3^60 nodes would hang the compiler or exhaust its memory.
  it('refuses 60 @mods nested in the divisor before the tier timeout', () => {
    const nested = (depth: number): string => (depth === 0 ? 'b' : `@mod(a, ${nested(depth - 1)})`);
    const path = join(dir, 'Divisor.runar.zig');
    writeFileSync(path, source(nested(60)));
    for (const tier of TIERS) {
      const p = spawnSync(tier.cmd!, [...tier.prefix, ...tier.argsFor(path)], { cwd: tier.cwd, encoding: 'utf8', timeout: tier.timeoutMs });
      expect(p.error, tier.id).toBeUndefined();
      expect(p.status, tier.id).not.toBe(0);
      expect(p.stdout + p.stderr, tier.id).toContain('the divisor of @mod must not contain a call or another @mod');
    }
  }, 900_000);

  it('grows by the same number of bytes for each @mod nested in the dividend', () => {
    const nested = (depth: number): string => (depth === 0 ? 'a' : `@mod(${nested(depth - 1)}, b)`);
    const size = (depth: number): number => script(TIERS, source(nested(depth))).length;
    const [at10, at20, at30] = [size(10), size(20), size(30)];
    expect(at30 - at20).toBe(at20 - at10);
  }, 900_000);
});
