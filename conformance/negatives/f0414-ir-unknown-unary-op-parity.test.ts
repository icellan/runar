import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildIrTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0414 (CL-BUG-095) -- an `--ir` `unary_op` whose operator is not `-`, `!`
 * or `~` is refused by every tier.
 *
 * The defect. Zig's `lowerUnaryOp` emitted OP_NEGATE / OP_NOT / OP_INVERT for
 * the three operators and NOTHING for any other string, then renamed the
 * operand's stack slot to the result, and its IR loader did not check the
 * operator. A foreign producer spelling logical not as "not" got the negation
 * silently dropped: `assert(!flag)` became `assert(flag)`. Measured on the IR
 * below at 4411dbb1f, Zig compiled "foo", "+" and "not" to `9c` (the bare
 * OP_NUMEQUAL); go, rust, python, ruby, java and ts refused all three with
 * "unknown unary operator: <op>" (TS capitalises "Unknown").
 *
 * Zig now refuses in the loader (`InvalidOperator`, the error NAME is its
 * whole diagnostic) and in the lowerer. The other six tiers are unchanged.
 *
 * WHAT THIS PROVES: with folding off and on, all seven `--ir` CLIs refuse each
 * unknown operator with a diagnostic naming it (or Zig's error name), and the
 * three defined operators still compile, with one hex across tiers.
 *
 * WHAT IT DOES NOT PROVE: anything about `bin_op` operators, or the source
 * path (no frontend can produce another unary operator). Locally the Zig rows
 * stay red until `runar-zig` is rebuilt from source on Zig 0.16 (CI does).
 */

const foldOn = (t: Tier): Tier => ({
  ...t,
  argsFor: (p) => t.argsFor(p).filter((a) => a !== '--disable-constant-folding'),
});
const IR_TIERS = buildIrTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0414-'));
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

/** `unlock(x, y) { t1 = <op> x; assert(t1 === y) }`, stateless. */
function unaryIr(op: string): string {
  return JSON.stringify({
    contractName: 'U',
    parentClass: 'SmartContract',
    properties: [],
    methods: [
      {
        name: 'constructor',
        isPublic: false,
        params: [],
        body: [{ name: 't0', value: { kind: 'call', func: 'super', args: [] } }],
      },
      {
        name: 'unlock',
        isPublic: true,
        params: [
          { name: 'x', type: 'bigint' },
          { name: 'y', type: 'bigint' },
        ],
        body: [
          { name: 't0', value: { kind: 'load_param', name: 'x' } },
          { name: 't1', value: { kind: 'unary_op', op, operand: 't0' } },
          { name: 't2', value: { kind: 'load_param', name: 'y' } },
          { name: 't3', value: { kind: 'bin_op', op: '===', left: 't1', right: 't2' } },
          { name: 't4', value: { kind: 'assert', value: 't3' } },
        ],
      },
    ],
  });
}

describe('F-0414: an --ir unary_op with an unknown operator is refused by every tier', () => {
  it('has all seven IR tiers', () => {
    expect(IR_TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const op of ['not', 'foo', '+']) {
    it(`refused: unary_op "${op}"`, () => {
      const path = write(unaryIr(op));
      const want = new RegExp(
        `unknown unary operator: ${op.replace(/[+]/g, '\\+')}|InvalidOperator`,
        'i',
      );
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const on of [false, true]) {
        for (const tier of IR_TIERS) {
          const key = `${tier.id}/fold-${on ? 'on' : 'off'}`;
          const r = judge(on ? foldOn(tier) : tier, path);
          got[key] =
            r.verdict === 'rejected'
              ? want.test(r.diag)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-260)}`
              : `ACCEPTED: ${r.diag.slice(0, 80)}`;
          expected[key] = 'rejected';
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  // Controls: the defined operators still compile, and agree. `-` is pinned
  // to the bytes every tier emitted before the change (OP_SWAP OP_NEGATE
  // OP_SWAP OP_NUMEQUAL), so a refusal that also caught the valid operators
  // would fail here.
  for (const [op, hex] of [
    ['-', '7c8f7c9c'],
    ['!', null],
    ['~', null],
  ] as const) {
    it(`accepted with one hex: unary_op "${op}"`, () => {
      const path = write(unaryIr(op));
      const got: Record<string, string> = {};
      for (const tier of IR_TIERS) got[tier.id] = compileHex(tier, path);
      const values = new Set(Object.values(got));
      expect(values.size, JSON.stringify(got)).toBe(1);
      if (hex !== null) expect([...values][0]).toBe(hex);
    }, 900_000);
  }
});
