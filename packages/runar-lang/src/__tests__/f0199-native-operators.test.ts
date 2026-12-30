import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import * as rt from '../runtime/index.js';

// F-0199: `runar-lang/runtime`, what a .runar.ts contract calls when it runs as
// plain TypeScript, against the shared table of native integer operators
// packages/runar-zig/src/fixtures/f0199-native-operators-onchain.json (derived
// on @bsv/sdk Spend, cross-checked on go-sdk).
//
// Proves: num2bin, safediv, safemod, divmod and abs return the script's result
// for every row, or throw where the script fails; JavaScript's own `/ % + - *`
// on bigint agree with Script on every row.
// Does not prove: that `<< >> & | ^ ~` agree. JavaScript has no operator
// overloading, so a class run as plain TypeScript keeps bigint semantics for
// them; the last test pins that they differ. Use TestContract, whose
// interpreter follows the script.

interface Row { rpn: string[]; bytes: string; num?: string }
const { rows } = JSON.parse(
  readFileSync(resolve(__dirname, '../../../runar-zig/src/fixtures/f0199-native-operators-onchain.json'), 'utf8'),
) as { rows: Row[] };

const isInt = (t: string) => /^-?[0-9]+$/.test(t);
const single = rows.filter((r) => r.rpn.slice(0, -1).every(isInt));
const byOp = (ops: string[]) => single.filter((r) => ops.includes(r.rpn[r.rpn.length - 1]!));

function run(fns: Record<string, (a: bigint, b: bigint) => bigint | string>, { rpn }: Row): string {
  const [a, b] = rpn.slice(0, -1).map(BigInt);
  try {
    return String(fns[rpn[rpn.length - 1]!]!(a!, b!));
  } catch {
    return 'abort';
  }
}
const want = (r: Row) => r.num ?? r.bytes;

describe('F-0199: native TypeScript runtime vs the script', () => {
  const builtins = {
    num2bin: rt.num2bin, safediv: rt.safediv, safemod: rt.safemod, divmod: rt.divmod, abs: (a: bigint) => rt.abs(a),
  };
  for (const r of byOp(Object.keys(builtins))) {
    it(r.rpn.join(' '), () => expect(run(builtins, r)).toBe(want(r)));
  }

  it('bigint + - * / % and unary minus agree on every row', () => {
    const host = {
      add: (a: bigint, b: bigint) => a + b,
      sub: (a: bigint, b: bigint) => a - b,
      mul: (a: bigint, b: bigint) => a * b,
      div: (a: bigint, b: bigint) => a / b,
      mod: (a: bigint, b: bigint) => a % b,
      neg: (a: bigint) => -a,
    };
    const own = byOp(Object.keys(host));
    expect(own.length).toBeGreaterThan(30);
    expect(own.filter((r) => run(host, r) !== want(r))).toEqual([]);
  });

  it('bigint << >> & | ^ ~ do not follow Script', () => {
    const host = {
      shl: (a: bigint, b: bigint) => a << b,
      shr: (a: bigint, b: bigint) => a >> b,
      and: (a: bigint, b: bigint) => a & b,
      or: (a: bigint, b: bigint) => a | b,
      xor: (a: bigint, b: bigint) => a ^ b,
      not: (a: bigint) => ~a,
    };
    for (const op of Object.keys(host)) {
      expect(byOp([op]).some((r) => run(host, r) !== want(r)), op).toBe(true);
    }
  });
});
