/**
 * F-0199: the shared native-operator table is what the compiled script does.
 *
 * packages/runar-zig/src/fixtures/f0199-native-operators-onchain.json drives
 * the native runtime test of every tier. This file re-derives each row by
 * compiling the expression and executing it on `@bsv/sdk` `Spend`
 * (`helpers/f0199-native-operators.ts`), and replays the single byte-op rows
 * on the `scriptNumber*` helpers the TestContract interpreter uses.
 *
 * Proves: every row equals the script's result bytes, numeric reading, or
 * failure; and those helpers reach the same value or failure.
 * Does not prove: anything about another tier's native runtime (each has its
 * own f0199 test), or about operands outside the table.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  decodeScriptNumber,
  encodeScriptNumber,
  scriptNumberBitwise,
  scriptNumberInvert,
  scriptNumberShift,
} from '../vm/utils.js';
import { OPS, deriveRow, type Row } from './helpers/f0199-native-operators.js';

const TABLE = resolve(
  __dirname,
  '../../../runar-zig/src/fixtures/f0199-native-operators-onchain.json',
);
const { rows } = JSON.parse(readFileSync(TABLE, 'utf8')) as { rows: Row[] };

describe('F-0199: native operator table vs the compiled script on Spend', () => {
  it('covers every operator, with both a value and a failure for the partial ones', () => {
    const used = new Set(rows.flatMap((r) => r.rpn.filter((t) => t in OPS)));
    expect([...used].sort()).toEqual(Object.keys(OPS).sort());
    for (const op of ['div', 'mod', 'safediv', 'safemod', 'divmod', 'shl', 'shr', 'and', 'or', 'xor', 'num2bin']) {
      const own = rows.filter((r) => r.rpn.length === 3 && r.rpn[2] === op);
      expect(own.some((r) => r.bytes === 'abort'), `${op} abort row`).toBe(true);
      expect(own.some((r) => r.bytes !== 'abort'), `${op} value row`).toBe(true);
    }
  });

  for (const row of rows) {
    it(row.rpn.join(' '), () => {
      expect(deriveRow(row.rpn)).toEqual(row);
    });
  }

  it('the number-level interpreter helpers agree on every single byte-op row', () => {
    let checked = 0;
    for (const { rpn, bytes } of rows) {
      const op = { shl: '<<', shr: '>>', and: '&', or: '|', xor: '^', not: '~' }[rpn[rpn.length - 1]!];
      const args = rpn.slice(0, -1);
      if (!op || !args.every((t) => /^-?[0-9]+$/.test(t))) continue;
      const [a, b] = args.map(BigInt) as [bigint, bigint];
      const run = () =>
        op === '~'
          ? scriptNumberInvert(a)
          : op === '<<' || op === '>>'
            ? scriptNumberShift(op, a, b)
            : scriptNumberBitwise(op as '&' | '|' | '^', a, b);
      if (bytes === 'abort') expect(run, rpn.join(' ')).toThrow();
      else {
        const raw = Uint8Array.from(bytes.match(/../g) ?? [], (h) => parseInt(h, 16));
        expect(encodeScriptNumber(run()), rpn.join(' ')).toEqual(encodeScriptNumber(decodeScriptNumber(raw)));
      }
      checked++;
    }
    expect(checked).toBeGreaterThan(80);
  });
});
