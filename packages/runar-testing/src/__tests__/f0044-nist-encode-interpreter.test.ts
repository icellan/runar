/**
 * F-0044 — the TestContract interpreter must refuse the points that the
 * compiled `p256EncodeCompressed` / `p384EncodeCompressed` refuse: a
 * coordinate that is not below the field prime.
 *
 * Each row runs on both sides: the compiled script on `@bsv/sdk`
 * `Spend.validate` (ScriptExecutionContract) and TestContract. The secp256k1
 * builtins have the same check over n111-ec-operand-gates-onchain.json.
 *
 * Proves: for every row, both sides accept the listed encoding, or both sides
 * refuse the point at the encoding the interpreter used to return.
 * Does not prove: inputs outside the rows, or the native runtimes of the
 * other languages.
 */
import { describe, it, expect } from 'vitest';
import { ScriptExecutionContract } from '../script-execution.js';
import { TestContract } from '../test-contract.js';

const CURVES = [
  { name: 'p256', type: 'P256Point', w: 32, p: 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n },
  { name: 'p384', type: 'P384Point', w: 48, p: 2n ** 384n - 2n ** 128n - 2n ** 96n + 2n ** 32n - 1n },
];

for (const { name, type, w, p } of CURVES) {
  const be = (v: bigint) => v.toString(16).padStart(2 * w, '0');
  const fn = `${name}EncodeCompressed`;
  const file = `F0044${name}.runar.ts`;
  const source = `import { SmartContract, assert, ${fn} } from 'runar-lang';
import type { ${type}, ByteString } from 'runar-lang';
class F0044${name} extends SmartContract {
  constructor() { super(); }
  public check(pt: ${type}, e: ByteString) { assert(${fn}(pt) === e); }
}`;
  const rows: [string, bigint, bigint, boolean][] = [
    ['O', 0n, 0n, true],
    ['off-curve (5, 7)', 5n, 7n, true],
    ['(p-1, p-1)', p - 1n, p - 1n, true],
    ['x = p', p, 7n, false],
    ['y = p', 5n, p, false],
    ['x = 5 + p', p + 5n, 7n, false],
    ['y = 7 + p', 5n, p + 7n, false],
  ];

  describe(`F-0044: ${fn}, TestContract against the compiled script`, () => {
    const script = ScriptExecutionContract.fromSource(source, {}, file);
    for (const [label, x, y, ok] of rows) {
      it(`${label}: ${ok ? 'accepted' : 'refused'}`, () => {
        const pt = be(x) + be(y);
        const e = (y & 1n ? '03' : '02') + be(x);
        expect(script.execute('check', [pt, e]).success, 'compiled script').toBe(ok);
        expect(TestContract.fromSource(source, {}, file).call('check', { pt, e }).success, 'TestContract').toBe(ok);
      });
    }
  });
}
