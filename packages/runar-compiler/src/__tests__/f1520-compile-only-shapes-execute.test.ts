/**
 * F-1520 (CL-GAP-398) — shapes that 05-stack-lower.test.ts and
 * audit-2026-04-30-remaining.test.ts only compile, run here on the consensus
 * interpreter.
 *
 * A wrong PICK depth, a leaked phantom stack item or a captured argument does
 * not make the compiler throw. It makes a different script. So `not.toThrow()`
 * and `ops.length > 0` cannot see the defects those tests are named after. Each
 * case below has one spend the source accepts and one it rejects.
 *
 * What this does NOT prove: the shapes with an output intrinsic or a preimage
 * extractor, which need a real transaction.
 */
import { describe, it, expect } from 'vitest';
// @ts-expect-error vitest resolves this via alias
import { ScriptExecutionContract } from 'runar-testing';

const contract = (params: string, body: string, helpers = '') => `
class C extends SmartContract {
  constructor() { super(); }
  ${helpers}
  public m(${params}) { ${body} }
}
`;

const CASES: { name: string; source: string; accept: unknown[]; reject: unknown[] }[] = [
  {
    // The helper parameter has the name of a caller variable that is NOT the
    // argument. Reading the caller's `x` in the helper accepts x=1, y=5.
    name: 'a helper parameter does not capture the caller variable of the same name',
    source: contract('x: bigint, y: bigint', 'this.h(y); assert(x === 5n);', 'private h(x: bigint) { assert(x === 1n); }'),
    accept: [5n, 1n],
    reject: [1n, 5n],
  },
  {
    // The shape of "bug fix #3": two nested helpers whose parameters share a
    // name, called with a differently named argument, asserting in an arm.
    name: 'nested helpers with the same parameter name keep their own argument',
    source: contract(
      'p: bigint, a: bigint, b: bigint',
      'this.place(p, a, b); assert(p >= 0n);',
      `private empty(position: bigint, a: bigint, b: bigint) { if (position === 0n) { assert(a === 0n); } else { assert(b === 0n); } }
       private place(position: bigint, b: bigint, a: bigint) { this.empty(position, b, a); assert(b !== a); }`,
    ),
    accept: [1n, 7n, 0n],
    reject: [1n, 0n, 7n],
  },
  {
    name: 'len() leaves no phantom item under a later value',
    source: contract('data: ByteString, n: bigint', 'const s1: bigint = len(data); const s2: bigint = len(data); assert(s1 === s2); assert(s1 === n);'),
    accept: ['aabbcc', 3n],
    reject: ['aabbcc', 2n],
  },
  {
    name: 'an aliased variable is still readable after its alias is used',
    source: contract('a: bigint', 'let b: bigint = a; const c: bigint = b + 1n; assert(c === 5n); assert(a === 4n);'),
    accept: [4n],
    reject: [5n],
  },
  {
    name: 'pack() keeps the value',
    source: contract('a: bigint', "const b: ByteString = pack(a); assert(b === toByteString('05'));"),
    accept: [5n],
    reject: [6n],
  },
  {
    name: 'toByteString() keeps the value',
    source: contract('data: ByteString', 'const b: ByteString = toByteString(data); assert(len(b) === 2n);'),
    accept: ['aabb'],
    reject: ['aabbcc'],
  },
  {
    name: 'sqrt() leaves its result alone on the stack',
    source: contract('a: bigint', 'const r: bigint = sqrt(a); assert(r === 3n);'),
    accept: [15n],
    reject: [16n],
  },
];

describe('F-1520: compile-only shapes, executed', () => {
  for (const c of CASES) {
    it(c.name, () => {
      const run = ScriptExecutionContract.fromSource(c.source, {}, 'C.runar.ts');
      expect(run.execute('m', c.accept)).toEqual({ success: true });
      expect(run.execute('m', c.reject).success).toBe(false);
    });
  }
});
