/**
 * F-1207 (CX-DOC-030): five ECDemo variants (ts, go, python, ruby, rust) said
 * `ecModReduce(value, mod)` "ensures the result is always non-negative" and
 * listed "ensuring private key scalars are in the valid range" as a use case,
 * while taking a general modulus argument. Both claims are conditional.
 *
 * What the code does (checked below against the real Script engine behind the
 * tri-modal oracle, which runs the compiled bytes): the emitted script is
 * `((v % m) + m) % m` with Script's truncating `%`. For m > 0 the result is in
 * [0, m - 1]. For m = 0 the script aborts (OP_MOD by zero). For m < 0 the result
 * is non-positive: (17, -5) gives -3 and (-3, -5) gives -3. And a reduction can
 * return 0 (a multiple of n), which is not a valid private key scalar (those are
 * [1, n - 1]).
 *
 * Proves: (1) the executed behaviours above; (2) every one of the five
 * sources states the positive-modulus precondition, the runtime policy for
 * mod = 0 and mod < 0, and that a residue is not a valid private key, and none
 * keeps the unconditional wording.
 * Does not prove: behaviour of the non-TypeScript mock crypto for nonpositive
 * moduli (the Go mock aborts on 0; the Python mock uses `value % m`), or that no
 * emitted byte moved (comment edits keep every code line where it was; IR, hex
 * and source map are compared before and after outside this test). The Python
 * and Ruby test files that exercise only positive moduli are not edited here.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runTriModalExecution } from '../packages/runar-testing/src/oracle/tri-modal-execution.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

/** Strip comment leaders and collapse whitespace so wording matches however a format wraps it. */
function normalize(src: string): string {
  return src
    .split('\n')
    .map((l) => l.replace(/^\s*(\/\/\/?|\/\*\*|\/\*|\*\/|\*|#)\s?/, ''))
    .join(' ')
    .replace(/\s+/g, ' ');
}

const FILES = [
  'examples/ts/ec-demo/ECDemo.runar.ts',
  'examples/go/ec-demo/ECDemo.runar.go',
  'examples/python/ec-demo/ECDemo.runar.py',
  'examples/ruby/ec-demo/ECDemo.runar.rb',
  'examples/rust/ec-demo/ECDemo.runar.rs',
];

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SRC = (expected: bigint) => `import { SmartContract, assert, ecModReduce } from 'runar-lang';
export class S extends SmartContract {
  readonly v: bigint; readonly m: bigint;
  constructor(v: bigint, m: bigint) { super(v, m); this.v = v; this.m = m; }
  public f() { assert(ecModReduce(this.v, this.m) === ${expected}n); }
}
`;
const accepts = (v: bigint, m: bigint, expected: bigint) => {
  const r = runTriModalExecution({
    source: SRC(expected), fileName: 'S.runar.ts', method: 'f', args: [], constructorArgs: { v, m },
  });
  return { accepted: r.spendAccepted, error: r.spendError ?? '' };
};

describe('F-1207: ecModReduce behaviour the comments now describe (executed)', () => {
  it('m > 0 reduces into [0, m - 1], negative values included', () => {
    expect(accepts(17n, 5n, 2n).accepted).toBe(true);
    expect(accepts(-3n, 5n, 2n).accepted).toBe(true);
  });

  it('m = 0 aborts the script (OP_MOD by zero)', () => {
    const r = accepts(17n, 0n, 0n);
    expect(r.accepted).toBe(false);
    expect(r.error).toMatch(/divide by zero/i);
  });

  it('m < 0 gives a non-positive result, not a reduction', () => {
    expect(accepts(17n, -5n, -3n).accepted).toBe(true);
    expect(accepts(-3n, -5n, -3n).accepted).toBe(true);
    expect(accepts(17n, -5n, 2n).accepted).toBe(false);
  });

  it('reducing a multiple of the group order gives 0, which is not a private key scalar', () => {
    expect(accepts(N, N, 0n).accepted).toBe(true);
    expect(accepts(0n, N, 0n).accepted).toBe(true);
  });
});

describe('F-1207: ECDemo comments qualify the non-negative guarantee', () => {
  for (const file of FILES) {
    describe(file, () => {
      const text = normalize(read(file));

      it('no longer promises an unconditional non-negative result or valid key scalars', () => {
        expect(text).not.toMatch(/always non-negative/);
        expect(text).not.toMatch(/ensuring private key scalars are in the valid range/);
      });

      it('states the positive-modulus precondition and the runtime policy', () => {
        expect(text).toMatch(/For mod > 0 the result is in \[0, mod - 1\]/);
        expect(text).toMatch(/mod = 0 aborts the script \(OP_MOD by zero\)/);
        expect(text).toMatch(/mod < 0 gives a non-positive result/);
        expect(text).toMatch(/\(17, -5\) -> -3/);
      });

      it('distinguishes a modular residue from a valid private key', () => {
        expect(text).toMatch(/residue is not a valid private key/);
        expect(text).toMatch(/\[1, n - 1\]/);
      });
    });
  }
});
