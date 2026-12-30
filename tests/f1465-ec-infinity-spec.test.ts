/**
 * F-1465: semantics.md defines ecAdd and ecOnCurve on the all-zero point
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../packages/runar-compiler/src/index.js';
import { ScriptVM } from '../packages/runar-testing/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-1465: semantics.md defines ecAdd and ecOnCurve on the all-zero point', () => {
  const O = `cat(num2bin(z, 32n), num2bin(z, 32n))`;
  const run = (assertion: string): boolean => {
    const r = compile(
      `import { SmartContract, assert, ecAdd, ecNegate, ecMulGen, ecOnCurve, num2bin, cat } from 'runar-lang';
import type { Point } from 'runar-lang';
class L extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public go(z: bigint) {
    const P: Point = ecMulGen(this.k);
    const Z: Point = ecMulGen(z);
    assert(${assertion});
  }
}
`,
      { fileName: 'L.runar.ts', constructorArgs: { k: 5n } },
    );
    expect(r.success).toBe(true);
    return new ScriptVM().executeHex('00' + r.scriptHex).success;
  };

  it.each([
    'ecOnCurve(P)',
    `ecAdd(P, ecNegate(P)) === ${O}`,
    'ecAdd(Z, P) === P',
    'ecAdd(P, Z) === P',
    `ecAdd(Z, Z) === ${O}`,
    '!ecOnCurve(Z)',
  ])('the script satisfies %s', (a) => {
    expect(run(a)).toBe(true);
  }, 120_000);

  it('section 8.4 states the rules', () => {
    const s = read('spec/semantics.md');
    const sec = s.slice(s.indexOf('### 8.4'), s.indexOf('### 8.5'));
    for (const rule of ['<ecAdd(a, -a)', '<ecAdd(O, b)', '<ecAdd(a, O)', '<ecOnCurve(O)']) expect(sec).toContain(rule);
  });

  it('the chord, doubling and negation rules do not contradict the infinity rules', () => {
    const s = read('spec/semantics.md');
    expect(s).toContain('x1 != x2    a != O    b != O');
    expect(s).toContain('x1 == x2 && y1 == y2    a != O');
    expect(s).toContain('encode_point(x, (p - y) mod p)');
  });

  it('the script satisfies ecNegate(Z) === Z', () => {
    expect(run('ecNegate(Z) === Z')).toBe(true);
  }, 120_000);
});
