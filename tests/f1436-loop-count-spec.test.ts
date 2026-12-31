/**
 * F-1436: semantics.md gives the four loop trip-count formulas
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../packages/runar-compiler/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-1436: semantics.md gives the four loop trip-count formulas', () => {
  const count = (start: string, cond: string, update: string): number => {
    const r = compile(
      `import { SmartContract, assert } from 'runar-lang';
class L extends SmartContract {
  constructor() { super(); }
  public go(x: bigint) {
    let s: bigint = x;
    for (let i: bigint = ${start}; ${cond}; ${update}) { s = s + i; }
    assert(s === 0n);
  }
}
`,
      { fileName: 'L.runar.ts' },
    );
    expect(r.success).toBe(true);
    const loop = r.anf!.methods.flatMap((m) => m.body).map((b) => b.value).find((v) => v.kind === 'loop');
    return (loop as { count: number }).count;
  };

  it('the compiler counts inclusive, strict and empty ranges as documented', () => {
    expect(count('1n', 'i <= 3n', 'i++')).toBe(3);
    expect(count('1n', 'i < 3n', 'i++')).toBe(2);
    expect(count('3n', 'i >= 1n', 'i--')).toBe(3);
    expect(count('3n', 'i > 1n', 'i--')).toBe(2);
    expect(count('5n', 'i < 3n', 'i++')).toBe(0);
  });

  it('section 4.4 states them', () => {
    const doc = read('spec/semantics.md');
    expect(doc).not.toContain('count = |bound - start|');
    for (const f of ['bound - start + 1', 'start - bound + 1', 'max(0,']) expect(doc).toContain(f);
  });
});
