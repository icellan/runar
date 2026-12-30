/**
 * F-1438: type-system.md shows only FixedArray forms the compiler accepts
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../packages/runar-compiler/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-1438: type-system.md shows only FixedArray forms the compiler accepts', () => {
  it('a FixedArray local is refused', () => {
    const r = compile(
      `import { SmartContract, assert } from 'runar-lang';
class L extends SmartContract {
  constructor() { super(); }
  public go(x: bigint) {
    const arr: FixedArray<bigint, 2> = [1n, 2n];
    assert(arr[0n] === x);
  }
}
`,
      { fileName: 'L.runar.ts' },
    );
    expect(r.success).toBe(false);
  });

  it('the spec shows no local FixedArray and no length operation', () => {
    const doc = read('spec/type-system.md');
    expect(doc).not.toMatch(/^\s*(const|let) \w+: FixedArray/m);
    expect(doc).not.toContain('`arr.length`');
  });

  it('the section 9.3 example compiles', () => {
    const doc = read('spec/type-system.md');
    const src = /```typescript\n([\s\S]*?)```/.exec(doc.slice(doc.indexOf('### 9.3 FixedArray')))![1]!;
    const r = compile(src, { fileName: 'Table.runar.ts' });
    expect(r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message)).toEqual([]);
  });

  it('a declared FixedArray return type is accepted when unused, as grammar.md says', () => {
    const r = compile(
      `import { SmartContract, assert } from 'runar-lang';
class L extends SmartContract {
  constructor() { super(); }
  private f(x: bigint): FixedArray<bigint, 2> { return [x, x]; }
  public go(x: bigint) { assert(x === 1n); }
}
`,
      { fileName: 'L.runar.ts' },
    );
    expect(r.success).toBe(true);
    expect(read('spec/grammar.md')).not.toContain('rejects all four uses');
    expect(read('spec/type-system.md')).toContain('readonly limits');
  });
});
