/**
 * F-0304: spec/ir-format.md section 7 said `&&` / `||` are "lowered to eager
 * `bin_op` nodes (not short-circuit `if` nodes)" and that "Both operands are
 * evaluated unconditionally ... safe because expressions are pure". That
 * contradicts section 4.4 of the same file, spec/semantics.md section 3.7 and
 * spec/opcodes.md, and contradicts what every compiler does: source-level
 * `a && b` lowers to `a ? b : false` and `a || b` to `a ? true : b`, an `if`
 * node. An IR producer that followed section 7 would emit different IR and
 * could ship the divide-by-zero guard bug that semantics.md section 3.7
 * documents.
 *
 * Proves: (1) the stale sentences are gone from ir-format.md and section 7
 * states the conditional desugaring; (2) the TypeScript compiler really emits
 * an `if` node, and no `bin_op` `&&` / `||`, for `assert(a || b)` and
 * `assert(a && b)`, so the corrected prose matches the code.
 * Does not prove: the same IR shape in the other six tiers (the conformance
 * suite does that), or anything about the compiler-synthesised `bin_op` `&&`
 * that section 4.4 documents.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../packages/runar-compiler/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const spec = readFileSync(join(ROOT, 'spec/ir-format.md'), 'utf8');

describe('F-0304: spec/ir-format.md section 7 matches short-circuit lowering', () => {
  it('no longer says && / || lower to eager bin_op nodes', () => {
    expect(spec).not.toMatch(/lowered to eager `bin_op`/);
    expect(spec).not.toMatch(/lowered to an eager `bin_op`/);
    expect(spec).not.toMatch(/Both operands are evaluated unconditionally/);
    expect(spec).not.toMatch(/safe in Rúnar because expressions are pure/);
  });

  it('section 7.3 states the conditional desugaring and the resulting if node', () => {
    const at = spec.indexOf('### 7.3');
    expect(at).toBeGreaterThan(-1);
    const sec = spec.slice(at, spec.indexOf('\n## 8.', at));
    expect(sec).toMatch(/a && b.*a \? b : false/s);
    expect(sec).toMatch(/a \|\| b.*a \? true : b/s);
    expect(sec).toMatch(/`if` node/);
  });
});

describe('F-0304: the TypeScript compiler lowers && / || to an if node', () => {
  const src = `import { SmartContract, assert } from 'runar-lang';
class T extends SmartContract {
  constructor() { super(); }
  public m(a: bigint, d: bigint) {
    assert(d === 0n || (100n / d) > 1n);
    assert(a > 1n && a < 9n);
  }
}`;

  it('emits an if node and no bin_op && / || for source-level && and ||', () => {
    const r: any = compile(src, { fileName: 'T.runar.ts' } as any);
    const body = r.anf.methods.find((m: any) => m.name === 'm').body;
    const flat: any[] = [];
    const walk = (bs: any[]) => {
      for (const b of bs) {
        flat.push(b.value);
        if (b.value.kind === 'if') {
          walk(b.value.then);
          walk(b.value.else);
        }
      }
    };
    walk(body);
    expect(flat.filter((v) => v.kind === 'if')).toHaveLength(2);
    expect(flat.filter((v) => v.kind === 'bin_op' && (v.op === '&&' || v.op === '||'))).toEqual([]);
  });
});
