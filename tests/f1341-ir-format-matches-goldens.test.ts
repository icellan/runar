/**
 * F-1341: spec/ir-format.md must describe the ANF the goldens actually carry.
 *
 * Proves: every field that appears in any conformance expected-ir.json is
 * documented in the section of its object, and the §8 example is the
 * basic-p2pkh golden. Does not prove: that types, optionality or the prose are
 * right, and it cannot see a field no golden exercises.
 */
import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const spec = readFileSync(resolve(ROOT, 'spec/ir-format.md'), 'utf8');
const TESTS = resolve(ROOT, 'conformance/tests');
const goldens = readdirSync(TESTS)
  .map((d) => resolve(TESTS, d, 'expected-ir.json'))
  .filter((f) => existsSync(f))
  .map((f) => JSON.parse(readFileSync(f, 'utf8')));

/** Fields seen per object: `PROGRAM`, `ANFProperty`, ..., or an ANF kind. */
function seenFields(): Map<string, Set<string>> {
  const seen = new Map<string, Set<string>>();
  const add = (k: string, o: object) => {
    const s = seen.get(k) ?? new Set<string>();
    Object.keys(o).forEach((f) => s.add(f));
    seen.set(k, s);
  };
  const walk = (v: any): void => {
    if (Array.isArray(v)) v.forEach(walk);
    else if (v && typeof v === 'object') {
      if (typeof v.kind === 'string') add(v.kind, v);
      Object.values(v).forEach(walk);
    }
  };
  for (const g of goldens) {
    add('ANFProgram', g);
    g.properties.forEach((p: object) => add('ANFProperty', p));
    g.methods.forEach((m: any) => {
      add('ANFMethod', m);
      m.params.forEach((p: object) => add('ANFParam', p));
    });
    walk(g.methods);
  }
  return seen;
}

function documented(object: string, field: string): boolean {
  if (object.startsWith('ANF')) {
    const block = new RegExp(`^${object} = \\{([\\s\\S]*?)^\\}`, 'm').exec(spec)?.[1] ?? '';
    return new RegExp(`^\\s*${field}\\??:`, 'm').test(block);
  }
  const start = spec.search(new RegExp(`^### 4\\.\\d+ \`${object}\``, 'm'));
  if (start < 0) return false;
  const end = spec.indexOf('\n### ', start + 4);
  return new RegExp(`^\\| \`${field}\` \\|`, 'm').test(spec.slice(start, end));
}

describe('F-1341: ir-format.md matches the goldens', () => {
  it('documents every field the goldens carry', () => {
    expect(goldens.length).toBeGreaterThan(50);
    const missing = [...seenFields()].flatMap(([object, fields]) =>
      [...fields].filter((f) => !documented(object, f)).map((f) => `${object}.${f}`),
    );
    expect(missing.sort()).toEqual([]);
  });

  it('section 8 shows the basic-p2pkh golden', () => {
    const section = spec.slice(spec.indexOf('## 8. Complete Example'), spec.indexOf('## 9.'));
    const shown = JSON.parse(/```json\n([\s\S]*?)```/.exec(section)![1]!);
    expect(shown).toEqual(
      JSON.parse(readFileSync(resolve(TESTS, 'basic-p2pkh/expected-ir.json'), 'utf8')),
    );
  });

  it('documents the compiler-internal calls and name families', () => {
    for (const s of ['`computeStateOutput`', '`__array_access`', '`__merge$<i>`', '`<name>@local`',
      '`<name>@<n>`', '`<name>__<i>`', '`__idx_<n>`, `__val_<n>`', '`<binding>_<suffix>`']) {
      expect(spec, s).toContain(s);
    }
  });

  it('says results can have one entry, and does not promise ordered temp names', () => {
    const oneResult = JSON.stringify(goldens).match(/"results":\["[^",]+"\]/);
    expect(oneResult).not.toBeNull();
    expect(spec).not.toContain('more than one result');
    expect(spec).not.toContain('smaller indices');
    expect(spec).not.toContain('one per-method sequence');
  });

  it('does not number branch temporaries from the if node', () => {
    expect(spec).not.toContain('`then` temporaries start at `t{k+1}`');
  });
});
