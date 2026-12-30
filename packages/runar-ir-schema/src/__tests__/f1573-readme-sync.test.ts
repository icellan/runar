import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { canonicalJsonStringify } from '../canonical-json.js';

// F-1573 (CL-DOC-041) — the README lists what the schemas and the Stack IR
// types hold. A field added to a schema and not to the README fails here. It
// does not check what the README says about a field.

const PKG = join(__dirname, '..', '..');
const README = readFileSync(join(PKG, 'README.md'), 'utf8');
const schema = (name: string) => JSON.parse(readFileSync(join(PKG, 'src', 'schemas', name), 'utf8'));

/** The README table row whose first cell is `name`. */
const row = (name: string) => README.split('\n').find((l) => l.startsWith(`| \`${name}\` |`)) ?? '';

describe('F-1573: README matches the schemas', () => {
  const defs = Object.values(schema('anf-ir.schema.json').$defs) as { properties?: Record<string, { const?: string }>; required?: string[] }[];
  for (const def of defs) {
    const kind = def.properties?.kind?.const;
    if (!kind) continue;
    it(`ANF kind ${kind}`, () => {
      const fields = Object.keys(def.properties!)
        .filter((f) => f !== 'kind')
        .map((f) => (def.required!.includes(f) ? f : `${f}?`))
        .sort();
      const cell = row(kind).split(' | ')[1] ?? '';
      expect([...cell.matchAll(/`([^`]+)`/g)].map((m) => m[1]).sort()).toEqual(fields);
    });
  }

  it('every artifact field', () => {
    const section = README.slice(README.indexOf('## Artifact Format'), README.indexOf('## Canonical JSON'));
    const missing = Object.keys(schema('artifact.schema.json').properties).filter((f) => !section.includes(`\`${f}\``));
    expect(missing).toEqual([]);
  });

  it('every Stack IR op', () => {
    const types = readFileSync(join(PKG, 'src', 'stack-ir.ts'), 'utf8');
    const ops = [...types.matchAll(/^  op: '([^']+)';/gm)].map((m) => m[1]!);
    expect(ops).toContain('raw_bytes');
    const section = README.slice(README.indexOf('## Stack IR'), README.indexOf('## Artifact Format'));
    expect(ops.filter((op) => !section.includes(`| \`${op}\` |`))).toEqual([]);
  });

  it('undefined behaves as documented', () => {
    expect(canonicalJsonStringify({ a: undefined, b: [undefined] })).toBe('{"b":[null]}');
    expect(() => canonicalJsonStringify(undefined)).toThrow(TypeError);
  });
});
