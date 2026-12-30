/**
 * F-1348: the PQ docs state the key-reuse hazard instead of calling one-time use natural
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-1348: the PQ docs state the key-reuse hazard instead of calling one-time use natural', () => {
  it('post-quantum-analysis.md warns against a second signature', () => {
    const doc = read('docs/post-quantum-analysis.md');
    expect(doc).not.toMatch(/natural (for|UTXO)/);
    expect(doc).toContain('never sign twice');
    expect(doc).toContain('re-sign');
  });

  it('language-reference.md carries the warning next to verifyWOTS', () => {
    expect(read('docs/language-reference.md')).toContain('never sign twice');
  });

  it.each(['packages/runar-lang/README.md', 'packages/runar-lang/src/builtins.ts'])('%s carries the warning', (f) => {
    const text = read(f).replace(/\n \* /g, ' ');
    expect(text).not.toMatch(/natural fit for Bitcoin's UTXO/);
    expect(text).toContain('must never sign twice');
  });
});
