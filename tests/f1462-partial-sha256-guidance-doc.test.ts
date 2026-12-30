/**
 * F-1462: language-reference.md gives security guidance for partial SHA-256
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-1462: language-reference.md gives security guidance for partial SHA-256', () => {
  it('covers midstate, split, length extension and the 119-byte domain', () => {
    const doc = read('docs/language-reference.md');
    const s = doc.slice(doc.indexOf('#### Using partial SHA-256 safely'));
    const section = s.slice(0, s.indexOf('\n###', 5));
    for (const word of ['midstate', 'split', 'ength extension', '119']) expect(section).toContain(word);
  });
});
