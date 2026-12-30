/**
 * Script numbers: the docs say Script numbers are little-endian and hex is in Script order
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeScriptNumber } from '../packages/runar-testing/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('Script numbers: the docs say Script numbers are little-endian and hex is in Script order', () => {
  it('the example bytes match the encoder', () => {
    expect(Buffer.from(encodeScriptNumber(256n)).toString('hex')).toBe('0001');
  });

  it.each(['docs/language-reference.md', 'spec/type-system.md'])('%s carries the note', (f) => {
    const doc = read(f);
    expect(doc).toContain('All Bitcoin Script numbers are little-endian');
    expect(doc).toContain('`256n` is `0001`');
  });
});
