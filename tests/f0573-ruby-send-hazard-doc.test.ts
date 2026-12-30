/**
 * F-0573: ruby.md warns that a contract method named send shadows Object#send
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-0573: ruby.md warns that a contract method named send shadows Object#send', () => {
  it('names __send__ as the reflective call', () => {
    expect(read('docs/formats/ruby.md')).toContain('`__send__`');
  });
});
