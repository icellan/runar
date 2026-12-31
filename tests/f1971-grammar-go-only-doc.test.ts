/**
 * F-1971: grammar.md frames the Go-only families as conformance scope
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-1971: grammar.md frames the Go-only families as conformance scope', () => {
  it('does not say the codegen exists in the Go compiler alone', () => {
    expect(read('spec/grammar.md').replace(/\s+/g, ' ')).not.toContain('codegen in the Go reference compiler alone');
  });

  it('says which fixtures carry the allowlist', () => {
    expect(read('spec/grammar.md').replace(/\s+/g, ' ')).toContain('The fixtures for these families carry');
  });
});
