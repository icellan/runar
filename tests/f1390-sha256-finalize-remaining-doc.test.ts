/**
 * F-1390: the language reference said `sha256Finalize` takes a remainder of
 * fewer than 64 bytes. The emitted script (sha256-codegen.ts) pads to 56 bytes
 * for a remainder of 0..55 (one compression) or to 120 bytes for 56..119 (two),
 * and aborts from 120 on. The codegen header also still said ROTR is arithmetic.
 *
 * Proves: the two prose statements. Does not prove: the script behaviour, which
 * the sha256-finalize codegen tests cover.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8');

describe('F-1390: sha256Finalize documented length range', () => {
  it('language reference states the 0..119 byte range', () => {
    const row = read('docs/language-reference.md').split('\n').find((l) => l.startsWith('| `sha256Finalize`'))!;
    expect(row).not.toContain('< 64 bytes');
    expect(row).toContain('0 to 119 bytes');
  });

  it('codegen header does not say ROTR is arithmetic', () => {
    expect(read('packages/runar-compiler/src/passes/sha256-codegen.ts')).not.toContain('ROTR uses arithmetic');
  });
});
