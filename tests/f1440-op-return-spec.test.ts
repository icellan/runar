/**
 * F-1440: OP_RETURN ends execution; it does not by itself fail the script
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ScriptVM } from '../packages/runar-testing/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-1440: OP_RETURN ends execution; it does not by itself fail the script', () => {
  it.each([
    ['516a', true],
    ['006a', false],
    ['516a00', true],
    ['00636a6851', true],
  ])('script %s succeeds: %s', (hex, ok) => {
    expect(new ScriptVM().executeHex(hex).success).toBe(ok);
  });

  it('the spec says so', () => {
    expect(read('spec/opcodes.md')).not.toContain('Immediately fails script');
    expect(read('spec/semantics.md')).not.toContain('transaction marked invalid |');
    expect(read('spec/opcodes.md')).not.toContain('## 13. Chronicle Extensions (Future)');
    expect(read('spec/opcodes.md')).not.toContain('Alternatively (more commonly in BSV)');
  });

  it('an OP_RETURN inside OP_IF still needs OP_ENDIF, and both specs say so', () => {
    expect(new ScriptVM().executeHex('5163516a68').success).toBe(true);
    expect(new ScriptVM().executeHex('5163516a').success).toBe(false);
    for (const f of ['spec/opcodes.md', 'spec/semantics.md']) expect(read(f)).toContain('conditional must still be closed');
  });
});
