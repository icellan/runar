/**
 * F-1335: wire fields that compilers emit and SDKs consume must be in the spec.
 *
 * Proves: each named ABI / ANF field has a table row in the spec documents that
 * describe its object. Does not prove: that the descriptions are correct, or
 * that the spec lists every other schema field.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8');
const hasRow = (doc: string, field: string) => new RegExp(`^\\| \`${field}\` \\|`, 'm').test(read(doc));

describe('F-1335: spec documents the emitted wire fields', () => {
  it.each(['isTerminal', 'usesCodePart', 'sigHashType'])('ABI method field %s', (field) => {
    expect(hasRow('spec/abi.md', field)).toBe(true);
    expect(hasRow('spec/artifact-format.md', field)).toBe(true);
  });

  it.each(['sighashFlag', 'bindingVariant'])('check_preimage field %s', (field) => {
    expect(hasRow('spec/ir-format.md', field)).toBe(true);
  });

  it('ANFMethod.sigHashType', () => {
    expect(read('spec/ir-format.md')).toMatch(/^\s*sigHashType\?:/m);
  });

  it('the rc.1 version-history row names them', () => {
    const row = read('spec/artifact-format.md').split('\n').find((l) => l.startsWith('| `1.0.0-rc.1` |'))!;
    for (const f of ['isTerminal', 'usesCodePart', 'sigHashType', 'sighashFlag', 'bindingVariant']) {
      expect(row, f).toContain(`\`${f}\``);
    }
  });
});
