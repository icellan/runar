/**
 * F-1572: several JSDoc comments and README rows of runar-lang did not match
 * the builtins they describe.
 *
 * Proves: `int2str` is described as num2bin and not as a minimal encoding,
 * `substr` names no opcode that BSV lacks, `extractInputIndex` says that it is
 * the output index of the spent outpoint and not the position of the input,
 * `bn254Pairing` says that no compiler accepts it, and the README tables list both NIST point types and all three output intrinsics.
 * Does not prove: that any other sentence in those files is right.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const read = (p: string) => readFileSync(join(__dirname, '../..', p), 'utf8');
function jsdoc(file: string, name: string): string {
  const src = read(file);
  const fn = src.indexOf(`export function ${name}(`);
  expect(fn).toBeGreaterThan(0);
  return src.slice(src.lastIndexOf('/**', fn), fn).replace(/\s+\*\s+/g, ' ');
}
const row = (cell: string) => read('README.md').split('\n').find((l) => l.startsWith(`| \`${cell}`)) ?? '';

describe('F-1572: runar-lang docs match the builtins', () => {
  it('int2str', () => {
    const doc = jsdoc('src/builtins.ts', 'int2str');
    expect(doc).not.toMatch(/minimal/i);
    expect(doc).toMatch(/OP_NUM2BIN/);
  });

  it('substr', () => {
    const doc = jsdoc('src/builtins.ts', 'substr');
    expect(doc).not.toMatch(/OP_SUBSTR/);
    expect(doc).toMatch(/OP_SPLIT OP_NIP <len> OP_SPLIT OP_DROP/);
  });

  it('bn254Pairing', () => {
    expect(jsdoc('src/builtins.ts', 'bn254Pairing')).toMatch(/No compiler accepts a call/);
  });

  it('extractInputIndex', () => {
    const doc = jsdoc('src/preimage.ts', 'extractInputIndex');
    expect(doc).toMatch(/not the position of the input/i);
    expect(row('extractInputIndex')).toMatch(/not the position of the input/i);
  });

  it('README types and intrinsics', () => {
    expect(row('P256Point')).toMatch(/\| 64 \|/);
    expect(row('P384Point')).toMatch(/\| 96 \|/);
    for (const m of ['addOutput', 'addRawOutput', 'addDataOutput']) expect(row(`this.${m}(`)).toMatch(/StatefulSmartContract/);
  });
});
