/**
 * F-0305: spec/artifact-format.md showed the P2PKH script template as
 * `76a9140088ac` with the constructor slot at byteOffset 3. That has a stray
 * `14` push byte in front of the `00` placeholder (the placeholder is spliced
 * together with its own push header, so the template carries none) and puts
 * the slot one byte too far right; following Step 2 literally corrupts the
 * script. The compiler emits `76a90088ac` with the slot at byteOffset 2, which
 * is also what the spec's own asm line (`OP_DUP OP_HASH160 OP_0 OP_EQUALVERIFY
 * OP_CHECKSIG`) and conformance/tests/basic-p2pkh/expected-script.hex say.
 *
 * Proves: the P2PKH template and slot offset quoted in the spec equal what the
 * TypeScript compiler emits for examples/ts/p2pkh and the conformance golden,
 * and the spec's worked splice result is what splicing at that offset gives.
 * Does not prove: the other fields of a constructorSlots entry or of the
 * artifact (templateDigest, valueEncoding, ...), which the spec still omits.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../packages/runar-compiler/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');
const spec = read('spec/artifact-format.md');

const artifact: any = (compile(read('examples/ts/p2pkh/P2PKH.runar.ts'), {
  fileName: 'P2PKH.runar.ts',
} as any) as any).artifact;

describe('F-0305: spec/artifact-format.md P2PKH example matches the compiler', () => {
  it('compiler output is the golden 76a90088ac with the slot at byteOffset 2', () => {
    expect(read('conformance/tests/basic-p2pkh/expected-script.hex').trim()).toBe('76a90088ac');
    expect(artifact.script).toBe('76a90088ac');
    expect(artifact.constructorSlots[0].paramIndex).toBe(0);
    expect(artifact.constructorSlots[0].byteOffset).toBe(2);
  });

  it('the spec no longer quotes the double-push template 76a9140088ac', () => {
    expect(spec).not.toContain('76a9140088ac');
  });

  it('every P2PKH script / byteOffset the spec quotes equals the compiler output', () => {
    const scripts = [...spec.matchAll(/"script": "([0-9a-f]+)"/g)].map((m) => m[1]);
    expect(scripts.length).toBeGreaterThan(0);
    for (const s of scripts) expect(s).toBe(artifact.script);
    const offsets = [...spec.matchAll(/"byteOffset": (\d+)/g)].map((m) => Number(m[1]));
    expect(offsets.length).toBeGreaterThan(0);
    for (const o of offsets) expect(o).toBe(artifact.constructorSlots[0].byteOffset);
    const tmpl = spec.match(/^Template:\s+"([0-9a-f]+)"/m);
    expect(tmpl?.[1]).toBe(artifact.script);
    expect(spec).toMatch(/placeholder at byteOffset 2/);
  });

  it('the worked splice result is the template with 00 replaced by push(20) + value', () => {
    const value = spec.match(/pubKeyHash = "([0-9a-f]{40})"/)?.[1];
    const result = spec.match(/^Result:\s+"([0-9a-f]+)"/m)?.[1];
    expect(value).toBeDefined();
    const off = artifact.constructorSlots[0].byteOffset;
    const t: string = artifact.script;
    expect(result).toBe(t.slice(0, off * 2) + '14' + value + t.slice(off * 2 + 2));
  });
});
