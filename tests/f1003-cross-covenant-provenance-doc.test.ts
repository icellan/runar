/**
 * F-1003 (CX-DOC-028): the CrossCovenantRef sources said that a matching hash
 * "proves the output data is authentic (came from the expected covenant)" and
 * then listed bridge / oracle / anchor use cases.
 *
 * What the code does: the first assertion in both public methods is
 * `hash256(referencedOutput) === sourceScriptHash`, and everything after it
 * compares an extracted field. That is byte authentication against a digest
 * fixed at construction. Whether those bytes are a particular transaction's
 * output depends on how the digest was obtained and bound to that output,
 * which this contract neither checks nor can check.
 *
 * Proves (round 2 adds the Zig trailer and docs/cross-covenant-pattern.md): in the eight formats that carry the introduction (Zig has none), the
 * "data is authentic" claim is gone, a hash match is described as byte
 * authentication against a digest fixed at construction, and the use-case list
 * is flagged as needing the digest bound to a real output. The TypeScript step-1
 * comment says provenance depends on how the digest was obtained.
 * Does not prove: that the behaviour is what the comments say (the compiled
 * behaviour is covered by examples/ts/cross-covenant/CrossCovenantRef.test.ts)
 * or that the edits moved no emitted bytes (checked outside this test by
 * emitting IR and hex before and after).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

/** Strip comment leaders and collapse whitespace so wording matches however a format wraps it. */
function normalize(src: string): string {
  return src
    .split('\n')
    .map((l) => l.replace(/^\s*(\/\/\/?|\/\*\*|\*\/|\*|#)\s?/, ''))
    .join(' ')
    .replace(/\s+/g, ' ');
}

const FORMATS = [
  ['ts', 'ts'], ['sol', 'sol'], ['move', 'move'], ['go', 'go'], ['rust', 'rs'],
  ['python', 'py'], ['ruby', 'rb'],
] as const;
const SOURCES = [
  ...FORMATS.map(([dir, ext]) => `examples/${dir}/cross-covenant/CrossCovenantRef.runar.${ext}`),
  'examples/java/src/main/java/runar/examples/cross-covenant/CrossCovenantRef.runar.java',
];

describe('F-1003: CrossCovenantRef describes a hash match as byte authentication', () => {
  it('covers the eight formats that carry the introduction', () => {
    expect(SOURCES).toHaveLength(8);
  });

  for (const path of SOURCES) {
    it(`${path}: no provenance claim from the hash match alone`, () => {
      const text = normalize(read(path));
      expect(text).not.toMatch(/the data is authentic/);
      expect(text).toMatch(/compares against a digest fixed at construction/);
      expect(text).toMatch(/byte authentication against that digest only/);
      expect(text).toMatch(/Use cases \(each also needs the digest bound to a real output/);
    });
  }

  it('TypeScript step-1 comment makes provenance conditional on the digest origin', () => {
    const text = normalize(read('examples/ts/cross-covenant/CrossCovenantRef.runar.ts'));
    expect(text).not.toMatch(/This proves the output data is authentic/);
    expect(text).toMatch(/whether they came from the expected covenant depends on how the digest was obtained/);
    expect(text).not.toMatch(/the expected covenant, the origin depends/);
  });

  // Round 2: the Zig port has no introduction, so it carries a trailer after its last line of code.
  it('Zig port: trailer states byte authentication and the provenance condition', () => {
    const text = normalize(read('examples/zig/cross-covenant/CrossCovenantRef.runar.zig'));
    expect(text).toMatch(/byte authentication against a digest fixed at construction/);
    expect(text).toMatch(/whether the bytes came from a particular output depends on how the digest was obtained/);
  });

  // Round 2: the pattern guide made the same claim the examples no longer make.
  it('docs/cross-covenant-pattern.md: a hash match is byte authentication, provenance is conditional', () => {
    const text = normalize(read('docs/cross-covenant-pattern.md'));
    expect(text).not.toMatch(/verifies authenticity by hashing/);
    expect(text).not.toMatch(/\/\/ verify authenticity/);
    expect(text).not.toMatch(/Verify the output came from the expected covenant/);
    expect(text).not.toMatch(/proves the output data matches the expected covenant script/);
    expect(text).toMatch(/byte authentication only/);
    expect(text).toMatch(/does NOT show those bytes came from any particular transaction output/);
  });
});
