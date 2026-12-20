/**
 * F-0926: the BLAKE3 codegen module headers still described the pre-BUG-101
 * big-endian operands ("[chainingValue(32 BE), block(64 BE)] -> [hash(32 BE)]")
 * and a BE<->LE conversion "at input unpack and output pack". Every tier is
 * little-endian end to end: a 4-byte Script byte-string already is a LE word,
 * and the BE form is used only inside the 12 and 7 bit rotations (the Rust
 * header already said so). The example and doc prose for the same finding was
 * fixed by F-0860 and is pinned by tests/f0860-blake3-compress-docs.test.ts,
 * which this file deliberately does not repeat.
 *
 * Proves: the TS, Go, Python, Ruby and Java codegen headers (and the stack
 * contract comments of the TS and Ruby emitters) no longer say BE operands or
 * an I/O conversion, and every entry of
 * packages/decompiler/templates-data.json embeds exactly the current text of
 * the example file it names (it embeds example sources verbatim, so a comment
 * edit to an example, like F-0853's, F-0860's and F-0931's, goes stale there;
 * `pnpm run decompiler:templates:check` is the full gate).
 * Does not prove: that the headers are otherwise accurate; byte output (the
 * codegen KAT tests do that).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

const HEADERS: Array<[string, number]> = [
  ['packages/runar-compiler/src/passes/blake3-codegen.ts', 245],
  ['compilers/go/codegen/blake3.go', 40],
  ['compilers/python/runar_compiler/codegen/blake3.py', 40],
  ['compilers/ruby/lib/runar_compiler/codegen/blake3.rb', 40],
  ['compilers/ruby/lib/runar_compiler/codegen/blake3.rb', 640],
  ['compilers/java/src/main/java/runar/compiler/codegen/Blake3.java', 45],
];

describe('F-0926: BLAKE3 codegen headers are little-endian', () => {
  for (const [f, n] of HEADERS) {
    it(`${f} (first ${n} lines)`, () => {
      const head = read(f).split('\n').slice(0, n).join('\n');
      expect(head).not.toMatch(/\(32 BE\)|\(64 BE\)|\(≤64 BE\)|\(<=64 BE\)/);
      expect(head).not.toMatch(/BE(?:<->|↔|&lt;-&gt;)LE conversion only at input unpack and output pack/);
    });
  }
});

describe('F-0926: decompiler templates embed the current example sources', () => {
  const data = JSON.parse(read('packages/decompiler/templates-data.json')) as {
    entries: Array<{ origin: string; source: string }>;
  };
  it('has entries', () => {
    expect(data.entries.length).toBeGreaterThan(0);
  });
  it('every entry source equals its origin file', () => {
    const stale = data.entries.filter((e) => e.source !== read(e.origin)).map((e) => e.origin);
    expect(stale).toEqual([]);
  });
});
