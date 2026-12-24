/**
 * F-1004 (CX-DOC-029): CrossCovenantRef described three different byte
 * boundaries. The field comment called the digest a hash of the covenant's
 * "locking script", the parameter comment called the argument "the full
 * serialized output (8-byte LE amount + varint + script bytes)", and the offset
 * was "within the script".
 *
 * What the code does: both methods compute `hash256(referencedOutput)` over the
 * WHOLE argument and compare it with `sourceScriptHash`, then pass the offset
 * straight to `substr(referencedOutput, offset, n)` on that same argument.
 * There is no parsing step: the amount, the script-length varint and the script
 * are never separated, the varint is never checked, and nothing translates a
 * script-relative offset. So the digest covers all argument bytes, and the offset
 * origin is byte 0 of the argument (for a serialized output, the first amount
 * byte), not the start of the script inside it.
 *
 * Proves: the four formats that carried the three-way wording (ts, move, ruby,
 * sol) now say digest = hash256 of the complete argument, opaque to the
 * contract, offset from byte 0 of the hashed bytes; the "known script hash"
 * step-1 wording is replaced in all nine formats; the Rust field comment, which
 * had the same locking-script claim, is fixed too.
 * Does not prove: that the compiled behaviour matches (see the framing fixture in
 * examples/ts/cross-covenant/CrossCovenantRef.test.ts, which builds a real
 * serialized output, checks its framing independently and verifies it on the
 * compiled contract), or that no emitted byte moved (checked outside this test).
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

const path = (dir: string, ext: string) => `examples/${dir}/cross-covenant/CrossCovenantRef.runar.${ext}`;
const JAVA = 'examples/java/src/main/java/runar/examples/cross-covenant/CrossCovenantRef.runar.java';
const ALL = [
  path('ts', 'ts'), path('sol', 'sol'), path('move', 'move'), path('go', 'go'), path('rust', 'rs'),
  path('python', 'py'), path('ruby', 'rb'), path('zig', 'zig'), JAVA,
];
const DOCUMENTED_PARAMS = [path('ts', 'ts'), path('sol', 'sol'), path('move', 'move'), path('ruby', 'rb')];
const FIELD_COMMENT = [...DOCUMENTED_PARAMS, path('rust', 'rs')];

describe('F-1004: CrossCovenantRef states one byte representation, digest coverage and offset origin', () => {
  for (const p of ALL) {
    it(`${p}: step 1 names the committed hash256 digest, not a script hash`, () => {
      const text = normalize(read(p));
      expect(text).not.toMatch(/known script hash/);
      expect(text).toMatch(/verify it matches the committed hash256 digest/);
    });
  }

  for (const p of FIELD_COMMENT) {
    it(`${p}: the digest is of the complete argument, not of a locking script`, () => {
      const text = normalize(read(p));
      expect(text).not.toMatch(/Hash of the expected source covenant's locking script/);
      expect(text).toMatch(/hash256 digest of the complete referenced-output bytes \(not of the locking script alone\)/);
    });
  }

  for (const p of DOCUMENTED_PARAMS) {
    it(`${p}: argument is opaque bytes and offsets count from byte 0 of them`, () => {
      const text = normalize(read(p));
      expect(text).not.toMatch(/The full serialized output from the source covenant/);
      expect(text).not.toMatch(/Byte offset within the script/);
      expect(text).toMatch(/Opaque: no output framing is parsed or checked/);
      expect(text).toMatch(/Byte offset from byte 0 of the hashed bytes \(not script-relative\) where the state root starts/);
      expect(text).toMatch(/Byte offset from byte 0 of the hashed bytes \(not script-relative\)(?! where)/);
    });
  }

  // Round 2: go, java, python and zig carry no parameter docs, so the two statements ride on the step comments.
  for (const p of [path('go', 'go'), path('python', 'py'), path('zig', 'zig'), JAVA]) {
    it(`${p}: step comments state digest coverage and offset origin`, () => {
      const text = normalize(read(p));
      expect(text).toMatch(/The digest is the hash256 of the whole argument, every byte of it/);
      expect(text).toMatch(/Offsets count from byte 0 of the hashed bytes \(not script-relative\); no output framing is parsed/);
    });
  }

  it('docs/cross-covenant-pattern.md: hash covers the whole argument, offset counts from byte 0', () => {
    const text = normalize(read('docs/cross-covenant-pattern.md'));
    expect(text).not.toMatch(/stores the hash of the source covenant's output script/);
    expect(text).not.toMatch(/at a known offset in the output script/);
    expect(text).toMatch(/hash256 of the complete serialized source output/);
    expect(text).toMatch(/counted from byte 0 of referencedOutput/);
  });
});
