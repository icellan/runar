/**
 * F-1210 (CX-DOC-046): the Go and TypeScript IntentOutputP2PKH headers explained
 * the comparison as "offset 0 (= outputIndex * 34)", which reads as a general
 * formula that other output indexes could use. Both examples hard-code index 0,
 * and every compiler refuses any other literal index: the emitted Stack-IR reads
 * output i at byte offset i * 34, but outputs are variable length, so for i > 0
 * that offset is not an output boundary (03-typecheck.ts "must be 0 in v1").
 * The Zig test already says the compiler refuses output indexes other than 0.
 *
 * Proves: (1) executed against the TypeScript compiler, requireOutputP2PKH with
 * index 0 compiles and index 1 is refused with "must be 0 in v1"; (2) the Go and
 * TypeScript headers no longer present `outputIndex * 34` as the offset formula
 * and state that only output index 0 is supported and that the compiler refuses
 * any other index, matching the Zig test's "output-index-0-only refusal" and the
 * conformance case (conformance/tests/intent-output-p2pkh, index 0).
 * Does not prove: that the other six compilers refuse the same indexes (their
 * own bounds tests do: the intent-intrinsics bounds tests under each compilers/<tier> directory), or that no
 * emitted byte moved (comment edits keep every code line where it was; IR, hex
 * and source map are compared before and after outside this test).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from 'runar-compiler';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

/** Strip comment leaders and collapse whitespace so wording matches however a format wraps it. */
function normalize(src: string): string {
  return src
    .split('\n')
    .map((l) => l.replace(/^\s*(\/\/\/?|\/\*\*|\/\*|\*\/|\*|#)\s?/, ''))
    .join(' ')
    .replace(/\s+/g, ' ');
}

const TS = 'examples/ts/intent-output-p2pkh/IntentOutputP2PKH.runar.ts';
const GO = 'examples/go/intent-output-p2pkh/IntentOutputP2PKH.runar.go';
const ZIG_TEST = 'examples/zig/intent-output-p2pkh/IntentOutputP2PKH_test.zig';

describe('F-1210: requireOutputP2PKH supports output index 0 only (executed)', () => {
  const compileWithIndex = (idx: string) =>
    compile(read(TS).replace('requireOutputP2PKH(0n,', `requireOutputP2PKH(${idx},`), { fileName: 'IntentOutputP2PKH.runar.ts' });

  it('index 0 compiles', () => {
    expect(compileWithIndex('0n').success).toBe(true);
  });

  it('index 1 is refused by the typechecker', () => {
    const r = compileWithIndex('1n');
    expect(r.success).toBe(false);
    expect(r.diagnostics.map((d) => d.message).join('\n')).toMatch(/must be 0 in v1/);
  });
});

describe('F-1210: the Go and TypeScript headers state the index boundary', () => {
  for (const file of [TS, GO]) {
    describe(file, () => {
      const text = normalize(read(file));

      it('does not present outputIndex * 34 as the offset formula', () => {
        expect(text).not.toMatch(/outputIndex \* 34/);
      });

      it('says only output index 0 is supported and the compiler refuses any other', () => {
        expect(text).toMatch(/Only output index 0 is supported/);
        expect(text).toMatch(/the compiler refuses any other index/);
      });
    });
  }

  it('the Zig test states the same boundary', () => {
    expect(normalize(read(ZIG_TEST))).toMatch(/output-index-0-only refusal in the compiler/);
  });
});
