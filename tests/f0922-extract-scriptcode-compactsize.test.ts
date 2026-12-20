/**
 * F-0922: extractScriptCode returns CompactSize(len) || scriptCode, not the bare
 * script, and nothing about it is "resolved at compile time".
 *
 * The lowering is `104 OP_SPLIT OP_NIP OP_SIZE 52 OP_SUB OP_SPLIT OP_DROP`, i.e.
 * preimage[104 .. len-52]. BIP-143 puts the CompactSize length prefix of the
 * scriptCode at byte 104, so the prefix is part of what is returned (1 byte for
 * lengths < 253, 0xfd + 2 bytes up to 0xffff, 0xfe + 4 bytes above that).
 * FungibleToken relies on this: it checks the first byte is 0xfd and strips 3.
 *
 * Proves: (1) the compiled script for a contract calling extractScriptCode
 * contains exactly that op sequence (this one passes before the doc fix: it pins
 * the premise the prose must describe) (so the prose below describes the real
 * lowering); (2) the runar-lang JSDoc, the runar-lang README row, the language
 * reference row and the grammar note all say the result carries the CompactSize
 * prefix; (3) the false "resolves the variable-length offset at compile time"
 * sentence is gone.
 * Does not prove: that the prose is otherwise complete, or anything about the
 * other six tiers' mock/test-mode values of extractScriptCode.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../packages/runar-compiler/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');
const flat = (s: string) => s.replace(/\s*\n\s*(\/\/\/?|\*|#)?\s*/g, ' ');

const SOURCE = `
import { StatefulSmartContract, assert, extractScriptCode, len } from 'runar-lang';
import type { SigHashPreimage } from 'runar-lang';

class ScriptCodeProbe extends StatefulSmartContract {
  n: bigint;
  constructor(n: bigint) {
    super(n);
    this.n = n;
  }
  public probe() {
    const sc = extractScriptCode(this.txPreimage);
    assert(len(sc) > 0n);
    this.n = this.n + 1n;
  }
}
`;

describe('F-0922: extractScriptCode returns the CompactSize-prefixed scriptCode', () => {
  it('lowers to preimage[104 .. len-52] with no compile-time offset resolution', () => {
    const r = compile(SOURCE, { fileName: 'ScriptCodeProbe.runar.ts' });
    expect(r.success, JSON.stringify(r.diagnostics)).toBe(true);
    const asm = r.scriptAsm!;
    // ASM renders pushes as hex: <68> = 104, <34> = 52. The op sequence is followed
    // directly by the probe's own len(...) (OP_SIZE OP_NIP), with no prefix strip.
    expect(asm).toContain(
      '<68> OP_SPLIT OP_NIP OP_SIZE <34> OP_SUB OP_SPLIT OP_DROP OP_SIZE OP_NIP OP_0 OP_GREATERTHAN',
    );
  });

  const surfaces: Array<[string, (t: string) => string]> = [
    ['packages/runar-lang/src/preimage.ts', (t) => {
      const i = t.indexOf('export function extractScriptCode');
      return t.slice(t.lastIndexOf('/**', i), i);
    }],
    ['packages/runar-lang/README.md', (t) => t.split('\n').find((l) => l.includes('`extractScriptCode`'))!],
    ['docs/language-reference.md', (t) => t.split('\n').find((l) => l.includes('`extractScriptCode`'))!],
    ['spec/grammar.md', (t) => {
      const i = t.indexOf("'extractScriptCode'");
      return t.slice(i, i + 1500);
    }],
  ];

  for (const [file, pick] of surfaces) {
    it(`${file} says the result includes the CompactSize prefix`, () => {
      const text = flat(pick(read(file)));
      expect(text).toMatch(/CompactSize/);
    });
  }

  it('preimage.ts no longer claims the offset is resolved at compile time', () => {
    expect(flat(read('packages/runar-lang/src/preimage.ts'))).not.toMatch(
      /resolves the variable-length offset at compile time/,
    );
  });
});
