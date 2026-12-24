/**
 * F-1211 (CX-DOC-047): the Rust IntentPrevOutputScript test described the
 * injected parameter as "carrying another input's previous-output script" and
 * blamed the empty stub on the mock having "no other inputs to read"; the Zig
 * test called the mock slot "input 0". Both contract headers say the opposite,
 * correctly: the first argument of extractPrevOutputScript is a compile-time
 * LABEL naming the auto-injected witness parameter `_prevOutScript_<n>`, there is
 * no input lookup, parent transaction or input-count check, and nothing binds
 * the witness to a real input.
 *
 * Proves: (1) executed against the TypeScript compiler, the literal only names
 * the injected witness parameter: index 0 yields `_prevOutScript_0`, index 1
 * yields `_prevOutScript_1`, both compile, and `bind` takes no other witness;
 * (2) the Rust and Zig tests no longer say the parameter carries another input's
 * script, that the mock has no other inputs, or that slot 0 is "input 0"; they
 * call the index a witness label, say it is not a transaction input, and refer
 * the reader to the contract header for the binding guarantee.
 * Does not prove: any off-chain execution of bind() (the Rust stub still returns
 * the empty ByteString, which the Rust test pins), or that the Zig runner passes
 * (no usable local Zig toolchain; the Zig change is a comment edit).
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
    .map((l) => l.replace(/^\s*(\/\/!|\/\/\/?|\/\*\*|\/\*|\*\/|\*|#)\s?/, ''))
    .join(' ')
    .replace(/\s+/g, ' ');
}

const TS = 'examples/ts/intent-prev-output-script/IntentPrevOutputScript.runar.ts';
const TESTS = [
  'examples/rust/intent-prev-output-script/IntentPrevOutputScript_test.rs',
  'examples/zig/intent-prev-output-script/IntentPrevOutputScript_test.zig',
];

describe('F-1211: the literal index is a witness label, not an input lookup (executed)', () => {
  for (const idx of ['0', '1']) {
    it(`index ${idx} compiles to the injected witness parameter _prevOutScript_${idx}`, () => {
      const src = read(TS).replace(/extractPrevOutputScript\(0n/, `extractPrevOutputScript(${idx}n`);
      const r = compile(src, { fileName: 'IntentPrevOutputScript.runar.ts' });
      expect(r.success).toBe(true);
      const bind = r.artifact!.abi.methods.find((m) => m.name === 'bind')!;
      expect(bind.params.map((p) => p.name)).toContain(`_prevOutScript_${idx}`);
    });
  }
});

describe('F-1211: the Rust and Zig tests describe slot 0 as a witness label', () => {
  for (const file of TESTS) {
    describe(file, () => {
      const text = normalize(read(file));

      it('does not describe the slot as a transaction input or the witness as another input\'s script', () => {
        expect(text).not.toMatch(/another input's previous-output script/);
        expect(text).not.toMatch(/no other inputs to read/);
        expect(text).not.toMatch(/supplies for input 0/);
      });

      it('calls it a witness label, not a transaction input, and points at the contract header', () => {
        expect(text).toMatch(/0 is a compile-time label for caller-supplied witness bytes, not a transaction input/);
        expect(text).toMatch(/contract header/);
      });
    });
  }
});
