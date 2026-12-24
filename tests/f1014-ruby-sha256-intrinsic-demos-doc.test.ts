/**
 * F-1014 (CX-DOC-074): the Ruby Sha256CompressTest and Sha256FinalizeTest
 * sources listed "Hash-locked payments" and "Commitment schemes" as use cases.
 *
 * What the code does: `verify` takes the chaining state (and the padded block,
 * or the remaining bytes and the total bit length) from the SPENDER and
 * compares the intrinsic's output with the constructor's @expected. The IV, the
 * padding and the message length are therefore caller conventions: the spender
 * can pick any state/block that compresses to the committed value, which is not
 * a lock on a message preimage. A standalone SHA-256 hash lock needs a verifier
 * whose only input is the raw message, with the IV and padding fixed inside the
 * contract.
 *
 * Proves: (1) the compiled `verify` of each contract takes the intrinsic's
 * inputs (2 and 3 parameters respectively), never a single raw message, so
 * neither can be a hash lock; (2) both Ruby sources no longer advertise hash
 * locks or commitment schemes and say they demonstrate the raw intrinsic, not a
 * standalone SHA-256 hash lock, and what a hash lock needs instead.
 * Does not prove: anything about the Blake3Test examples, which have similar
 * use-case lists in the other formats (not part of this item).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../packages/runar-compiler/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

function normalize(src: string): string {
  return src
    .split('\n')
    .map((l) => l.replace(/^\s*(\/\/\/?|\/\*\*|\*\/|\*|#)\s?/, ''))
    .join(' ')
    .replace(/\s+/g, ' ');
}

const CASES = [
  { path: 'examples/ruby/sha256-compress/Sha256CompressTest.runar.rb', params: ['state', 'block'], fn: 'sha256_compress' },
  { path: 'examples/ruby/sha256-finalize/Sha256FinalizeTest.runar.rb', params: ['state', 'remaining', 'msgBitLen'], fn: 'sha256_finalize' },
];

describe('F-1014: Ruby SHA-256 intrinsic examples are not advertised as hash locks', () => {
  for (const c of CASES) {
    it(`${c.path}: verify takes the intrinsic's inputs, not a raw message`, () => {
      const r = compile(read(c.path), { fileName: c.path.split('/').pop()! });
      expect(r.success).toBe(true);
      const verify = r.artifact!.abi.methods.find((m) => m.name === 'verify')!;
      expect(verify.params.map((p) => p.name)).toEqual(c.params);
    });

    it(`${c.path}: describes a raw-intrinsic demonstration`, () => {
      const text = normalize(read(c.path));
      expect(text).not.toMatch(/Hash-locked payments/);
      expect(text).not.toMatch(/Commitment schemes/);
      expect(text).toMatch(new RegExp(`demonstration of the raw ${c.fn} intrinsic, not a standalone SHA-256 hash lock`));
      expect(text).toMatch(/A hash lock needs a verifier whose only input is the raw message/);
    });
  }
});
