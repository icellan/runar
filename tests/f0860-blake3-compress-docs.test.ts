/**
 * F-0860: the blake3 example sources advised `blake3Compress` for jobs it
 * cannot do. The builtin takes only (chainingValue, block) and the emitted
 * script always uses counter = 0, block_len = 64, flags = CHUNK_START |
 * CHUNK_END | ROOT (packages/runar-compiler/src/passes/blake3-codegen.ts,
 * generateCompressOps). So it cannot chain into standard BLAKE3 of a message
 * over 64 bytes (a later block needs different flags, a later chunk a nonzero
 * counter) and cannot compress a BLAKE3 tree parent node (needs PARENT).
 *
 * The examples also said `blake3Hash` hardcodes blockLen = 64 and differs from
 * standard BLAKE3, and told readers to use blake3Compress "with the correct
 * blockLen encoding" for interoperability. Both are false: since BUG-101
 * `blake3Hash` uses the real message length as block_len and matches the
 * official BLAKE3 KATs for every length 0..64, and blake3Compress has no
 * blockLen parameter to encode.
 *
 * Proves: no file under examples/<tree>/blake3/ (all nine formats, plus their
 * tests) recommends Merkle-tree / multi-block / custom-chaining use of
 * blake3Compress or an explicit blockLen encoding, or says blake3Hash
 * hardcodes blockLen = 64; docs/formats/typescript.md and
 * docs/compiler-architecture.md say the same.
 * Does not prove: that the replacement prose is complete, or (as a semantic
 * test would) that chained blake3Compress differs from the official 128-byte
 * KAT; the fixed constants are pinned by the codegen tests and the KAT suite.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const flat = (s: string) => s.replace(/\s*\n\s*(\/\/\/?|\*|#)?\s*/g, ' ');

function blake3Files(): string[] {
  const out: string[] = [];
  for (const tree of readdirSync(join(ROOT, 'examples'), { withFileTypes: true })) {
    if (!tree.isDirectory()) continue;
    const d = join(
      ROOT, 'examples', tree.name,
      ...(tree.name === 'java' ? ['src/main/java/runar/examples'] : []),
      'blake3',
    );
    if (!existsSync(d)) continue;
    for (const f of readdirSync(d, { withFileTypes: true })) if (f.isFile()) out.push(join(d, f.name));
  }
  return out;
}

const FORBIDDEN: Array<[RegExp, string]> = [
  [/merkle tree/i, 'blake3Compress cannot build or verify tree nodes (no PARENT flag)'],
  [/multi-block blake3/i, 'blake3Compress cannot chain blocks (fixed flags and counter)'],
  [/custom chaining|appropriate chaining/i, 'no chaining recipe exists with the fixed parameters'],
  [/intermediate nodes/i, 'blake3Compress cannot verify intermediate nodes'],
  [/correct blockLen encoding/i, 'blake3Compress has no blockLen parameter'],
  [/blockLen is hardcoded to 64/i, 'blake3Hash uses the real message length'],
  [/blockLen = 64 \(full block, even if the message is shorter\)/i, 'blake3Hash uses the real message length'],
  [/output of a previous compression/i, 'blake3Compress cannot continue a previous compression'],
  [/Equivalent to:\s*blake3Compress\(BLAKE3_IV, zeroPad\(message, 64\)\)/i, 'blake3Hash passes the real length as blockLen, blake3Compress always 64'],
];

describe('F-0860: blake3 example prose', () => {
  const files = blake3Files();
  it('finds the nine example trees', () => {
    expect(files.filter((f) => /Blake3Test\.runar\./.test(f)).length).toBe(9);
  });

  for (const [re, why] of FORBIDDEN) {
    it(`no blake3 example matches ${re} (${why})`, () => {
      const hits = files.filter((f) => re.test(flat(readFileSync(f, 'utf8'))));
      expect(hits).toEqual([]);
    });
  }

  it('docs/formats/typescript.md does not offer blake3Compress for a caller-driven block schedule', () => {
    const t = flat(readFileSync(join(ROOT, 'docs/formats/typescript.md'), 'utf8'));
    expect(t).not.toMatch(/drive their own block schedule/);
  });

  it('packages/runar-go/README.md does not equate Blake3Hash with a 64-byte Blake3Compress or call the digest big-endian', () => {
    const t = flat(readFileSync(join(ROOT, 'packages/runar-go/README.md'), 'utf8'));
    expect(t).not.toMatch(/Blake3Hash` is `Blake3Compress\(IV, zero-pad\(message, 64\)\)`/);
    expect(t).not.toMatch(/32-byte big-endian digest that matches the on-chain codegen/);
  });

  it('docs/compiler-architecture.md does not say blake3Hash hardcodes blockLen=64', () => {
    const t = flat(readFileSync(join(ROOT, 'docs/compiler-architecture.md'), 'utf8'));
    expect(t).not.toMatch(/Parameters are hardcoded: blockLen=64/);
  });
});
