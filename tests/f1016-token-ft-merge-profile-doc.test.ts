/**
 * F-1016 (CX-DOC-087): the FungibleToken merge documentation named the input
 * positions and the companion output index but not the supported parent
 * profile, which only the implementation enforces.
 *
 * What the code does: merge walks `otherParentTx` (the companion's parent
 * transaction) to the companion output. It asserts that this is output 0 or 1,
 * that the parent has 1 to 3 inputs (`inCount >= 1`, `inCount <= 3`) and, for
 * each input it skips, that the unlocking-script length is one byte or 0xfd +
 * LE16 (`sl <= 253`; F-0229 raised the limit from 252 to 65535 bytes). Any other
 * parent fails the walk and the merge cannot be spent.
 *
 * Proves: (1) the TypeScript merge body still asserts exactly that profile
 * (inCount in 1..3 and three per-input `sl <= 253` bounds), so the documented
 * numbers match the code; (2) the merge reference in the TypeScript, Solidity-like
 * and Zig sources states the supported parent input-count range and the
 * unlocking-script size limit.
 * Does not prove: that the walk accepts every parent inside the profile, or
 * anything about the other six formats, whose merge documentation was not part
 * of this item.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

function normalize(src: string): string {
  return src
    .split('\n')
    .map((l) => l.replace(/^\s*(\/\/\/?|\/\*\*|\*\/|\*|#)\s?/, ''))
    .join(' ')
    .replace(/\s+/g, ' ');
}

const SOURCES = [
  'examples/ts/token-ft/FungibleTokenExample.runar.ts',
  'examples/sol/token-ft/FungibleTokenExample.runar.sol',
  'examples/zig/token-ft/FungibleTokenExample.runar.zig',
  // Round 2: the six other ports implement the same walk and carry the same clause.
  'examples/go/token-ft/FungibleTokenExample.runar.go',
  'examples/rust/token-ft/FungibleTokenExample.runar.rs',
  'examples/python/token-ft/FungibleTokenExample.runar.py',
  'examples/ruby/token-ft/FungibleTokenExample.runar.rb',
  'examples/move/token-ft/FungibleTokenExample.runar.move',
  'examples/java/src/main/java/runar/examples/token-ft/FungibleTokenExample.runar.java',
];

describe('F-1016: FungibleToken merge documents the supported parent profile', () => {
  it('the TypeScript merge body asserts 1..3 parent inputs and a per-input script length varint of at most 0xfd', () => {
    const src = read(SOURCES[0]!);
    const merge = src.slice(src.indexOf('public merge('));
    expect(merge).toMatch(/assert\(inCount >= 1n\)/);
    expect(merge).toMatch(/assert\(inCount <= 3n\)/);
    expect(merge.match(/assert\(sl <= 253n\)/g)).toHaveLength(3);
    expect(merge.match(/assert\(sl >= 253n\)/g)).toHaveLength(3);
    expect(merge).toMatch(/assert\(companionVout <= 1n\)/);
  });

  // The same limits hold in every port: each walks the parent with inCount 1..3 and sl <= 253.
  for (const [path, lang] of [
    ['examples/go/token-ft/FungibleTokenExample.runar.go', 'go'],
    ['examples/rust/token-ft/FungibleTokenExample.runar.rs', 'rs'],
    ['examples/python/token-ft/FungibleTokenExample.runar.py', 'py'],
    ['examples/ruby/token-ft/FungibleTokenExample.runar.rb', 'rb'],
    ['examples/move/token-ft/FungibleTokenExample.runar.move', 'move'],
  ] as const) {
    it(`${path}: the walk asserts the documented 1..3 / <= 253 bounds (${lang})`, () => {
      const src = read(path);
      expect(src).toMatch(/inCount\b[^\n]*>=[^\n]*\b1\b|in_count\b[^\n]*>=[^\n]*\b1\b|InCount\b[^\n]*>=[^\n]*\b1\b/);
      expect(src).toMatch(/(inCount|in_count|InCount)\b[^\n]*<=[^\n]*\b3\b/);
      expect(src.match(/\bsl\b[^\n]*<=[^\n]*\b253\b/g)).toHaveLength(3);
      expect(src.match(/\bsl\b[^\n]*>=[^\n]*\b253\b/g)).toHaveLength(3);
    });
  }

  it('the Java walk asserts the documented bounds', () => {
    const src = read('examples/java/src/main/java/runar/examples/token-ft/FungibleTokenExample.runar.java');
    expect(src).toMatch(/inCount\.ge\(Bigint\.ONE\)/);
    expect(src).toMatch(/inCount\.le\(Bigint\.of\(3\)\)/);
    expect(src.match(/sl\.le\(Bigint\.of\(253\)\)/g)).toHaveLength(3);
  });

  for (const path of SOURCES) {
    it(`${path}: merge reference states the profile`, () => {
      const text = normalize(read(path));
      expect(text).toMatch(
        /supported profile: the companion is output 0 or 1, and the parent has 1 to 3 inputs, each with an unlocking script of at most 65535 bytes/,
      );
      expect(text).toMatch(/any other parent fails the walk/);
    });
  }

  // h11 review: only the TypeScript source and the library copy stated these.
  for (const path of [...SOURCES, 'packages/runar-lang/src/tokens/fungible.ts']) {
    it(`${path}: states the limits of the walk and that origin is not checked`, () => {
      const text = normalize(read(path)).replace(/[`*]|\{@code (\w+)\}/g, '$1');
      expect(text).toMatch(/a companion in output 1 needs an output 0 with a script of 253 to 65535 bytes/);
      expect(text).toMatch(/In both cases send the token to yourself first/);
      expect(text).toMatch(/Anyone can deploy this script with any token ?id and any balance/i);
    });
  }
});
