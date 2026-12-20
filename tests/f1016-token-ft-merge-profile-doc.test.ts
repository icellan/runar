/**
 * F-1016 (CX-DOC-087): the FungibleToken merge documentation named the input
 * positions and the companion output index but not the supported parent
 * profile, which only the implementation enforces.
 *
 * What the code does: merge walks `otherParentTx` (the companion's parent
 * transaction) to its output 0. Before the walk it asserts that the parent has
 * 1 to 3 inputs (`inCount >= 1`, `inCount <= 3`) and, for each input it skips,
 * that the unlocking-script length byte is below 253 (`sl < 253`, a one-byte
 * varint). A parent with 0 or more than 3 inputs, or with an unlocking script of
 * 253 bytes or more in any input, fails the walk and the merge cannot be spent.
 *
 * Proves: (1) the TypeScript merge body still asserts exactly that profile
 * (inCount in 1..3 and three per-input `sl < 253` bounds), so the documented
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
];

describe('F-1016: FungibleToken merge documents the supported parent profile', () => {
  it('the TypeScript merge body asserts 1..3 parent inputs and a per-input script length below 253', () => {
    const src = read(SOURCES[0]!);
    const merge = src.slice(src.indexOf('public merge('));
    expect(merge).toMatch(/assert\(inCount >= 1n\)/);
    expect(merge).toMatch(/assert\(inCount <= 3n\)/);
    expect(merge.match(/assert\(sl < 253n\)/g)).toHaveLength(3);
  });

  for (const path of SOURCES) {
    it(`${path}: merge reference states the profile`, () => {
      const text = normalize(read(path));
      expect(text).toMatch(
        /supported profile: 1 to 3 inputs, each with an unlocking script shorter than 253 bytes/,
      );
      expect(text).toMatch(/any other parent fails the walk/);
    });
  }
});
