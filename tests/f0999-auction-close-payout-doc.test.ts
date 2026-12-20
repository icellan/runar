/**
 * F-0999 (CX-DOC-011): the nine Auction sources said "the pot is the deposit
 * plus every bid, and close() hands all of it to the auctioneer".
 *
 * What the code does: `bid` asserts `continuationAmount() >= input amount +
 * bidAmount`, a LOWER bound, so a bidder may add more and the pot is at least
 * (not exactly) the deposit plus every bid. `close` asserts the auctioneer's
 * signature, the locktime floor/height gate and a non-final nSequence, and
 * nothing else: it appends no continuation output and constrains no payout
 * output. Where the pot goes is whatever the auctioneer-signed transaction says.
 *
 * Proves: (1) the compiled TypeScript `close` carries no add_output /
 * add_raw_output node, i.e. it commits to no payout and no continuation;
 * (2) in all nine formats the bid comment no longer says close() hands the pot
 * to the auctioneer, says the pot is "at least" the deposit plus every bid, and
 * says close() authorizes the spend without committing a payout.
 * Does not prove: anything about emitted bytes (the edit is comment-only and
 * keeps every file's line count; that is checked outside this test by emitting
 * IR and hex before and after).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../packages/runar-compiler/src/index.js';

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
  ['python', 'py'], ['zig', 'zig'], ['ruby', 'rb'],
] as const;
const AUCTIONS = [
  ...FORMATS.map(([dir, ext]) => `examples/${dir}/auction/Auction.runar.${ext}`),
  'examples/java/src/main/java/runar/examples/auction/Auction.runar.java',
];

describe('F-0999: Auction close() is an authorized spend, not a payout', () => {
  it('compiled close() commits no output', () => {
    const r = compile(read('examples/ts/auction/Auction.runar.ts'), {
      fileName: 'Auction.runar.ts',
    });
    expect(r.success).toBe(true);
    const close = r.anf!.methods.find((m) => m.name === 'close')!;
    const kinds = new Set(close.body.map((b) => b.value.kind));
    expect(kinds.has('add_output')).toBe(false);
    expect(kinds.has('add_raw_output')).toBe(false);
  });

  it('covers all nine surface formats', () => {
    expect(AUCTIONS).toHaveLength(9);
  });

  for (const path of AUCTIONS) {
    it(`${path}: bid comment matches what bid and close enforce`, () => {
      const text = normalize(read(path));
      expect(text).not.toMatch(/close\(\) hands all of it to the auctioneer/);
      expect(text).not.toMatch(/the pot is the deposit plus every bid, and/);
      expect(text).toMatch(/pot is at least the deposit plus every bid, not exactly that/);
      expect(text).toMatch(/close\(\) only authorizes the terminal spend/);
      expect(text).toMatch(/commits no payout output/);
    });
  }
});
